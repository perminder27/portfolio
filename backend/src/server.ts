import express from 'express';
import cors from 'cors';
import helmet from 'helmet';
import cookieParser from 'cookie-parser';
import rateLimit from 'express-rate-limit';
import argon2 from 'argon2';
import crypto from 'node:crypto';
import fs from 'node:fs';
import { z } from 'zod';
import { pool } from './db';
import { config } from './config';
import { hashToken, newRefreshToken, signAccessToken } from './auth';
import { authenticate, AuthRequest } from './middleware';
import { decryptEnvelope, publicKey } from './crypto';

const app = express();
app.disable('x-powered-by');
app.use(helmet());
app.use(cors({ origin: config.frontendOrigin, credentials: true }));
app.use(express.json({ limit: '20kb' }));
app.use(cookieParser());

const loginLimiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 10, standardHeaders: true, legacyHeaders: false });
const cookieOptions = {
  httpOnly: true, secure: config.cookieSecure, sameSite: config.sameSite,
  path: '/api/auth', maxAge: config.refreshDays * 86400000
} as const;

function payload(req: express.Request) {
  if (config.requirePayloadEncryption) return decryptEnvelope(req.body);
  return req.body;
}
async function createSession(res: express.Response, user: any, req: express.Request) {
  const refresh = newRefreshToken();
  const expires = new Date(Date.now() + config.refreshDays * 86400000);
  await pool.execute(
    'INSERT INTO refresh_tokens (user_id, token_hash, expires_at, device_information) VALUES (?, ?, ?, ?)',
    [user.id, hashToken(refresh), expires, String(req.headers['user-agent'] ?? '').slice(0,255)]
  );
  res.cookie('refreshToken', refresh, cookieOptions);
  return signAccessToken({ id: user.id, email: user.email, role: user.role_name });
}
app.get('/api/health', (_req,res) => res.json({status:'ok'}));
app.get('/api/crypto/public-key', (_req,res) => {
  try { res.json({ publicKey: publicKey(), algorithm: 'RSA-OAEP-SHA256 + AES-256-GCM' }); }
  catch { res.status(503).json({message:'Payload encryption is not configured'}); }
});

app.post('/api/auth/register', loginLimiter, async (req,res,next) => {
  try {
    const body = payload(req);
    const schema = z.object({
      fullName:z.string().trim().min(2).max(120),
      username:z.string().trim().min(3).max(60).regex(/^[a-zA-Z0-9_.-]+$/),
      email:z.string().email().max(254),
      password:z.string().min(12).max(128)
    });
    const data = schema.parse(body);
    const passwordHash = await argon2.hash(data.password, {type:argon2.argon2id});
    const [roleRows]:any = await pool.execute('SELECT id FROM roles WHERE role_name = ?', ['User']);
    if (!roleRows.length) throw new Error('Default User role is missing');
    const [result]:any = await pool.execute(
      'INSERT INTO users (full_name, username, email, password_hash, role_id) VALUES (?, ?, ?, ?, ?)',
      [data.fullName, data.username, data.email.toLowerCase(), passwordHash, roleRows[0].id]
    );
    res.status(201).json({message:'Registration successful. You can now sign in.', userId:result.insertId});
  } catch (e:any) {
    if (e?.code === 'ER_DUP_ENTRY') return res.status(409).json({message:'Username or email is already registered'});
    next(e);
  }
});

app.post('/api/auth/login', loginLimiter, async (req,res,next) => {
  try {
    const body = payload(req);
    const data = z.object({
      identifier:z.string().trim().min(1).max(254),
      password:z.string().min(1).max(128)
    }).parse(body);
    const [rows]:any = await pool.execute(
      `SELECT u.id,u.email,u.username,u.password_hash,u.status,r.role_name
       FROM users u JOIN roles r ON r.id=u.role_id
       WHERE u.email=? OR u.username=? LIMIT 1`,
      [data.identifier.toLowerCase(), data.identifier]
    );
    const user = rows[0];
    const valid = user && user.status === 'Active' && await argon2.verify(user.password_hash, data.password);
    await pool.execute(
      'INSERT INTO login_attempts (user_id,email_or_username,ip_address,attempt_status) VALUES (?,?,?,?)',
      [user?.id ?? null, data.identifier, req.ip, valid ? 'success':'failure']
    );
    if (!valid) return res.status(401).json({message:'Invalid username/email or password'});
    await pool.execute('UPDATE users SET last_login=NOW() WHERE id=?', [user.id]);
    const accessToken = await createSession(res, user, req);
    res.json({accessToken, tokenType:'Bearer', expiresIn:config.accessMinutes*60,
      user:{id:user.id, username:user.username, email:user.email, role:user.role_name}});
  } catch(e) { next(e); }
});

app.post('/api/auth/refresh', async (req,res,next) => {
  const oldToken = req.cookies.refreshToken;
  if (!oldToken) return res.status(401).json({message:'Refresh session required'});
  const conn = await pool.getConnection();
  try {
    await conn.beginTransaction();
    const [rows]:any = await conn.execute(
      `SELECT rt.id,rt.user_id,rt.expires_at,rt.revoked_at,u.email,u.username,u.status,r.role_name
       FROM refresh_tokens rt JOIN users u ON u.id=rt.user_id JOIN roles r ON r.id=u.role_id
       WHERE rt.token_hash=? FOR UPDATE`, [hashToken(oldToken)]);
    const session = rows[0];
    if (!session || session.revoked_at || new Date(session.expires_at) <= new Date() || session.status !== 'Active') {
      await conn.rollback();
      res.clearCookie('refreshToken', {path:'/api/auth'});
      return res.status(401).json({message:'Refresh session is invalid or expired'});
    }
    await conn.execute('UPDATE refresh_tokens SET revoked_at=NOW() WHERE id=?', [session.id]);
    const refresh = newRefreshToken();
    await conn.execute(
      'INSERT INTO refresh_tokens (user_id,token_hash,expires_at,device_information) VALUES (?,?,?,?)',
      [session.user_id,hashToken(refresh),new Date(Date.now()+config.refreshDays*86400000),String(req.headers['user-agent']??'').slice(0,255)]);
    await conn.commit();
    res.cookie('refreshToken', refresh, cookieOptions);
    res.json({accessToken:signAccessToken({id:session.user_id,email:session.email,role:session.role_name}),
      tokenType:'Bearer',expiresIn:config.accessMinutes*60});
  } catch(e) { await conn.rollback(); next(e); }
  finally { conn.release(); }
});

app.post('/api/auth/logout', async (req,res,next) => {
  try {
    const token = req.cookies.refreshToken;
    if (token) await pool.execute('UPDATE refresh_tokens SET revoked_at=NOW() WHERE token_hash=? AND revoked_at IS NULL',[hashToken(token)]);
    res.clearCookie('refreshToken', {httpOnly:true,secure:config.cookieSecure,sameSite:config.sameSite,path:'/api/auth'});
    res.json({message:'Logged out'});
  } catch(e) { next(e); }
});
app.get('/api/auth/me', authenticate, async (req:AuthRequest,res,next) => {
  try {
    const [rows]:any = await pool.execute(
      `SELECT u.id,u.full_name,u.username,u.email,u.status,u.last_login,r.role_name AS role
       FROM users u JOIN roles r ON r.id=u.role_id WHERE u.id=?`, [req.user!.id]);
    if (!rows[0]) return res.status(404).json({message:'User not found'});
    res.json({user:rows[0]});
  } catch(e) { next(e); }
});

// Wire a real email provider before exposing password-reset functionality.
app.post('/api/auth/forgot-password', loginLimiter, async (_req,res) => {
  res.json({message:'If the account exists, password reset instructions will be sent.'});
});
app.post('/api/auth/reset-password', async (_req,res) => {
  res.status(501).json({message:'Password reset delivery and token validation must be configured with your email provider before use.'});
});

app.use((err:any,_req:express.Request,res:express.Response,_next:express.NextFunction) => {
  if (err instanceof z.ZodError) return res.status(400).json({message:'Invalid request data', errors:err.issues.map(i=>({field:i.path.join('.'),message:i.message}))});
  if (err?.code === 'ER_DUP_ENTRY') return res.status(409).json({message:'A record with these details already exists'});
  console.error('API error:', err?.message ?? 'Unknown error');
  res.status(500).json({message:'Internal server error'});
});

app.listen(config.port, () => {
  console.log(`API listening on port ${config.port}`);
});
