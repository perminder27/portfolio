import crypto from 'node:crypto';
import jwt from 'jsonwebtoken';
import { config } from './config';

export function hashToken(token: string): string {
  return crypto.createHash('sha256').update(token).digest('hex');
}
export function newRefreshToken(): string {
  return crypto.randomBytes(48).toString('base64url');
}
export function signAccessToken(user: {id:number; email:string; role:string}): string {
  return jwt.sign({ sub: String(user.id), email: user.email, role: user.role },
    config.jwtSecret, { algorithm: 'HS256', expiresIn: `${config.accessMinutes}m`,
      issuer: config.issuer, audience: config.audience });
}
export function verifyAccessToken(token: string): any {
  return jwt.verify(token, config.jwtSecret, {
    algorithms: ['HS256'], issuer: config.issuer, audience: config.audience
  });
}
