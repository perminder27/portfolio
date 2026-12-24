import dotenv from 'dotenv';
dotenv.config();

function required(name: string, fallback?: string): string {
  const value = process.env[name] ?? fallback;
  if (!value) throw new Error(`Missing environment variable: ${name}`);
  return value;
}
export const config = {
  port: Number(process.env.PORT ?? 4000),
  nodeEnv: process.env.NODE_ENV ?? 'development',
  frontendOrigin: required('FRONTEND_ORIGIN', 'http://localhost:5173'),
  jwtSecret: required('JWT_SECRET'),
  issuer: required('JWT_ISSUER', 'secure-login-api'),
  audience: required('JWT_AUDIENCE', 'secure-login-frontend'),
  accessMinutes: Number(process.env.ACCESS_TOKEN_MINUTES ?? 15),
  refreshDays: Number(process.env.REFRESH_TOKEN_DAYS ?? 7),
  cookieSecure: process.env.COOKIE_SECURE === 'true',
  sameSite: (process.env.COOKIE_SAME_SITE ?? 'lax') as 'lax'|'strict'|'none',
  requirePayloadEncryption: process.env.REQUIRE_PAYLOAD_ENCRYPTION === 'true',
  privateKeyPath: process.env.PAYLOAD_PRIVATE_KEY_PATH ?? './keys/payload-private.pem',
  publicKeyPath: process.env.PAYLOAD_PUBLIC_KEY_PATH ?? './keys/payload-public.pem'
};
if (config.jwtSecret.length < 32) throw new Error('JWT_SECRET must be at least 32 characters.');
