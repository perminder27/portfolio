import { Request, Response, NextFunction } from 'express';
import { verifyAccessToken } from './auth';

export interface AuthRequest extends Request { user?: { id: number; email: string; role: string } }
export function authenticate(req: AuthRequest, res: Response, next: NextFunction) {
  const header = req.header('authorization');
  if (!header?.startsWith('Bearer ')) return res.status(401).json({message:'Authentication required'});
  try {
    const payload = verifyAccessToken(header.slice(7));
    req.user = { id: Number(payload.sub), email: payload.email, role: payload.role };
    next();
  } catch {
    return res.status(401).json({message:'Invalid or expired access token'});
  }
}
export function requireRole(...roles: string[]) {
  return (req: AuthRequest, res: Response, next: NextFunction) => {
    if (!req.user || !roles.includes(req.user.role)) return res.status(403).json({message:'Forbidden'});
    next();
  };
}
