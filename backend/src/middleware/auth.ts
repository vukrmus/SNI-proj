import { Request, Response, NextFunction } from 'express';
import { pool } from '../db';
import { verifyAccessToken } from '../utils/tokens';

export interface AuthUser {
  id: string;
  role: string;
}

declare global {
  // eslint-disable-next-line @typescript-eslint/no-namespace
  namespace Express {
    interface Request {
      user?: AuthUser;
    }
  }
}

export function userFromRequest(req: Request): AuthUser | null {
  const token = (req.cookies as { access_token?: string } | undefined)?.access_token;
  if (!token) return null;
  try {
    const payload = verifyAccessToken(token);
    return { id: payload.sub, role: payload.role };
  } catch {
    return null;
  }
}

export async function requireAuth(req: Request, res: Response, next: NextFunction): Promise<void> {
  const token = (req.cookies as { access_token?: string } | undefined)?.access_token;
  if (!token) {
    res.status(401).json({ error: 'unauthenticated' });
    return;
  }
  let payload: ReturnType<typeof verifyAccessToken>;
  try {
    payload = verifyAccessToken(token);
  } catch {
    res.status(401).json({ error: 'invalid_session' });
    return;
  }
  const userId = payload.sub;

  try {
    const { rows } = await pool.query('SELECT is_frozen FROM users WHERE id = $1', [userId]);
    if (rows.length === 0) {
      res.status(401).json({ error: 'invalid_session' });
      return;
    }
    if ((rows[0] as { is_frozen: boolean }).is_frozen) {
      res.status(403).json({ error: 'account_frozen' });
      return;
    }
  } catch {
    res.status(500).json({ error: 'internal_error' });
    return;
  }

  req.user = { id: userId, role: payload.role };
  next();
}

export function requireRole(...roles: string[]) {
  return (req: Request, res: Response, next: NextFunction): void => {
    if (!req.user) {
      res.status(401).json({ error: 'unauthenticated' });
      return;
    }
    if (!roles.includes(req.user.role)) {
      res.status(403).json({ error: 'forbidden' });
      return;
    }
    next();
  };
}
