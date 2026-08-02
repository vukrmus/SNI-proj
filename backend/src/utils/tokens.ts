import jwt from 'jsonwebtoken';
import { config } from '../config';
import { randomToken } from './crypto';

export interface AccessTokenPayload {
  type: 'access';
  sub: string;
  role: string;
  jti: string;
}

export function signAccessToken(user: { id: string; role: string }, ttlSec: number): string {
  return jwt.sign(
    { type: 'access', role: user.role, jti: randomToken(12) },
    config.jwtSecret,
    { subject: user.id, algorithm: 'HS256', expiresIn: ttlSec }
  );
}

export function verifyAccessToken(token: string): AccessTokenPayload {
  return jwt.verify(token, config.jwtSecret, { algorithms: ['HS256'] }) as unknown as AccessTokenPayload;
}
