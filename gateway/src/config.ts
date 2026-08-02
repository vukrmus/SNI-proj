import 'dotenv/config';

export const config = {
  port: Number(process.env.PORT ?? 8080),
  backendUrl: process.env.BACKEND_URL ?? 'http://localhost:3000',
  redisUrl: process.env.REDIS_URL ?? 'redis://localhost:6379',
  jwtSecret: process.env.JWT_SECRET ?? 'dev-only-change-me',
  loginRateLimit: Number(process.env.LOGIN_RATE_LIMIT ?? 20),
  generalRateLimit: Number(process.env.GENERAL_RATE_LIMIT ?? 300),
  maxFailedLogins: Number(process.env.MAX_FAILED_LOGINS ?? 6),
  maxSuspicious: Number(process.env.MAX_SUSPICIOUS ?? 8),
  failureWindowSec: Number(process.env.FAILURE_WINDOW_SEC ?? 60),
  blockMinutes: Number(process.env.BLOCK_MINUTES ?? 15),
};
