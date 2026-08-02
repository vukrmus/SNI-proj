import express from 'express';
import cors from 'cors';
import cookieParser from 'cookie-parser';
import { pool } from './db';
import { redis } from './redis';
import { config } from './config';
import authRoutes from './routes/auth';
import oidcRoutes from './routes/oidc';
import secretsRoutes from './routes/secrets';
import usersRoutes from './routes/users';
import adminRoutes from './routes/admin';
import honeypotRoutes from './routes/honeypot';

const app = express();

app.set('trust proxy', true);
app.use(cors({ origin: true, credentials: true }));
app.use(express.json({ limit: '1mb' }));
app.use(cookieParser());

app.get('/health', async (_req, res) => {
  let db = 'error';
  try {
    await pool.query('SELECT 1');
    db = 'ok';
  } catch (err) {
    console.error('[health] db:', err);
  }

  let cache = 'error';
  try {
    await redis.ping();
    cache = 'ok';
  } catch (err) {
    console.error('[health] redis:', err);
  }

  res.json({ status: 'ok', db, cache, time: new Date().toISOString() });
});

app.use('/auth', authRoutes);
app.use('/auth/oidc', oidcRoutes);
app.use('/secrets', secretsRoutes);
app.use('/users', usersRoutes);
app.use('/admin', adminRoutes);
app.use('/honeypot', honeypotRoutes);

const server = app.listen(config.port, () => {
  console.log(`[api] listening on :${config.port}`);
});

async function shutdown(): Promise<void> {
  console.log('[api] shutting down...');
  server.close(async () => {
    await Promise.allSettled([pool.end(), redis.quit()]);
    process.exit(0);
  });
}

process.on('SIGTERM', shutdown);
process.on('SIGINT', shutdown);
