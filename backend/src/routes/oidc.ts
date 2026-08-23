import { Router } from 'express';
import { z } from 'zod';
import { pool } from '../db';
import { redis } from '../redis';
import { config } from '../config';
import { hashAuthValue } from '../utils/crypto';
import { requireAuth } from '../middleware/auth';
import { addAudit } from '../audit';
import { profileRow, issueSession } from './auth';
import {
  buildAuthorizeUrl,
  exchangeCode,
  generatePkce,
  randomToken,
  safeUsername,
  verifyIdToken,
} from '../oidc';

const router = Router();

const HEX64 = /^[0-9a-f]{64}$/;

const OIDC_STATE_COOKIE = 'oidc_state';
const OIDC_STATE_COOKIE_OPTS = {
  httpOnly: true,
  secure: config.cookieSecure,
  sameSite: 'strict' as const,
  path: '/api/auth/oidc/callback',
};

router.get('/login', async (_req, res) => {
  const state = randomToken(24);
  const nonce = randomToken(16);
  const pkce = generatePkce();
  const redirectUri = `${config.appOrigin}/api/auth/oidc/callback`;

  await redis.setex(
    `oidc:${state}`,
    300,
    JSON.stringify({ codeVerifier: pkce.verifier, nonce, redirectUri })
  );
  res.cookie(OIDC_STATE_COOKIE, state, { ...OIDC_STATE_COOKIE_OPTS, maxAge: 300_000 });
  await addAudit('oidc.login.started', { ip: _req.ip });

  res.redirect(
    302,
    buildAuthorizeUrl({ state, nonce, codeChallenge: pkce.challenge, redirectUri })
  );
});

router.get('/callback', async (req, res) => {
  const { code, state } = req.query as { code?: string; state?: string };
  const cookieState = (req.cookies as { oidc_state?: string } | undefined)?.oidc_state;
  res.clearCookie(OIDC_STATE_COOKIE, OIDC_STATE_COOKIE_OPTS);
  if (!code || !state) {
    res.status(400).json({ error: 'missing_oidc_params' });
    return;
  }
  if (!cookieState || cookieState !== state) {
    await addAudit('oidc.login.failed', { ip: req.ip, details: { reason: 'state_mismatch' } });
    res.status(400).json({ error: 'invalid_state' });
    return;
  }

  const storedRaw = await redis.get(`oidc:${state}`);
  await redis.del(`oidc:${state}`);
  if (!storedRaw) {
    await addAudit('oidc.login.failed', { ip: req.ip, details: { reason: 'invalid_state' } });
    res.status(400).json({ error: 'invalid_state' });
    return;
  }
  const stored = JSON.parse(storedRaw) as { codeVerifier: string; nonce: string; redirectUri: string };

  let claims;
  try {
    const tokens = await exchangeCode(code, stored.codeVerifier, stored.redirectUri);
    claims = await verifyIdToken(tokens.idToken, stored.nonce);
  } catch (err) {
    await addAudit('oidc.login.failed', { ip: req.ip, details: { reason: (err as Error).message } });
    res.redirect(302, `${config.appOrigin}/?oidc=error`);
    return;
  }

  const { rows } = await pool.query('SELECT * FROM users WHERE oidc_sub = $1', [claims.sub]);
  let user = rows[0] as (Parameters<typeof profileRow>[0] & { id: string; role: string });

  if (!user) {
    let username = safeUsername(claims);
    const taken = await pool.query('SELECT 1 FROM users WHERE username = $1', [username]);
    if ((taken.rowCount ?? 0) > 0) {
      username = `${username}.${randomToken(4)}`;
    }
    const count = await pool.query('SELECT COUNT(*)::int AS cnt FROM users');
    const role = (count.rows[0] as { cnt: number }).cnt === 0 ? 'admin' : 'developer';

    const inserted = await pool.query(
      `INSERT INTO users (username, email, role, oidc_sub)
       VALUES ($1, $2, $3, $4)
       RETURNING *`,
      [username, claims.email ?? null, role, claims.sub]
    );
    user = inserted.rows[0] as Parameters<typeof profileRow>[0] & { id: string; role: string };
    await addAudit('oidc.user.created', { userId: user.id, ip: req.ip, details: { sub: claims.sub } });
  }

  if (user.is_frozen) {
    await addAudit('oidc.login.failed', { userId: user.id, ip: req.ip, details: { reason: 'frozen' } });
    res.redirect(302, `${config.appOrigin}/?oidc=error=frozen`);
    return;
  }

  await issueSession(res, { id: user.id, role: user.role }, req.ip);
  await addAudit('oidc.login.ok', { userId: user.id, ip: req.ip });
  res.redirect(302, `${config.appOrigin}/?oidc=success`);
});

const setupSchema = z.object({
  authSalt: z.string().regex(HEX64),
  masterSalt: z.string().regex(HEX64),
  authValue: z.string().regex(HEX64),
  publicKey: z.string().startsWith('-----BEGIN PUBLIC KEY-----'),
  encryptedPrivateKey: z.string().min(50),
});

router.post('/setup', requireAuth, async (req, res) => {
  const parsed = setupSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'invalid_request', issues: parsed.error.issues });
    return;
  }
  const { authSalt, masterSalt, authValue, publicKey, encryptedPrivateKey } = parsed.data;

  const { rows } = await pool.query('SELECT * FROM users WHERE id = $1', [req.user!.id]);
  if (rows.length === 0) {
    res.status(401).json({ error: 'user_not_found' });
    return;
  }
  const current = rows[0] as { master_salt: string | null; auth_verifier: string | null };
  if (current.master_salt !== null || current.auth_verifier !== null) {
    res.status(400).json({ error: 'already_setup' });
    return;
  }

  const authVerifier = hashAuthValue(authValue);
  const updated = await pool.query(
    `UPDATE users
     SET auth_verifier = $1, master_salt = $2, auth_salt = $3,
         public_key = $4, encrypted_private_key = $5
     WHERE id = $6
     RETURNING *`,
    [authVerifier, masterSalt, authSalt, publicKey, encryptedPrivateKey, req.user!.id]
  );

  await addAudit('oidc.setup.completed', { userId: req.user!.id, ip: req.ip });
  res.json({ user: profileRow(updated.rows[0] as Parameters<typeof profileRow>[0]) });
});

export default router;
