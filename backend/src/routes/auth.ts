import { Router, Response } from 'express';
import { z } from 'zod';
import { authenticator } from 'otplib';
import { pool } from '../db';
import { redis } from '../redis';
import { config } from '../config';
import { getPolicyNumber, getPolicyBool } from '../policies';
import { hashAuthValue, verifyAuthValue, sha256Hex, randomToken } from '../utils/crypto';
import { signAccessToken } from '../utils/tokens';
import { requireAuth, userFromRequest } from '../middleware/auth';
import { addAudit } from '../audit';

const router = Router();

authenticator.options = { window: 1 };

const HEX64 = /^[0-9a-f]{64}$/;

const COOKIE_BASE = {
  httpOnly: true,
  secure: config.cookieSecure,
  sameSite: 'strict' as const,
  path: '/',
};

function cookieOpts(ttlSec: number) {
  return { ...COOKIE_BASE, maxAge: ttlSec * 1000 };
}

function clearAuthCookies(res: Response): void {
  res.clearCookie('access_token', { ...COOKIE_BASE, maxAge: 0 });
  res.clearCookie('refresh_token', { ...COOKIE_BASE, maxAge: 0 });
}

function profileRow(user: {
  id: string;
  username: string;
  email: string | null;
  role: string;
  is_frozen: boolean;
  totp_enabled: boolean;
  oidc_sub: string | null;
  created_at: Date;
  master_salt: string | null;
  auth_salt: string | null;
  encrypted_private_key: string | null;
}) {
  return {
    id: user.id,
    username: user.username,
    email: user.email,
    role: user.role,
    is_frozen: user.is_frozen,
    totp_enabled: user.totp_enabled,
    oidcSub: user.oidc_sub,
    created_at: user.created_at,
    masterSalt: user.master_salt,
    authSalt: user.auth_salt,
    encryptedPrivateKey: user.encrypted_private_key,
  };
}

export { profileRow };

export async function issueSession(
  res: Response,
  user: { id: string; role: string },
  ip: string | undefined
): Promise<void> {
  const accessTtl = await getPolicyNumber('access_token_ttl_sec', config.accessTokenTtlSec);
  const sessionMin = await getPolicyNumber('session_duration_min', 60);
  const refreshTtl = sessionMin * 60;

  const accessToken = signAccessToken(user, accessTtl);
  const refreshToken = randomToken();
  const expiresAt = new Date(Date.now() + refreshTtl * 1000);

  await pool.query(
    'INSERT INTO sessions (user_id, refresh_token_hash, expires_at) VALUES ($1, $2, $3)',
    [user.id, sha256Hex(refreshToken), expiresAt]
  );

  res.cookie('access_token', accessToken, cookieOpts(accessTtl));
  res.cookie('refresh_token', refreshToken, cookieOpts(refreshTtl));

  await addAudit('session.created', { userId: user.id, ip, details: { accessTtlSec: accessTtl, refreshTtlSec: refreshTtl } });
}

async function createLoginTicket(userId: string): Promise<string> {
  const ticket = randomToken(24);
  await redis.setex(`login_ticket:${ticket}`, 300, userId);
  return ticket;
}

const registerSchema = z.object({
  username: z.string().min(3).max(64).regex(/^[a-zA-Z0-9._-]+$/),
  authSalt: z.string().regex(HEX64),
  masterSalt: z.string().regex(HEX64),
  authValue: z.string().regex(HEX64),
  publicKey: z.string().startsWith('-----BEGIN PUBLIC KEY-----'),
  encryptedPrivateKey: z.string().min(50),
});

router.post('/register', async (req, res) => {
  const parsed = registerSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'invalid_request', issues: parsed.error.issues });
    return;
  }
  const { username, authSalt, masterSalt, authValue, publicKey, encryptedPrivateKey } = parsed.data;

  const exists = await pool.query('SELECT id FROM users WHERE username = $1', [username]);
  if ((exists.rowCount ?? 0) > 0) {
    res.status(409).json({ error: 'username_taken' });
    return;
  }

  const count = await pool.query('SELECT COUNT(*)::int AS cnt FROM users');
  const role = (count.rows[0] as { cnt: number }).cnt === 0 ? 'admin' : 'developer';

  const authVerifier = hashAuthValue(authValue);
  const inserted = await pool.query(
    `INSERT INTO users (username, role, auth_verifier, master_salt, auth_salt, public_key, encrypted_private_key)
     VALUES ($1, $2, $3, $4, $5, $6, $7)
     RETURNING *`,
    [username, role, authVerifier, masterSalt, authSalt, publicKey, encryptedPrivateKey]
  );
  const user = inserted.rows[0] as Parameters<typeof profileRow>[0];

  await addAudit('user.registered', { userId: user.id, ip: req.ip, details: { role } });
  await issueSession(res, { id: user.id, role: user.role }, req.ip);

  res.status(201).json({ user: profileRow(user) });
});

router.get('/prelogin', async (req, res) => {
  const username = String(req.query.username ?? '');
  const { rows } = await pool.query('SELECT auth_salt, master_salt FROM users WHERE username = $1', [username]);
  if (rows.length === 0) {
    res.status(404).json({ error: 'user_not_found' });
    return;
  }
  const row = rows[0] as { auth_salt: string | null; master_salt: string | null };
  if (row.master_salt === null) {
    res.status(409).json({ error: 'oidc_setup_pending' });
    return;
  }
  res.json({ authSalt: row.auth_salt, masterSalt: row.master_salt, iterations: config.pbkdf2Iterations });
});

const loginSchema = z.object({
  username: z.string().min(1),
  authValue: z.string().regex(HEX64),
});

router.post('/login', async (req, res) => {
  const parsed = loginSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'invalid_request' });
    return;
  }
  const { username, authValue } = parsed.data;

  const { rows } = await pool.query('SELECT * FROM users WHERE username = $1', [username]);
  if (rows.length === 0) {
    res.status(401).json({ error: 'invalid_credentials' });
    return;
  }
  const user = rows[0] as (Parameters<typeof profileRow>[0] & { auth_verifier: string | null; id: string });

  if (!user.auth_verifier) {
    res.status(401).json({ error: 'invalid_credentials' });
    return;
  }
  if (!verifyAuthValue(authValue, user.auth_verifier)) {
    await addAudit('auth.login.failed', { userId: user.id, ip: req.ip });
    res.status(401).json({ error: 'invalid_credentials' });
    return;
  }
  if (user.is_frozen) {
    res.status(403).json({ error: 'account_frozen' });
    return;
  }

  await addAudit('auth.login.ok', { userId: user.id, ip: req.ip });

  if (user.totp_enabled) {
    const ticket = await createLoginTicket(user.id);
    res.json({ mfaRequired: true, ticketId: ticket });
    return;
  }
  if (await getPolicyBool('mfa_required', false)) {
    const ticket = await createLoginTicket(user.id);
    res.json({ mfaRequired: true, mustEnroll: true, ticketId: ticket });
    return;
  }

  await issueSession(res, { id: user.id, role: user.role }, req.ip);
  res.json({ mfaRequired: false, user: profileRow(user) });
});

const mfaLoginSchema = z.object({
  ticketId: z.string().min(1),
  code: z.string().regex(/^\d{6}$/),
});

router.post('/mfa', async (req, res) => {
  const parsed = mfaLoginSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'invalid_request' });
    return;
  }
  const { ticketId, code } = parsed.data;

  const userId = await redis.get(`login_ticket:${ticketId}`);
  if (!userId) {
    res.status(401).json({ error: 'invalid_ticket' });
    return;
  }
  const { rows } = await pool.query('SELECT * FROM users WHERE id = $1', [userId]);
  if (rows.length === 0) {
    res.status(401).json({ error: 'invalid_ticket' });
    return;
  }
  const user = rows[0] as Parameters<typeof profileRow>[0] & { totp_secret: string };

  if (!user.totp_secret || !authenticator.verify({ token: code, secret: user.totp_secret })) {
    await addAudit('auth.login.mfa.failed', { userId, ip: req.ip });
    res.status(401).json({ error: 'invalid_code' });
    return;
  }

  await redis.del(`login_ticket:${ticketId}`);
  await addAudit('auth.login.mfa.ok', { userId, ip: req.ip });
  await issueSession(res, { id: user.id, role: user.role }, req.ip);
  res.json({ mfaRequired: false, user: profileRow(user) });
});

router.post('/mfa/enroll', async (req, res) => {
  const ticketId = (req.body as { ticketId?: string } | undefined)?.ticketId;
  let userId = userFromRequest(req)?.id;
  if (!userId && ticketId) {
    const uid = await redis.get(`login_ticket:${ticketId}`);
    if (uid) userId = uid;
  }
  if (!userId) {
    res.status(401).json({ error: 'unauthenticated' });
    return;
  }

  const userRes = await pool.query('SELECT username, totp_enabled FROM users WHERE id = $1', [userId]);
  if (userRes.rows.length === 0) {
    res.status(404).json({ error: 'user_not_found' });
    return;
  }
  const u = userRes.rows[0] as { username: string; totp_enabled: boolean };
  if (u.totp_enabled) {
    res.status(400).json({ error: 'mfa_already_enabled' });
    return;
  }

  const secret = authenticator.generateSecret();
  await redis.setex(`mfa_pending:${userId}`, 300, secret);
  const otpauthUrl = authenticator.keyuri(u.username, 'SecureVault', secret);

  await addAudit('mfa.enroll.start', { userId, ip: req.ip });
  res.json({ secret, otpauthUrl });
});

const mfaConfirmSchema = z.object({
  code: z.string().regex(/^\d{6}$/),
  ticketId: z.string().optional(),
});

router.post('/mfa/confirm', async (req, res) => {
  const parsed = mfaConfirmSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'invalid_request' });
    return;
  }
  const { code, ticketId } = parsed.data;

  let userId = userFromRequest(req)?.id;
  if (!userId && ticketId) {
    const uid = await redis.get(`login_ticket:${ticketId}`);
    if (uid) userId = uid;
  }
  if (!userId) {
    res.status(401).json({ error: 'unauthenticated' });
    return;
  }

  const pending = await redis.get(`mfa_pending:${userId}`);
  if (!pending) {
    res.status(400).json({ error: 'no_pending_enrollment' });
    return;
  }
  if (!authenticator.verify({ token: code, secret: pending })) {
    await addAudit('mfa.enroll.failed', { userId, ip: req.ip });
    res.status(401).json({ error: 'invalid_code' });
    return;
  }

  await pool.query('UPDATE users SET totp_secret = $1, totp_enabled = true WHERE id = $2', [pending, userId]);
  await redis.del(`mfa_pending:${userId}`);
  await addAudit('mfa.enabled', { userId, ip: req.ip });

  if (ticketId && !userFromRequest(req)) {
    const userRes = await pool.query('SELECT * FROM users WHERE id = $1', [userId]);
    const user = userRes.rows[0] as Parameters<typeof profileRow>[0];
    await redis.del(`login_ticket:${ticketId}`);
    await issueSession(res, { id: user.id, role: user.role }, req.ip);
    res.json({ mfaRequired: false, user: profileRow(user) });
    return;
  }

  res.json({ ok: true, enabled: true });
});

router.post('/mfa/disable', requireAuth, async (req, res) => {
  const parsed = z.object({ code: z.string().regex(/^\d{6}$/) }).safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'invalid_request' });
    return;
  }
  const userRes = await pool.query('SELECT totp_secret FROM users WHERE id = $1', [req.user!.id]);
  if (userRes.rows.length === 0) {
    res.status(404).json({ error: 'user_not_found' });
    return;
  }
  const u = userRes.rows[0] as { totp_secret: string };
  if (!u.totp_secret) {
    res.status(400).json({ error: 'mfa_not_enabled' });
    return;
  }
  if (!authenticator.verify({ token: parsed.data.code, secret: u.totp_secret })) {
    await addAudit('mfa.disable.failed', { userId: req.user!.id, ip: req.ip });
    res.status(401).json({ error: 'invalid_code' });
    return;
  }
  await pool.query('UPDATE users SET totp_secret = NULL, totp_enabled = false WHERE id = $1', [req.user!.id]);
  await addAudit('mfa.disabled', { userId: req.user!.id, ip: req.ip });
  res.json({ ok: true, enabled: false });
});

router.post('/refresh', async (req, res) => {
  const token = (req.cookies as { refresh_token?: string } | undefined)?.refresh_token;
  if (!token) {
    res.status(401).json({ error: 'no_refresh_token' });
    return;
  }

  const { rows } = await pool.query(
    'SELECT * FROM sessions WHERE refresh_token_hash = $1',
    [sha256Hex(token)]
  );
  if (rows.length === 0) {
    res.status(401).json({ error: 'invalid_refresh_token' });
    return;
  }
  const session = rows[0] as {
    id: string;
    user_id: string;
    revoked_at: Date | null;
    expires_at: Date;
  };

  if (session.revoked_at) {
    await addAudit('session.refresh.reused', { userId: session.user_id, ip: req.ip });
    res.status(401).json({ error: 'session_reused' });
    return;
  }
  if (new Date(session.expires_at) < new Date()) {
    res.status(401).json({ error: 'session_expired' });
    return;
  }

  const userRes = await pool.query(
    'SELECT * FROM users WHERE id = $1',
    [session.user_id]
  );
  if (userRes.rows.length === 0) {
    res.status(401).json({ error: 'user_not_found' });
    return;
  }
  const user = userRes.rows[0] as Parameters<typeof profileRow>[0];
  if (user.is_frozen) {
    res.status(403).json({ error: 'account_frozen' });
    return;
  }

  await pool.query('UPDATE sessions SET revoked_at = now() WHERE id = $1', [session.id]);

  const accessTtl = await getPolicyNumber('access_token_ttl_sec', config.accessTokenTtlSec);
  const sessionMin = await getPolicyNumber('session_duration_min', 60);
  const refreshTtl = sessionMin * 60;

  const accessToken = signAccessToken({ id: user.id, role: user.role }, accessTtl);
  const newRefresh = randomToken();
  const expiresAt = new Date(Date.now() + refreshTtl * 1000);

  await pool.query(
    'INSERT INTO sessions (user_id, refresh_token_hash, rotated_from, expires_at) VALUES ($1, $2, $3, $4)',
    [user.id, sha256Hex(newRefresh), session.id, expiresAt]
  );

  res.cookie('access_token', accessToken, cookieOpts(accessTtl));
  res.cookie('refresh_token', newRefresh, cookieOpts(refreshTtl));

  await addAudit('session.rotated', { userId: user.id, ip: req.ip });
  res.json({ user: profileRow(user) });
});

router.post('/logout', requireAuth, async (req, res) => {
  const token = (req.cookies as { refresh_token?: string } | undefined)?.refresh_token;
  if (token) {
    await pool.query(
      'UPDATE sessions SET revoked_at = now() WHERE refresh_token_hash = $1 AND revoked_at IS NULL',
      [sha256Hex(token)]
    );
    await addAudit('session.logout', { userId: req.user!.id, ip: req.ip });
  }
  clearAuthCookies(res);
  res.json({ ok: true });
});

router.get('/me', requireAuth, async (req, res) => {
  const { rows } = await pool.query(
    'SELECT * FROM users WHERE id = $1',
    [req.user!.id]
  );
  if (rows.length === 0) {
    res.status(401).json({ error: 'user_not_found' });
    return;
  }
  res.json({ user: profileRow(rows[0] as Parameters<typeof profileRow>[0]) });
});

router.get('/config', async (_req, res) => {
  res.json({
    minPasswordLength: await getPolicyNumber('min_password_length', 8),
    mfaRequired: await getPolicyBool('mfa_required', false),
    rotationDays: await getPolicyNumber('rotation_days', 90),
    sessionDurationMin: await getPolicyNumber('session_duration_min', 60),
    accessTokenTtlSec: await getPolicyNumber('access_token_ttl_sec', config.accessTokenTtlSec),
    iterations: config.pbkdf2Iterations,
  });
});

export default router;
