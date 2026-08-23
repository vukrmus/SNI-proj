import { Router } from 'express';
import { z } from 'zod';
import { pool } from '../db';
import { requireAuth, requireRole } from '../middleware/auth';
import { addAudit } from '../audit';
import { seedHoneytokens } from './honeypot';

const router = Router();

router.use(requireAuth);
router.use(requireRole('admin'));

const ROLES = ['admin', 'team_lead', 'developer'] as const;
const roleSchema = z.object({ role: z.enum(ROLES) });

const POLICY_RULES: Record<string, { type: 'number' | 'boolean'; min?: number; max?: number }> = {
  min_password_length: { type: 'number', min: 6, max: 128 },
  rotation_days: { type: 'number', min: 1, max: 3650 },
  session_duration_min: { type: 'number', min: 5, max: 43200 },
  access_token_ttl_sec: { type: 'number', min: 60, max: 86400 },
  mfa_required: { type: 'boolean' },
  honeypot_endpoint_enabled: { type: 'boolean' },
};

function userView(u: {
  id: string;
  username: string;
  email: string | null;
  role: string;
  totp_enabled: boolean;
  is_frozen: boolean;
  oidc_sub: string | null;
  created_at: Date;
}) {
  return {
    id: u.id,
    username: u.username,
    email: u.email,
    role: u.role,
    totpEnabled: u.totp_enabled,
    isFrozen: u.is_frozen,
    oidcSub: u.oidc_sub,
    createdAt: u.created_at,
  };
}

router.get('/users', async (_req, res) => {
  const { rows } = await pool.query(
    `SELECT id, username, email, role, totp_enabled, is_frozen, oidc_sub, created_at
     FROM users ORDER BY created_at`
  );
  res.json({ users: (rows as never[]).map((r) => userView(r as Parameters<typeof userView>[0])) });
});

router.put('/users/:id/role', async (req, res) => {
  const parsed = roleSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'invalid_role' });
    return;
  }
  const { role } = parsed.data;

  if (req.params.id === req.user!.id) {
    res.status(400).json({ error: 'cannot_change_own_role' });
    return;
  }

  const target = await pool.query('SELECT id, role FROM users WHERE id = $1', [req.params.id]);
  if (target.rows.length === 0) {
    res.status(404).json({ error: 'user_not_found' });
    return;
  }
  const currentRole = (target.rows[0] as { role: string }).role;
  if (currentRole === role) {
    res.json({ ok: true, unchanged: true, user: userView((target.rows[0] as never) as Parameters<typeof userView>[0]) });
    return;
  }
  if (currentRole === 'admin' && role !== 'admin') {
    const admins = await pool.query('SELECT count(*)::int AS n FROM users WHERE role = $1', ['admin']);
    if ((admins.rows[0] as { n: number }).n <= 1) {
      res.status(400).json({ error: 'cannot_demote_last_admin' });
      return;
    }
  }

  await pool.query('UPDATE users SET role = $1 WHERE id = $2', [role, req.params.id]);
  await addAudit('admin.user.role_changed', {
    userId: req.user!.id,
    ip: req.ip,
    details: { targetId: req.params.id, from: currentRole, to: role },
  });
  const updated = await pool.query('SELECT * FROM users WHERE id = $1', [req.params.id]);
  res.json({ ok: true, user: userView((updated.rows[0] as never) as Parameters<typeof userView>[0]) });
});

router.get('/policies', async (_req, res) => {
  const { rows } = await pool.query('SELECT key, value, updated_at FROM policies ORDER BY key');
  res.json({
    policies: rows.map((r) => ({
      key: r.key,
      value: ((r as { value: { value: number | boolean } }).value).value,
      updatedAt: r.updated_at,
    })),
  });
});

router.put('/policies', async (req, res) => {
  const parsed = z
    .object({ key: z.string(), value: z.union([z.number(), z.boolean()]) })
    .safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'invalid_policy' });
    return;
  }
  const { key, value } = parsed.data;
  const rule = POLICY_RULES[key];
  if (!rule) {
    res.status(400).json({ error: 'unknown_policy' });
    return;
  }
  if (rule.type === 'number' && typeof value !== 'number') {
    res.status(400).json({ error: 'invalid_policy_value' });
    return;
  }
  if (rule.type === 'boolean' && typeof value !== 'boolean') {
    res.status(400).json({ error: 'invalid_policy_value' });
    return;
  }
  if (rule.type === 'number' && (value as number) < rule.min! || (rule.type === 'number' && (value as number) > rule.max!)) {
    res.status(400).json({ error: 'policy_out_of_range' });
    return;
  }

  await pool.query(
    `INSERT INTO policies (key, value, updated_by, updated_at)
     VALUES ($1, $2::jsonb, $3, now())
     ON CONFLICT (key)
     DO UPDATE SET value = EXCLUDED.value, updated_by = EXCLUDED.updated_by, updated_at = now()`,
    [key, JSON.stringify({ value }), req.user!.id]
  );
  await addAudit('admin.policy.updated', {
    userId: req.user!.id,
    ip: req.ip,
    details: { key, value },
  });

  if (key === 'honeypot_endpoint_enabled' && value === true) {
    await seedHoneytokens(req.user!.id);
  }

  res.json({ ok: true, key, value });
});

router.post('/users/:id/unfreeze', async (req, res) => {
  const target = await pool.query('SELECT * FROM users WHERE id = $1', [req.params.id]);
  if (target.rows.length === 0) {
    res.status(404).json({ error: 'user_not_found' });
    return;
  }
  await pool.query('UPDATE users SET is_frozen = false WHERE id = $1', [req.params.id]);
  await addAudit('admin.user.unfrozen', {
    userId: req.user!.id,
    ip: req.ip,
    details: { targetId: req.params.id },
  });
  const updated = await pool.query('SELECT * FROM users WHERE id = $1', [req.params.id]);
  res.json({ ok: true, user: userView((updated.rows[0] as never) as Parameters<typeof userView>[0]) });
});

router.get('/audit', async (req, res) => {
  const raw = Number(req.query.limit);
  const limit = Number.isFinite(raw) ? Math.min(Math.max(Math.floor(raw), 1), 200) : 50;
  const { rows } = await pool.query(
    `SELECT id, action, user_id, ip, details, created_at
     FROM audit_logs ORDER BY id DESC LIMIT $1`,
    [limit]
  );
  res.json({
    entries: rows.map((r) => ({
      id: r.id,
      action: r.action,
      userId: r.user_id,
      ip: r.ip,
      details: r.details,
      createdAt: r.created_at,
    })),
  });
});

router.get('/audit/verify', async (req, res) => {
  const { rows } = await pool.query(
    `SELECT id, prev_hash, hash,
            encode(digest(
              prev_hash || '|' || action || '|' ||
              COALESCE(user_id::text, '') || '|' ||
              COALESCE(details::text, '') || '|' ||
              to_char(created_at, 'YYYY-MM-DD"T"HH24:MI:SS.USOF'),
              'sha256'
            ), 'hex') AS expected
     FROM audit_logs ORDER BY id`
  );
  let valid = true;
  let brokenAtId: number | null = null;
  let expectedPrev = 'GENESIS';
  for (const r of rows as { id: number; prev_hash: string; hash: string; expected: string }[]) {
    if (r.hash !== r.expected || r.prev_hash !== expectedPrev) {
      valid = false;
      brokenAtId = Number(r.id);
      break;
    }
    expectedPrev = r.hash;
  }
  await addAudit('admin.audit.verified', {
    userId: req.user!.id,
    ip: req.ip,
    details: { valid, total: rows.length },
  });
  res.json({
    ok: true,
    valid,
    total: rows.length,
    brokenAtId: valid ? null : brokenAtId,
    lastHash: valid && rows.length > 0 ? expectedPrev : undefined,
  });
});

export default router;
