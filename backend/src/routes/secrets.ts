import { Router } from 'express';
import { z } from 'zod';
import { pool } from '../db';
import { requireAuth } from '../middleware/auth';
import { addAudit } from '../audit';
import { getPolicyNumber } from '../policies';

const router = Router();

router.use(requireAuth);

const DAY_MS = 24 * 60 * 60 * 1000;

interface SecretRow {
  id: string;
  name: string;
  key_version: number;
  encrypted_blob?: string;
  rotation_due_at: Date | null;
  created_at: Date;
  updated_at: Date;
}

function isRotationDue(due: Date | null): boolean {
  return !!due && new Date(due) < new Date();
}

function secretView(s: SecretRow) {
  return {
    id: s.id,
    name: s.name,
    keyVersion: s.key_version,
    rotationDueAt: s.rotation_due_at,
    rotationDue: s.rotation_due_at ? new Date(s.rotation_due_at) < new Date() : false,
    createdAt: s.created_at,
    updatedAt: s.updated_at,
    encryptedBlob: s.encrypted_blob,
  };
}

const createSchema = z.object({
  name: z.string().min(1).max(1024),
  encryptedBlob: z.string().min(1),
});

const updateSchema = z.object({
  name: z.string().min(1).max(1024).optional(),
  encryptedBlob: z.string().min(1).optional(),
});

async function rotationDeadline(): Promise<Date> {
  const days = await getPolicyNumber('rotation_days', 90);
  return new Date(Date.now() + days * DAY_MS);
}

router.post('/', async (req, res) => {
  const parsed = createSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'invalid_request' });
    return;
  }
  const rotationDueAt = await rotationDeadline();
  const { rows } = await pool.query(
    `INSERT INTO secrets (owner_id, name, encrypted_blob, rotation_due_at)
     VALUES ($1, $2, $3, $4) RETURNING *`,
    [req.user!.id, parsed.data.name, parsed.data.encryptedBlob, rotationDueAt]
  );
  const secret = rows[0] as SecretRow;
  await addAudit('secret.created', { userId: req.user!.id, ip: req.ip, details: { secretId: secret.id } });
  res.status(201).json({ secret: secretView(secret) });
});

router.get('/', async (req, res) => {
  const { rows } = await pool.query(
    `SELECT id, name, key_version, rotation_due_at, created_at, updated_at
     FROM secrets
     WHERE owner_id = $1 AND is_honeypot = false
     ORDER BY created_at DESC`,
    [req.user!.id]
  );
  res.json({ secrets: (rows as SecretRow[]).map(secretView) });
});

router.get('/shared', async (req, res) => {
  const { rows } = await pool.query(
    `SELECT ss.id, ss.secret_id, ss.encrypted_blob, ss.created_at, u2.id AS owner_id, u2.username AS owner_username
     FROM secret_shares ss
     JOIN secrets s ON s.id = ss.secret_id AND s.is_honeypot = false
     JOIN users u2 ON u2.id = s.owner_id
     WHERE ss.user_id = $1
     ORDER BY ss.created_at DESC`,
    [req.user!.id]
  );
  res.json({
    shares: rows.map((r) => ({
      id: r.id,
      secretId: r.secret_id,
      ownerId: r.owner_id,
      ownerUsername: r.owner_username,
      encryptedBlob: r.encrypted_blob,
      createdAt: r.created_at,
    })),
  });
});

router.get('/shared/:secretId', async (req, res) => {
  const { rows } = await pool.query(
    `SELECT ss.id, ss.secret_id, ss.encrypted_blob, ss.created_at, u2.id AS owner_id, u2.username AS owner_username
     FROM secret_shares ss
     JOIN secrets s ON s.id = ss.secret_id AND s.is_honeypot = false
     JOIN users u2 ON u2.id = s.owner_id
     WHERE ss.user_id = $1 AND ss.secret_id = $2`,
    [req.user!.id, req.params.secretId]
  );
  if (rows.length === 0) {
    res.status(404).json({ error: 'share_not_found' });
    return;
  }
  const r = rows[0];
  await addAudit('secret.shared.read', { userId: req.user!.id, ip: req.ip, details: { secretId: req.params.secretId } });
  res.json({
    share: {
      id: r.id,
      secretId: r.secret_id,
      ownerId: r.owner_id,
      ownerUsername: r.owner_username,
      encryptedBlob: r.encrypted_blob,
      createdAt: r.created_at,
    },
  });
});

router.get('/:id', async (req, res) => {
  const { rows } = await pool.query(
    `SELECT * FROM secrets WHERE id = $1 AND owner_id = $2 AND is_honeypot = false`,
    [req.params.id, req.user!.id]
  );
  if (rows.length === 0) {
    res.status(404).json({ error: 'secret_not_found' });
    return;
  }
  const secret = rows[0] as SecretRow;
  if (isRotationDue(secret.rotation_due_at)) {
    res.status(423).json({ error: 'rotation_required', rotationDueAt: secret.rotation_due_at });
    return;
  }
  await addAudit('secret.read', { userId: req.user!.id, ip: req.ip, details: { secretId: req.params.id } });
  res.json({ secret: secretView(secret) });
});

router.put('/:id', async (req, res) => {
  const parsed = updateSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'invalid_request' });
    return;
  }
  const rotationDueAt = await rotationDeadline();
  const fields: string[] = [];
  const values: unknown[] = [req.params.id, req.user!.id];
  if (parsed.data.name !== undefined) {
    values.push(parsed.data.name);
    fields.push(`name = $${values.length}`);
  }
  if (parsed.data.encryptedBlob !== undefined) {
    values.push(parsed.data.encryptedBlob);
    fields.push(`encrypted_blob = $${values.length}`);
  }
  values.push(rotationDueAt);
  fields.push(`rotation_due_at = $${values.length}`);
  fields.push('updated_at = now()');

  const { rows } = await pool.query(
    `UPDATE secrets SET ${fields.join(', ')}
     WHERE id = $1 AND owner_id = $2 AND is_honeypot = false
     RETURNING *`,
    values
  );
  if (rows.length === 0) {
    res.status(404).json({ error: 'secret_not_found' });
    return;
  }
  await addAudit('secret.updated', { userId: req.user!.id, ip: req.ip, details: { secretId: req.params.id } });
  res.json({ secret: secretView(rows[0] as SecretRow) });
});

router.delete('/:id', async (req, res) => {
  const { rows } = await pool.query(
    `DELETE FROM secrets WHERE id = $1 AND owner_id = $2 AND is_honeypot = false RETURNING id`,
    [req.params.id, req.user!.id]
  );
  if (rows.length === 0) {
    res.status(404).json({ error: 'secret_not_found' });
    return;
  }
  await addAudit('secret.deleted', { userId: req.user!.id, ip: req.ip, details: { secretId: req.params.id } });
  res.json({ ok: true });
});

const shareSchema = z.object({
  userId: z.string().uuid(),
  encryptedBlob: z.string().min(1),
});

router.post('/:id/shares', async (req, res) => {
  const parsed = shareSchema.safeParse(req.body);
  if (!parsed.success) {
    res.status(400).json({ error: 'invalid_request' });
    return;
  }
  const { userId, encryptedBlob } = parsed.data;

  const secretRes = await pool.query(
    'SELECT id, rotation_due_at FROM secrets WHERE id = $1 AND owner_id = $2 AND is_honeypot = false',
    [req.params.id, req.user!.id]
  );
  if (secretRes.rows.length === 0) {
    res.status(404).json({ error: 'secret_not_found' });
    return;
  }
  if (isRotationDue((secretRes.rows[0] as { rotation_due_at: Date | null }).rotation_due_at)) {
    res.status(423).json({ error: 'rotation_required' });
    return;
  }

  if (!['admin', 'team_lead'].includes(req.user!.role)) {
    res.status(403).json({ error: 'sharing_forbidden' });
    return;
  }
  if (userId === req.user!.id) {
    res.status(400).json({ error: 'cannot_share_with_self' });
    return;
  }
  const recipient = await pool.query('SELECT id, username FROM users WHERE id = $1', [userId]);
  if (recipient.rows.length === 0) {
    res.status(404).json({ error: 'recipient_not_found' });
    return;
  }

  await pool.query(
    `INSERT INTO secret_shares (secret_id, user_id, encrypted_blob)
     VALUES ($1, $2, $3)
     ON CONFLICT (secret_id, user_id)
     DO UPDATE SET encrypted_blob = EXCLUDED.encrypted_blob, created_at = now()
     RETURNING id, secret_id, user_id, created_at`,
    [req.params.id, userId, encryptedBlob]
  );

  await addAudit('secret.shared', {
    userId: req.user!.id,
    ip: req.ip,
    details: { secretId: req.params.id, targetUserId: userId },
  });
  res.status(201).json({ ok: true, target: recipient.rows[0].username });
});

router.get('/:id/shares', async (req, res) => {
  const owner = await pool.query(
    'SELECT id FROM secrets WHERE id = $1 AND owner_id = $2 AND is_honeypot = false',
    [req.params.id, req.user!.id]
  );
  if (owner.rows.length === 0) {
    res.status(404).json({ error: 'secret_not_found' });
    return;
  }
  const { rows } = await pool.query(
    `SELECT ss.user_id, u.username, ss.created_at
     FROM secret_shares ss
     JOIN users u ON u.id = ss.user_id
     WHERE ss.secret_id = $1
     ORDER BY ss.created_at`,
    [req.params.id]
  );
  res.json({
    shares: rows.map((r) => ({ userId: r.user_id, username: r.username, createdAt: r.created_at })),
  });
});

router.delete('/:id/shares/:userId', async (req, res) => {
  const owner = await pool.query(
    'SELECT id FROM secrets WHERE id = $1 AND owner_id = $2 AND is_honeypot = false',
    [req.params.id, req.user!.id]
  );
  if (owner.rows.length === 0) {
    res.status(404).json({ error: 'secret_not_found' });
    return;
  }
  const del = await pool.query(
    'DELETE FROM secret_shares WHERE secret_id = $1 AND user_id = $2 RETURNING id',
    [req.params.id, req.params.userId]
  );
  if (del.rows.length === 0) {
    res.status(404).json({ error: 'share_not_found' });
    return;
  }
  await addAudit('secret.share.revoked', {
    userId: req.user!.id,
    ip: req.ip,
    details: { secretId: req.params.id, targetUserId: req.params.userId },
  });
  res.json({ ok: true });
});

export default router;
