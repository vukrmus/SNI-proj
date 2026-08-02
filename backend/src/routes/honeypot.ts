import { Router } from 'express';
import { pool } from '../db';
import { requireAuth } from '../middleware/auth';
import { addAudit } from '../audit';
import { getPolicyBool } from '../policies';

const router = Router();

router.use(requireAuth);

export async function seedHoneytokens(userId: string): Promise<number> {
  const existing = await pool.query(
    'SELECT COUNT(*)::int AS n FROM secrets WHERE owner_id = $1 AND is_honeypot = true',
    [userId]
  );
  if ((existing.rows[0] as { n: number }).n > 0) return 0;

  const values: unknown[] = [userId];
  const placeholders: string[] = [];
  const names = [
    'honeytoken-deploy-aws',
    'honeytoken-db-prod',
    'honeytoken-vpn-cert',
  ];
  for (let i = 0; i < names.length; i++) {
    placeholders.push(`($1, $${2 + i * 2}, $${3 + i * 2}, true)`);
    values.push(names[i], `HONEYPOT_${i}_${Date.now()}`);
  }
  await pool.query(
    `INSERT INTO secrets (owner_id, name, encrypted_blob, is_honeypot) VALUES ${placeholders.join(', ')}`,
    values
  );
  await addAudit('honeypot.seeded', { userId, details: { count: names.length } });
  return names.length;
}

async function freezeAccount(userId: string, ip: string | undefined, query: string): Promise<void> {
  await pool.query('UPDATE users SET is_frozen = true WHERE id = $1', [userId]);
  await pool.query(
    'UPDATE sessions SET revoked_at = now() WHERE user_id = $1 AND revoked_at IS NULL',
    [userId]
  );
  await addAudit('honeypot.triggered', {
    userId,
    ip,
    details: { reason: 'sql_injection_honeytoken_access', query },
  });
}

router.post('/search', async (req, res) => {
  if (!(await getPolicyBool('honeypot_endpoint_enabled', false))) {
    res.status(403).json({ error: 'honeypot_disabled' });
    return;
  }

  const q = String((req.body as { q?: unknown } | undefined)?.q ?? '');
  // eslint-disable-next-line no-useless-escape
  const query = `SELECT id, name, is_honeypot FROM secrets WHERE name ILIKE '%${q}%'`;

  const { rows } = await pool.query(query);
  const hit = rows.some((r) => (r as { is_honeypot: boolean }).is_honeypot === true);

  if (hit) {
    await freezeAccount(req.user!.id, req.ip, query);
    res.status(200).json({ hit: true, message: 'intrusion detected' });
    return;
  }

  res.json({ hit: false, rows: rows.map((r) => ({ id: (r as { id: string }).id })) });
});

export default router;
