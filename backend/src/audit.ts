import { createHash } from 'crypto';
import { pool } from './db';

export async function addAudit(
  action: string,
  opts: { userId?: string; ip?: string; details?: unknown } = {}
): Promise<void> {
  const prev = await pool.query('SELECT hash FROM audit_logs ORDER BY id DESC LIMIT 1');
  const prevHash = (prev.rows[0] as { hash: string } | undefined)?.hash ?? 'GENESIS';

  const detailsJson = opts.details !== undefined ? JSON.stringify(opts.details) : '';
  const record = `${prevHash}|${action}|${opts.userId ?? ''}|${detailsJson}|${new Date().toISOString()}`;
  const hash = createHash('sha256').update(record).digest('hex');

  await pool.query(
    `INSERT INTO audit_logs (action, user_id, ip, details, prev_hash, hash)
     VALUES ($1, $2, $3, $4::jsonb, $5, $6)`,
    [
      action,
      opts.userId ?? null,
      opts.ip ?? null,
      opts.details !== undefined ? JSON.stringify(opts.details) : null,
      prevHash,
      hash,
    ]
  );
}
