import { pool } from './db';

const HASH_INPUT =
  "$5 || '|' || $1 || '|' || COALESCE($2::text, '') || '|' || " +
  "COALESCE($4::jsonb::text, '') || '|' || " +
  "to_char(now(), 'YYYY-MM-DD\"T\"HH24:MI:SS.USOF')";

export async function addAudit(
  action: string,
  opts: { userId?: string; ip?: string; details?: unknown } = {}
): Promise<void> {
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    await client.query("SELECT pg_advisory_xact_lock(hashtext('audit_chain')::bigint)");
    const prev = await client.query('SELECT hash FROM audit_logs ORDER BY id DESC LIMIT 1');
    const prevHash = ((prev.rows[0] as { hash: string } | undefined)?.hash) ?? 'GENESIS';
    const detailsJson = opts.details !== undefined ? JSON.stringify(opts.details) : null;
    await client.query(
      `INSERT INTO audit_logs (action, user_id, ip, details, prev_hash, hash)
       VALUES ($1, $2::uuid, $3, $4::jsonb, $5,
         encode(digest(${HASH_INPUT}, 'sha256'), 'hex'))`,
      [action, opts.userId ?? null, opts.ip ?? null, detailsJson, prevHash]
    );
    await client.query('COMMIT');
  } catch (err) {
    await client.query('ROLLBACK').catch(() => {});
    throw err;
  } finally {
    client.release();
  }
}
