import { pool } from './db';

type PolicyValue = number | boolean;

export async function getPolicy(key: string, fallback: PolicyValue): Promise<PolicyValue> {
  const { rows } = await pool.query('SELECT value FROM policies WHERE key = $1', [key]);
  if (rows.length === 0) return fallback;
  const v = (rows[0] as { value: { value: PolicyValue } }).value;
  return v.value;
}

export async function getPolicyNumber(key: string, fallback: number): Promise<number> {
  const v = await getPolicy(key, fallback);
  return typeof v === 'number' ? v : fallback;
}

export async function getPolicyBool(key: string, fallback: boolean): Promise<boolean> {
  const v = await getPolicy(key, fallback);
  return typeof v === 'boolean' ? v : fallback;
}
