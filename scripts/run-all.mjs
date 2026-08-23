import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import path from 'node:path';

const dir = path.dirname(fileURLToPath(import.meta.url));

const RESET_SQL = `
TRUNCATE users, audit_logs CASCADE;
INSERT INTO policies (key, value) VALUES
  ('min_password_length',       '{"value": 8}'),
  ('rotation_days',             '{"value": 90}'),
  ('session_duration_min',      '{"value": 60}'),
  ('access_token_ttl_sec',      '{"value": 900}'),
  ('mfa_required',              '{"value": false}'),
  ('honeypot_endpoint_enabled', '{"value": false}')
ON CONFLICT (key) DO NOTHING;
`;

const SUITES = [
  'e2e-auth.mjs',
  'e2e-mfa.mjs',
  'e2e-secrets.mjs',
  'e2e-sharing.mjs',
  'e2e-admin.mjs',
  'e2e-security.mjs',
  'e2e-rotation.mjs',
  'e2e-audit.mjs',
  'e2e-oidc.mjs',
];

function resetDb() {
  execFileSync(
    'docker',
    ['compose', 'exec', '-T', 'postgres', 'psql', '-U', 'vault', '-d', 'vault', '-c', RESET_SQL],
    { stdio: 'inherit' }
  );
  execFileSync('docker', ['compose', 'exec', '-T', 'redis', 'redis-cli', 'FLUSHALL'], { stdio: 'inherit' });
}

let allOk = true;
for (const suite of SUITES) {
  resetDb();
  console.log(`\n========== ${suite} ==========`);
  try {
    execFileSync('node', [path.join(dir, suite)], { stdio: 'inherit' });
    console.log(`========== ${suite} PASS ==========`);
  } catch {
    allOk = false;
    console.log(`========== ${suite} FAIL ==========`);
  }
}
console.log(`\nFull suite: ${allOk ? 'ALL PASSED' : 'SOME FAILED'}`);
process.exit(allOk ? 0 : 1);
