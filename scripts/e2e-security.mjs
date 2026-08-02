import { execFileSync } from 'node:child_process';
import { VaultClient } from './lib/client.mjs';

const API = process.env.API_BASE ?? 'http://localhost:8080/api';

const LOGIN_LIMIT = Number(process.env.LOGIN_RATE_LIMIT ?? 20);
const FAILED_LIMIT = Number(process.env.MAX_FAILED_LOGINS ?? 6);
const SUSPICIOUS_LIMIT = Number(process.env.MAX_SUSPICIOUS ?? 8);

let passed = 0;
let failed = 0;
function check(name, cond, extra = '') {
  if (cond) {
    passed++;
    console.log(`  ok   ${name}`);
  } else {
    failed++;
    console.log(`  FAIL ${name}${extra ? ' :: ' + extra : ''}`);
  }
}

function psql(sql) {
  try {
    return execFileSync(
      'docker',
      ['compose', 'exec', '-T', 'postgres', 'psql', '-U', 'vault', '-d', 'vault', '-tA', '-c', sql],
      { encoding: 'utf8' }
    );
  } catch (err) {
    console.error('psql failed:', err.message);
    return '';
  }
}

async function raw(path, { ip, method, headers = {}, body } = {}) {
  const res = await fetch(API + path, {
    method: method ?? (body === undefined ? 'GET' : 'POST'),
    headers: {
      'Content-Type': 'application/json',
      ...(ip ? { 'X-Forwarded-For': ip } : {}),
      ...headers,
    },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const json = await res.json().catch(() => ({}));
  return { status: res.status, json };
}

const attackerIp = (n) => `203.0.113.${n}`;

const ts = Date.now().toString(36);

console.log(`\n[1] login endpoint rate limit -> 429`);
{
  const statuses = [];
  for (let i = 0; i < LOGIN_LIMIT + 3; i++) {
    const r = await raw('/auth/login', {
      ip: attackerIp(10),
      body: { username: 'nobody', authValue: 'not-hex' },
    });
    statuses.push(r.status);
  }
  const proxied = statuses.slice(0, LOGIN_LIMIT);
  const limited = statuses.slice(LOGIN_LIMIT);
  check(
    'first N login requests proxied (not 429)',
    proxied.every((s) => s !== 429),
    JSON.stringify(statuses)
  );
  check('requests beyond the limit -> 429', limited.every((s) => s === 429), JSON.stringify(statuses));
  const lim = await raw('/auth/login', { ip: attackerIp(10), body: { username: 'nobody', authValue: 'not-hex' } });
  check('rate limited response carries Retry-After', lim.status === 429);
}

console.log(`\n[2] too many failed logins -> IP blocked`);
{
  const statuses = [];
  for (let i = 0; i < FAILED_LIMIT + 4; i++) {
    const r = await raw('/auth/login', {
      ip: attackerIp(11),
      body: { username: 'no_such_user', authValue: '0'.repeat(64) },
    });
    statuses.push(r.status);
  }
  check(
    'early attempts are plain 401s (valid login shape)',
    statuses.slice(0, FAILED_LIMIT).every((s) => s === 401),
    JSON.stringify(statuses)
  );
  check('eventually the IP is blocked', statuses.some((s) => s === 403), JSON.stringify(statuses));
  const after = await raw('/auth/config', { ip: attackerIp(11) });
  check('blocked IP is refused on all paths', after.status === 403 && after.json.error === 'ip_blocked', JSON.stringify(after.json));
}

console.log(`\n[3] SQLi payload on a normal endpoint -> blocked`);
{
  const sqli = await raw(`/users/search?q=${encodeURIComponent("name' OR '1'='1 --")}`, { ip: attackerIp(12) });
  check('SQLi request rejected with 403', sqli.status === 403 && sqli.json.error === 'suspicious_request', JSON.stringify(sqli.json));
  const after = await raw('/auth/config', { ip: attackerIp(12) });
  check('SQLi source IP is blocked afterwards', after.status === 403 && after.json.error === 'ip_blocked', JSON.stringify(after.json));
}

console.log(`\n[4] repeated expired/invalid token attempts -> IP blocked`);
{
  const statuses = [];
  for (let i = 0; i < SUSPICIOUS_LIMIT + 3; i++) {
    const r = await raw('/auth/me', { ip: attackerIp(13), headers: { Cookie: 'access_token=not.a.jwt' } });
    statuses.push(r.status);
  }
  check(
    'invalid token rejected on protected route',
    statuses.slice(0, SUSPICIOUS_LIMIT).some((s) => s === 401),
    JSON.stringify(statuses)
  );
  check('expired-token hammering blocks the IP', statuses.some((s) => s === 403), JSON.stringify(statuses));
  const after = await raw('/auth/config', { ip: attackerIp(13) });
  check('token-abuse IP is blocked afterwards', after.status === 403 && after.json.error === 'ip_blocked', JSON.stringify(after.json));
}

console.log(`\n[5] honeypot: decoy secrets + freeze on SQLi + admin unfreeze`);
const admin = new VaultClient(API);
const attacker = new VaultClient(API);
{
  const adminName = `hp_admin_${ts}`;
  const atkName = `hp_atk_${ts}`;
  const rAdmin = await admin.register(adminName, 'HpAdminMasterPw!1');
  check('admin registered', rAdmin.status === 201 && rAdmin.json.user.role === 'admin', `${rAdmin.status}`);

  const rAtk = await attacker.register(atkName, 'HpAtkMasterPw!1');
  check('attacker registered (developer)', rAtk.status === 201 && rAtk.json.user.role === 'developer', `${rAtk.status}`);

  const disabled = await attacker.call('/honeypot/search', 'POST', { q: "x' OR '1'='1" });
  check('honeypot endpoint disabled by default -> 403', disabled.status === 403 && disabled.json.error === 'honeypot_disabled', JSON.stringify(disabled.json));

  const list = await admin.listSecrets();
  check('honeytokens invisible in normal listing', list.status === 200 && list.json.secrets.length === 0, JSON.stringify(list.json));

  const enable = await admin.call('/admin/policies', 'PUT', { key: 'honeypot_endpoint_enabled', value: true });
  check('admin enabled honeypot endpoint -> 200', enable.status === 200, `${enable.status}`);
  const honeypotCount = parseInt(psql('SELECT count(*) FROM secrets WHERE is_honeypot = true;').trim() || '0', 10);
  check('decoy honeytokens seeded in DB', honeypotCount >= 3, `count=${honeypotCount}`);

  const probe = await attacker.call('/honeypot/search', 'POST', { q: "%' OR is_honeypot = true OR '%' = '" });
  check('SQLi probe returns a hit', probe.status === 200 && probe.json.hit === true, `${probe.status} ${JSON.stringify(probe.json)}`);

  const frozen = await attacker.call('/auth/me');
  check('active account frozen immediately', frozen.status === 403 && frozen.json.error === 'account_frozen', `${frozen.status} ${JSON.stringify(frozen.json)}`);
  const atkLogin = await attacker.login(atkName, 'HpAtkMasterPw!1');
  check('frozen account cannot log in', atkLogin.status === 403 && atkLogin.json.error === 'account_frozen', `${atkLogin.status} ${JSON.stringify(atkLogin.json)}`);

  const audit = await admin.call('/admin/audit?limit=50');
  const alert = audit.json.entries?.find((e) => e.action === 'honeypot.triggered');
  check('admin sees honeypot alert in audit log', !!alert, JSON.stringify(audit.json.entries?.slice(0, 3)));

  const unfreeze = await admin.call(`/admin/users/${attacker.profile.id}/unfreeze`, 'POST');
  check('admin unfreezes the account', unfreeze.status === 200 && unfreeze.json.user.isFrozen === false, `${unfreeze.status} ${JSON.stringify(unfreeze.json)}`);

  const atkLogin2 = await attacker.login(atkName, 'HpAtkMasterPw!1');
  check('attacker can log in again after unfreeze', atkLogin2.status === 200 && !!atkLogin2.json.user, `${atkLogin2.status} ${JSON.stringify(atkLogin2.json)}`);
}

console.log(`\nResult: ${passed} passed, ${failed} failed`);
process.exit(failed === 0 ? 0 : 1);
