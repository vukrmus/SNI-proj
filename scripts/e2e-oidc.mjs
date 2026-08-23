import { execFileSync } from 'node:child_process';
import { VaultClient } from './lib/client.mjs';

const KC = 'http://localhost:8081';
const GATEWAY = 'http://localhost:8080/api';
const APP = 'http://localhost:5173';
const OIDC_USER = 'oidc-demo';
const OIDC_PASS = 'OidcDemo123!';
const LOCAL_OIDC_USERNAME = 'oidc.oidc-demo';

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

function makeJar() {
  return new Map();
}
function jarHeader(jar) {
  return Array.from(jar.entries())
    .map(([k, v]) => `${k}=${v}`)
    .join('; ');
}
function absorb(jar, res) {
  for (const line of res.headers.getSetCookie?.() ?? []) {
    const [pair] = line.split(';');
    const eq = pair.indexOf('=');
    jar.set(pair.slice(0, eq).trim(), pair.slice(eq + 1).trim());
  }
}
async function raw(method, url, jar, { body, contentType } = {}) {
  const res = await fetch(url, {
    method,
    redirect: 'manual',
    headers: {
      ...(jar.size ? { Cookie: jarHeader(jar) } : {}),
      ...(contentType ? { 'Content-Type': contentType } : {}),
    },
    body,
  });
  absorb(jar, res);
  const text = await res.text();
  return { status: res.status, location: res.headers.get('location'), text };
}
function resolve(base, loc) {
  if (!loc) return null;
  if (/^https?:\/\//.test(loc)) return loc;
  try {
    return new URL(loc, base).toString();
  } catch {
    return null;
  }
}

function extractForm(html) {
  const form = html.match(/<form[^>]*action="([^"]+)"[^>]*>/);
  if (!form) throw new Error('keycloak login form not found');
  const action = form[1].replaceAll('&amp;', '&');
  const inputs = {};
  const re = /<input[^>]*name="([^"]+)"[^>]*>/g;
  let m;
  while ((m = re.exec(html)) !== null) {
    const name = m[1];
    const value = m[0].match(/value="([^"]*)"/)?.[1] ?? '';
    inputs[name] = value;
  }
  return { action, inputs };
}

async function oidcLogin(jar) {
  const init = await raw('GET', `${GATEWAY}/auth/oidc/login`, jar);
  if (init.status !== 302) return { error: `init status ${init.status}` };
  const authorize = resolve(KC, init.location);
  if (!authorize) return { error: 'no authorize url' };

  let res = await raw('GET', authorize, jar);
  let loginUrl = resolve(authorize, res.location);
  let html = res.text;
  if (loginUrl) {
    const page = await raw('GET', loginUrl, jar);
    loginUrl = page.location ? resolve(loginUrl, page.location) : loginUrl;
    html = page.text;
    if (loginUrl && page.location) {
      const page2 = await raw('GET', loginUrl, jar);
      html = page2.text;
    }
  }

  const { action, inputs } = extractForm(html);
  const actionUrl = resolve(KC, action);

  const form = new URLSearchParams();
  for (const [k, v] of Object.entries(inputs)) form.set(k, v);
  form.set('username', OIDC_USER);
  form.set('password', OIDC_PASS);

  res = await raw('POST', actionUrl, jar, {
    body: form.toString(),
    contentType: 'application/x-www-form-urlencoded',
  });

  let target = resolve(actionUrl, res.location);
  let depth = 0;
  while (res.location && !target.startsWith(APP) && depth < 6) {
    res = await raw('GET', target, jar);
    target = resolve(target, res.location);
    depth++;
  }
  if (!target || !target.startsWith(`${APP}/api/auth/oidc/callback`)) {
    return { error: `no callback redirect (last: ${target ?? res.location})` };
  }

  const cb = await raw('GET', target, jar);
  return {
    error: cb.status === 302 ? null : `callback status ${cb.status}`,
    finalLocation: cb.location,
    cookies: jar,
  };
}

console.log(`\n[0] pre-register a normal admin (so the OIDC user is a developer)`);
const admin = new VaultClient(GATEWAY);
const adminName = `adm_${Date.now().toString(36)}`;
const ra = await admin.register(adminName, 'AdminMasterPw!123');
check('admin registered', ra.status === 201 && ra.json.user.role === 'admin');

console.log(`\n[1] OIDC login flow (Keycloak form simulation)`);
const jar = makeJar();
const first = await oidcLogin(jar);
check('login completes with callback redirect', first.error === null, first.error ?? '');
check('callback bounces back to SPA with oidc=success', (first.finalLocation ?? '').includes('oidc=success'), first.finalLocation ?? '');
check('session cookies issued', jar.has('access_token') && jar.has('refresh_token'));

console.log(`\n[2] /auth/me returns the OIDC-linked account (no master password yet)`);
const me = await fetch(`${GATEWAY}/auth/me`, { headers: { Cookie: jarHeader(jar) } });
const meJson = await me.json();
check('me 200', me.status === 200);
check('has oidcSub', typeof meJson.user?.oidcSub === 'string' && meJson.user.oidcSub.length > 0);
check('role developer (second account)', meJson.user?.role === 'developer');
check('masterSalt null -> setup pending', meJson.user?.masterSalt === null);

console.log(`\n[3] password prelogin for this username -> 409 setup pending`);
const pre = await fetch(`${GATEWAY}/auth/prelogin?username=${encodeURIComponent(meJson.user.username)}`);
const preJson = await pre.json();
check('prelogin 409 oidc_setup_pending', pre.status === 409 && preJson.error === 'oidc_setup_pending');

console.log(`\n[4] OIDC developer cannot reach admin endpoints`);
const forbid = await fetch(`${GATEWAY}/admin/users`, { headers: { Cookie: jarHeader(jar) } });
check('admin/users -> 403', forbid.status === 403);

console.log(`\n[5] first-login master-password setup`);
const oidc = new VaultClient(GATEWAY);
oidc.jar = Object.fromEntries(jar.entries());
const setup = await oidc.oidcSetup('OidcUserMasterPw!1');
check('setup 200', setup.status === 200, `${setup.status} ${JSON.stringify(setup.json)}`);
check('masterSalt now set', typeof setup.json.user?.masterSalt === 'string');
const me2 = await fetch(`${GATEWAY}/auth/me`, { headers: { Cookie: jarHeader(jar) } });
const me2Json = await me2.json();
check('me reflects setup', me2Json.user?.masterSalt !== null);

console.log(`\n[6] account now works via normal password login too`);
const pwClient = new VaultClient(GATEWAY);
const login = await pwClient.login(meJson.user.username, 'OidcUserMasterPw!1');
check('password login 200', login.status === 200, `${login.status}`);
check('same oidc user id', login.json.user?.id === meJson.user.id);
const secret = await pwClient.createSecret('ViaPassword', 'abc123');
check('can create a secret after setup', secret.status === 201);

console.log(`\n[7] second OIDC login maps to the SAME account (no duplicate)`);
const jar2 = makeJar();
const second = await oidcLogin(jar2);
check('re-login completes', second.error === null, second.error ?? '');
const me3 = await fetch(`${GATEWAY}/auth/me`, { headers: { Cookie: jarHeader(jar2) } });
const me3Json = await me3.json();
check('same user id on re-login', me3Json.user?.id === meJson.user.id);

async function captureOwnCallbackUrl(jar) {
  const init = await raw('GET', `${GATEWAY}/auth/oidc/login`, jar);
  if (init.status !== 302) throw new Error(`init status ${init.status}`);
  const authorize = resolve(KC, init.location);

  let res = await raw('GET', authorize, jar);
  let loginUrl = resolve(authorize, res.location);
  let html = res.text;
  if (loginUrl) {
    const page = await raw('GET', loginUrl, jar);
    loginUrl = page.location ? resolve(loginUrl, page.location) : loginUrl;
    html = page.text;
    if (loginUrl && page.location) {
      const page2 = await raw('GET', loginUrl, jar);
      html = page2.text;
    }
  }

  const { action, inputs } = extractForm(html);
  const actionUrl = resolve(KC, action);
  const form = new URLSearchParams();
  for (const [k, v] of Object.entries(inputs)) form.set(k, v);
  form.set('username', OIDC_USER);
  form.set('password', OIDC_PASS);

  res = await raw('POST', actionUrl, jar, {
    body: form.toString(),
    contentType: 'application/x-www-form-urlencoded',
  });

  let target = resolve(actionUrl, res.location);
  let depth = 0;
  while (res.location && !target.startsWith(APP) && depth < 6) {
    res = await raw('GET', target, jar);
    target = resolve(target, res.location);
    depth++;
  }
  return target;
}

console.log(`\n[8] login CSRF: attacker's callback link fails in victim's browser`);
{
  const attackerJar = makeJar();
  const cbUrl = await captureOwnCallbackUrl(attackerJar);
  check(
    'attacker captured own unconsumed callback url',
    !!cbUrl && cbUrl.includes('/api/auth/oidc/callback') && cbUrl.includes('code='),
    cbUrl ?? 'none'
  );
  check('attacker browser holds oidc_state cookie', attackerJar.has('oidc_state'));

  const victimJar = makeJar();
  const stolen = await raw('GET', cbUrl, victimJar);
  let stolenBody = {};
  try {
    stolenBody = JSON.parse(stolen.text ?? '{}');
  } catch {
    void 0;
  }
  check(
    "stolen link in victim's browser -> 400 invalid_state",
    stolen.status === 400 && stolenBody.error === 'invalid_state',
    `${stolen.status} ${stolen.text?.slice(0, 80)}`
  );

  const legit = await raw('GET', cbUrl, attackerJar);
  check(
    'same link in legit browser -> 302 success',
    legit.status === 302 && (legit.location ?? '').includes('oidc=success'),
    `${legit.status} ${(legit.location ?? '').slice(0, 80)}`
  );
}

console.log(`\n[8] cleanup: remove test-created accounts so none are left behind`);
psql(
  `UPDATE policies SET updated_by = NULL WHERE updated_by IN
   (SELECT id FROM users WHERE username IN ('${adminName}', '${LOCAL_OIDC_USERNAME}'));`
);
psql(`DELETE FROM users WHERE username IN ('${adminName}', '${LOCAL_OIDC_USERNAME}');`);
const remaining = psql(
  `SELECT count(*) FROM users WHERE username IN ('${adminName}', '${LOCAL_OIDC_USERNAME}');`
).trim();
check('no live test accounts remain', remaining === '0', `count=${remaining}`);

console.log(`\nResult: ${passed} passed, ${failed} failed`);
process.exit(failed === 0 ? 0 : 1);
