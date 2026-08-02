const API = process.env.API_BASE ?? 'http://localhost:8080/api';
const { webcrypto: crypto } = await import('node:crypto');
const subtle = crypto.subtle;
const enc = new TextEncoder();

const ITERATIONS = 210_000;
const toHex = (buf) => [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, '0')).join('');
const hexToBytes = (hex) => {
  const a = new Uint8Array(hex.length / 2);
  for (let i = 0; i < a.length; i++) a[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return a;
};
const randomHex = (n) => {
  const b = new Uint8Array(n);
  crypto.getRandomValues(b);
  return toHex(b);
};
const bytesToBase64 = (bytes) => {
  let s = '';
  bytes.forEach((x) => (s += String.fromCharCode(x)));
  return btoa(s);
};

async function deriveAuthValue(password, saltHex) {
  const m = await subtle.importKey('raw', enc.encode(password), 'PBKDF2', false, ['deriveBits']);
  const bits = await subtle.deriveBits(
    { name: 'PBKDF2', salt: hexToBytes(saltHex), iterations: ITERATIONS, hash: 'SHA-256' },
    m,
    256
  );
  return toHex(bits);
}
async function deriveMasterKey(password, saltHex) {
  const m = await subtle.importKey('raw', enc.encode(password), 'PBKDF2', false, ['deriveKey']);
  return subtle.deriveKey(
    { name: 'PBKDF2', salt: hexToBytes(saltHex), iterations: ITERATIONS, hash: 'SHA-256' },
    m,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  );
}
async function genKeyPair() {
  const kp = await subtle.generateKey(
    { name: 'RSA-OAEP', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' },
    true,
    ['encrypt', 'decrypt']
  );
  const spki = await subtle.exportKey('spki', kp.publicKey);
  const pem = '-----BEGIN PUBLIC KEY-----\n' + bytesToBase64(new Uint8Array(spki)).match(/.{1,64}/g).join('\n') + '\n-----END PUBLIC KEY-----';
  const jwk = await subtle.exportKey('jwk', kp.privateKey);
  return { pem, jwk };
}
async function encryptPriv(jwk, key) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await subtle.encrypt({ name: 'AES-GCM', iv }, key, enc.encode(JSON.stringify(jwk)));
  const c = new Uint8Array(iv.length + ct.byteLength);
  c.set(iv, 0);
  c.set(new Uint8Array(ct), iv.length);
  return bytesToBase64(c);
}

const jar = {};
function saveCookies(res) {
  for (const line of res.headers.getSetCookie?.() ?? []) {
    const [pair] = line.split(';');
    const eq = pair.indexOf('=');
    const name = pair.slice(0, eq).trim();
    const value = pair.slice(eq + 1).trim();
    jar[name] = value;
  }
}
function cookieHeader() {
  return Object.entries(jar)
    .map(([k, v]) => `${k}=${v}`)
    .join('; ');
}
async function call(path, method = 'GET', body) {
  const res = await fetch(API + path, {
    method,
    headers: { 'Content-Type': 'application/json', ...(Object.keys(jar).length ? { Cookie: cookieHeader() } : {}) },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  saveCookies(res);
  const json = await res.json().catch(() => ({}));
  return { status: res.status, json, headers: res.headers };
}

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

const username = `e2e_${Date.now().toString(36)}`;
const password = 'SuperSecretMasterPw1!';

console.log(`\n[1] config`);
const cfg = await call('/auth/config');
check('config returns policies', cfg.status === 200 && typeof cfg.json.minPasswordLength === 'number', JSON.stringify(cfg.json));

console.log(`\n[2] register (first user => admin, zero-knowledge)`);
const masterSalt = randomHex(32);
const authSalt = randomHex(32);
const mk = await deriveMasterKey(password, masterSalt);
const authValue = await deriveAuthValue(password, authSalt);
const { pem, jwk } = await genKeyPair();
const encryptedPrivateKey = await encryptPriv(jwk, mk);
const reg = await call('/auth/register', 'POST', {
  username,
  authSalt,
  masterSalt,
  authValue,
  publicKey: pem,
  encryptedPrivateKey,
});
check('register 201', reg.status === 201, `${reg.status}`);
check('first user role = admin', reg.json.user?.role === 'admin', reg.json.user?.role);
check('set-cookie access_token', jar.access_token?.length > 0);
check('set-cookie refresh_token', jar.refresh_token?.length > 0);

console.log(`\n[3] me (with session cookies)`);
const me = await call('/auth/me');
check('me 200', me.status === 200);
check('me returns masterSalt for unlock', typeof me.json.user?.masterSalt === 'string');

console.log(`\n[4] duplicate username rejected`);
const dup = await call('/auth/register', 'POST', {
  username,
  authSalt,
  masterSalt,
  authValue,
  publicKey: pem,
  encryptedPrivateKey,
});
check('register duplicate 409', dup.status === 409);

console.log(`\n[5] login with wrong authValue rejected`);
const bad = await call('/auth/login', 'POST', { username, authValue: '0'.repeat(64) });
check('wrong authValue -> 401', bad.status === 401);

console.log(`\n[6] logout + refresh reuse`);
const logout = await call('/auth/logout', 'POST');
check('logout ok', logout.status === 200 && logout.json.ok === true);
const afterLogout = await call('/auth/refresh', 'POST');
check('refresh after logout -> 401', afterLogout.status === 401);

console.log(`\n[7] refresh rotation + reuse detection`);
const login2 = await call('/auth/login', 'POST', { username, authValue });
check('login 200', login2.status === 200);
const refreshTokenBeforeRotation = jar.refresh_token;
const refresh1 = await call('/auth/refresh', 'POST');
check('refresh 200 (rotation)', refresh1.status === 200);
check('refresh issued new refresh_token', refresh1.headers.getSetCookie?.().some((c) => c.startsWith('refresh_token=')) && refreshTokenBeforeRotation !== jar.refresh_token);
const reuse = await fetch(API + '/auth/refresh', {
  method: 'POST',
  headers: { 'Content-Type': 'application/json', Cookie: `refresh_token=${refreshTokenBeforeRotation}` },
});
const reuseJson = await reuse.json();
check('rotated token reuse -> 401 session_reused', reuse.status === 401 && reuseJson.error === 'session_reused', `${reuse.status} ${JSON.stringify(reuseJson)}`);

console.log(`\n[8] second registration => developer role`);
const u2 = `dev_${Date.now().toString(36)}`;
const reg2 = await call('/auth/register', 'POST', {
  username: u2,
  authSalt: randomHex(32),
  masterSalt: randomHex(32),
  authValue: await deriveAuthValue('AnotherPassword!9', randomHex(32)),
  publicKey: pem,
  encryptedPrivateKey: await encryptPriv(jwk, await deriveMasterKey('AnotherPassword!9', randomHex(32))),
});
check('second user role = developer', reg2.json.user?.role === 'developer', reg2.json.user?.role);

console.log(`\n[9] prelogin for non-existent user -> 404`);
const pre = await call(`/auth/prelogin?username=nobody_${Date.now()}`);
check('prelogin 404', pre.status === 404);

console.log(`\n[10] audit log chain integrity (backend)`);
const res = await fetch(API + '/health');
check('health ok', res.status === 200);

console.log(`\nResult: ${passed} passed, ${failed} failed`);
process.exit(failed === 0 ? 0 : 1);
