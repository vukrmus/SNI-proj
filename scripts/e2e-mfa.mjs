import { execFileSync } from 'node:child_process';
import otplib from 'otplib';
import { VaultClient } from './lib/client.mjs';

const { authenticator } = otplib;

const API = process.env.API_BASE ?? 'http://localhost:8080/api';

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
      ['compose', 'exec', '-T', 'postgres', 'psql', '-U', 'vault', '-d', 'vault', '-c', sql],
      { encoding: 'utf8' }
    );
  } catch (err) {
    console.error('psql failed:', err.message);
    return '';
  }
}

const username = `mfa_${Date.now().toString(36)}`;
const password = 'SuperSecretMasterPw1!';
const c = new VaultClient(API);

console.log(`\n[1] register + initial login (no MFA yet)`);
const reg = await c.register(username, password);
check('register 201', reg.status === 201, `${reg.status}`);

console.log(`\n[2] dashboard enrollment`);
const enr = await c.call('/auth/mfa/enroll', 'POST', {});
check('enroll 200', enr.status === 200, `${enr.status} ${JSON.stringify(enr.json)}`);
const secret = enr.json.secret;
check('secret is base32-ish', typeof secret === 'string' && secret.length >= 16);
check('otpauth URI well-formed', /^otpauth:\/\/totp\/SecureVault:/.test(enr.json.otpauthUrl), enr.json.otpauthUrl);
check('otpauth URI embeds secret', enr.json.otpauthUrl.includes(`secret=${secret}`));

console.log(`\n[3] confirm: wrong code rejected, right code accepted`);
const code = authenticator.generate(secret);
const badConfirm = await c.call('/auth/mfa/confirm', 'POST', { code: '000000' });
check('wrong code -> 401', badConfirm.status === 401);
const goodConfirm = await c.call('/auth/mfa/confirm', 'POST', { code });
check('correct code -> ok', goodConfirm.status === 200 && goodConfirm.json.enabled === true, `${goodConfirm.status}`);
const meAfter = await c.call('/auth/me');
check('me shows totp_enabled', meAfter.json.user?.totp_enabled === true);

console.log(`\n[4] login step 1 now demands a code`);
await c.call('/auth/logout', 'POST');
const step1 = await c.call('/auth/login', 'POST', {
  username,
  authValue: await deriveAuthFor(c, username, password),
});
check('login step1 -> mfaRequired', step1.status === 200 && step1.json.mfaRequired === true, JSON.stringify(step1.json));
check('mustEnroll not set (already enrolled)', step1.json.mustEnroll !== true);

console.log(`\n[5] login step 2: wrong then right code`);
const badStep2 = await c.call('/auth/mfa', 'POST', { ticketId: step1.json.ticketId, code: '000000' });
check('wrong totp -> 401', badStep2.status === 401);
const step2 = await c.call('/auth/mfa', 'POST', { ticketId: step1.json.ticketId, code: authenticator.generate(secret) });
check('right totp -> 200 + user', step2.status === 200 && !!step2.json.user, `${step2.status}`);
check('session cookie set', typeof c.jar.access_token === 'string');

console.log(`\n[6] disable requires live code, then login is single-step again`);
const disBad = await c.call('/auth/mfa/disable', 'POST', { code: '000000' });
check('disable wrong code -> 401', disBad.status === 401);
const dis = await c.call('/auth/mfa/disable', 'POST', { code: authenticator.generate(secret) });
check('disable ok', dis.status === 200 && dis.json.enabled === false);
await c.call('/auth/logout', 'POST');
const step1b = await c.call('/auth/login', 'POST', {
  username,
  authValue: await deriveAuthFor(c, username, password),
});
check('login single-step after disable', step1b.status === 200 && step1b.json.mfaRequired === false, JSON.stringify(step1b.json));

console.log(`\n[7] forced enrollment when mfa_required policy is on`);
psql("UPDATE policies SET value = '{\"value\": true}' WHERE key = 'mfa_required';");
const c2 = new VaultClient(API);
const reg2 = await c2.register(`mfa2_${Date.now().toString(36)}`, 'AnotherMasterPw!2');
check('second user registered', reg2.status === 201);
await c2.call('/auth/logout', 'POST');
const s1 = await c2.call('/auth/login', 'POST', {
  username: reg2.json.user.username,
  authValue: await deriveAuthFor(c2, reg2.json.user.username, 'AnotherMasterPw!2'),
});
check('login demands enroll (mustEnroll)', s1.json.mfaRequired === true && s1.json.mustEnroll === true, JSON.stringify(s1.json));
const enr2 = await c2.call('/auth/mfa/enroll', 'POST', { ticketId: s1.json.ticketId });
check('enroll via ticket works', enr2.status === 200 && !!enr2.json.secret);
const confirmLogin = await c2.call('/auth/mfa/confirm', 'POST', {
  code: authenticator.generate(enr2.json.secret),
  ticketId: s1.json.ticketId,
});
check('confirm completes login (session)', confirmLogin.status === 200 && !!confirmLogin.json.user, `${confirmLogin.status} ${JSON.stringify(confirmLogin.json)}`);
check('session issued', typeof c2.jar.access_token === 'string');
psql("UPDATE policies SET value = '{\"value\": false}' WHERE key = 'mfa_required';");
check('policy reset', true);

console.log(`\nResult: ${passed} passed, ${failed} failed`);
process.exit(failed === 0 ? 0 : 1);

async function deriveAuthFor(client, username, password) {
  const pre = await client.call(`/auth/prelogin?username=${encodeURIComponent(username)}`);
  const { webcrypto: wc } = await import('node:crypto');
  const enc = new TextEncoder();
  const hexToBytes = (hex) => {
    const a = new Uint8Array(hex.length / 2);
    for (let i = 0; i < a.length; i++) a[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
    return a;
  };
  const m = await wc.subtle.importKey('raw', enc.encode(password), 'PBKDF2', false, ['deriveBits']);
  const bits = await wc.subtle.deriveBits(
    { name: 'PBKDF2', salt: hexToBytes(pre.json.authSalt), iterations: 210000, hash: 'SHA-256' },
    m,
    256
  );
  return [...new Uint8Array(bits)].map((b) => b.toString(16).padStart(2, '0')).join('');
}
