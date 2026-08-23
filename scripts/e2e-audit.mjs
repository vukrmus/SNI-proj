import { execFileSync } from 'node:child_process';
import { VaultClient } from './lib/client.mjs';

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
      ['compose', 'exec', '-T', 'postgres', 'psql', '-U', 'vault', '-d', 'vault', '-tA', '-c', sql],
      { encoding: 'utf8' }
    );
  } catch (err) {
    console.error('psql failed:', err.message);
    return '';
  }
}

const ts = Date.now().toString(36);
const admin = new VaultClient(API);
const dev = new VaultClient(API);

console.log(`\n[1] register admin + developer`);
const rAdmin = await admin.register(`aud_adm_${ts}`, 'AudAdminMasterPw!1');
check('admin registered', rAdmin.status === 201 && rAdmin.json.user.role === 'admin', `${rAdmin.status}`);
const rDev = await dev.register(`aud_dev_${ts}`, 'AudDevMasterPw!1');
check('developer registered', rDev.status === 201 && rDev.json.user.role === 'developer', `${rDev.status}`);

console.log(`\n[2] fresh chain verifies clean`);
const v1 = await admin.call('/admin/audit/verify');
check('verify 200 + valid', v1.status === 200 && v1.json.valid === true, `${v1.status} ${JSON.stringify(v1.json)}`);
check('chain has entries', v1.json.total >= 4, `total=${v1.json.total}`);
check('genesis anchored + lastHash returned', v1.json.lastHash && v1.json.lastHash.length === 64, String(v1.json.lastHash));

console.log(`\n[3] RBAC: only admins may verify`);
const forbid = await dev.call('/admin/audit/verify');
check('developer verify -> 403', forbid.status === 403, `${forbid.status}`);

console.log(`\n[4] more activity then verify again`);
const s = await admin.createSecret('AuditProbe', 'probe_value');
check('secret created', s.status === 201);
const got = await admin.getSecret(s.json.secret.id);
check('secret read ok', got.status === 200);
const v2 = await admin.call('/admin/audit/verify');
check('still valid after activity', v2.status === 200 && v2.json.valid === true && v2.json.total > v1.json.total, `${v2.json.total} > ${v1.json.total}`);

console.log(`\n[5] tamper detection: corrupt the tail hash, verify flags it, restore`);
const psqlId = psql('SELECT max(id) FROM audit_logs;').trim();
check('got tail audit id from DB', /^\d+$/.test(psqlId), psqlId);
const tamperedId = Number(psqlId);
psql(`UPDATE audit_logs SET hash = repeat('0', 64) WHERE id = ${tamperedId};`);
const v3 = await admin.call('/admin/audit/verify');
check('tampered chain -> invalid', v3.status === 200 && v3.json.valid === false, `${v3.status} ${JSON.stringify(v3.json)}`);
check('points at the tampered entry', v3.json.brokenAtId === tamperedId, `brokenAtId=${v3.json.brokenAtId}`);
psql(`DELETE FROM audit_logs WHERE id >= ${tamperedId};`);
const v4 = await admin.call('/admin/audit/verify');
check('chain valid again after cleanup', v4.status === 200 && v4.json.valid === true, `${v4.status} ${JSON.stringify(v4.json)}`);

console.log(`\nResult: ${passed} passed, ${failed} failed`);
process.exit(failed === 0 ? 0 : 1);
