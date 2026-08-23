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
const user = new VaultClient(API);

console.log(`\n[1] register admin + user`);
const rAdmin = await admin.register(`rot_adm_${ts}`, 'RotAdminMasterPw!1');
check('admin registered', rAdmin.status === 201 && rAdmin.json.user.role === 'admin', `${rAdmin.status}`);
const rUser = await user.register(`rot_usr_${ts}`, 'RotUserMasterPw!1');
check('user registered', rUser.status === 201, `${rUser.status}`);

console.log(`\n[2] fresh secret is readable (rotation not due)`);
const created = await admin.createSecret('RotationProbe', 'original_value');
check('create 201', created.status === 201, `${created.status}`);
const secretId = created.json.secret?.id;
check('got secret id', typeof secretId === 'string');
check('rotationDue false on create', created.json.secret.rotationDue === false, String(created.json.secret.rotationDue));
check('deadline in future', new Date(created.json.secret.rotationDueAt) > new Date());
const fresh = await admin.getSecret(secretId);
check('read before due -> 200', fresh.status === 200, `${fresh.status}`);
const freshPlain = await admin.decryptSecretBlob(fresh.json.secret.encryptedBlob);
check('value decrypts', freshPlain.value === 'original_value', JSON.stringify(freshPlain));

console.log(`\n[3] backdate the rotation deadline -> value hard-locked`);
psql(`UPDATE secrets SET rotation_due_at = now() - interval '1 day' WHERE id = '${secretId}'::uuid;`);
const list = await admin.listSecrets();
const listed = list.json.secrets?.find((s) => s.id === secretId);
check('list still returns metadata + rotationDue flag', list.status === 200 && listed?.rotationDue === true, `${list.status} ${JSON.stringify(listed)}`);
const locked = await admin.getSecret(secretId);
check('read past deadline -> 423 rotation_required', locked.status === 423 && locked.json.error === 'rotation_required', `${locked.status} ${JSON.stringify(locked.json)}`);

console.log(`\n[4] rotation via PUT unlocks the secret with a fresh value`);
const rotated = await admin.updateSecret(secretId, 'RotationProbe', 'rotated_value');
check('rotate (PUT) -> 200', rotated.status === 200, `${rotated.status}`);
check('deadline reset to future', new Date(rotated.json.secret.rotationDueAt) > new Date());
check('rotationDue flag false again', rotated.json.secret.rotationDue === false, String(rotated.json.secret.rotationDue));
const after = await admin.getSecret(secretId);
check('read after rotation -> 200', after.status === 200, `${after.status}`);
const afterPlain = await admin.decryptSecretBlob(after.json.secret.encryptedBlob);
check('new value decrypts client-side', afterPlain.value === 'rotated_value', JSON.stringify(afterPlain));

console.log(`\n[5] sharing a stale secret is refused too`);
const s2 = await admin.createSecret('StaleShare', 'stale_value');
check('second secret created', s2.status === 201);
const s2Id = s2.json.secret?.id;
psql(`UPDATE secrets SET rotation_due_at = now() - interval '1 day' WHERE id = '${s2Id}'::uuid;`);
const shareBlocked = await admin.shareSecret(s2Id, user.profile.id, 'StaleShare', 'stale_value');
check('share while overdue -> 423', shareBlocked.status === 423 && shareBlocked.json.error === 'rotation_required', `${shareBlocked.status} ${JSON.stringify(shareBlocked.json)}`);
const rot2 = await admin.updateSecret(s2Id, 'StaleShare', 'stale_value');
check('rotated second secret', rot2.status === 200);
const shareOk = await admin.shareSecret(s2Id, user.profile.id, 'StaleShare', 'stale_value');
check('share after rotation -> 201', shareOk.status === 201, `${shareOk.status} ${JSON.stringify(shareOk.json)}`);
const sh = await user.sharedWithMe();
check('recipient sees the fresh share', sh.status === 200 && sh.json.shares.length === 1, `${sh.json.shares?.length}`);

console.log(`\nResult: ${passed} passed, ${failed} failed`);
process.exit(failed === 0 ? 0 : 1);
