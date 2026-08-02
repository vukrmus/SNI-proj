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

const username = `sec_${Date.now().toString(36)}`;
const password = 'SuperSecretMasterPw1!';
const c = new VaultClient(API);

console.log(`\n[1] register`);
const reg = await c.register(username, password);
check('register 201', reg.status === 201, `${reg.status}`);

console.log(`\n[2] create secret (name + value encrypted before upload)`);
const created = await c.createSecret('DB Password', 'hunter2-secret');
check('create 201', created.status === 201, `${created.status} ${JSON.stringify(created.json)}`);
check('server returned no plaintext', typeof created.json.secret?.name === 'string' && !created.json.secret.name.includes('DB Password'));
check('server has no plaintext name/value', !JSON.stringify(created.json).includes('hunter2-secret'));
const secretId = created.json.secret?.id;
check('got secret id', typeof secretId === 'string');

console.log(`\n[3] list + decrypt name`);
const list = await c.listSecrets();
check('list 200', list.status === 200);
check('list has 1 secret', list.json.secrets?.length === 1, `${list.json.secrets?.length}`);
const plainName = await c.decryptSecretName(list.json.secrets[0].name);
check('name decrypts client-side', plainName === 'DB Password', plainName);
check('server-side stored name != plaintext', list.json.secrets[0].name !== 'DB Password');

console.log(`\n[4] read + decrypt value`);
const got = await c.getSecret(secretId);
check('read 200', got.status === 200);
const plain = await c.decryptSecretBlob(got.json.secret.encryptedBlob);
check('value decrypts to original', plain.value === 'hunter2-secret' && plain.name === 'DB Password', JSON.stringify(plain));

console.log(`\n[5] update (change value) -> fresh ciphertext`);
const oldBlob = got.json.secret.encryptedBlob;
const upd = await c.updateSecret(secretId, 'DB Password', 'new-hunter3');
check('update 200', upd.status === 200);
check('ciphertext changed (new IV)', upd.json.secret.encryptedBlob !== oldBlob);
const updPlain = await c.decryptSecretBlob(upd.json.secret.encryptedBlob);
check('updated value decrypts', updPlain.value === 'new-hunter3', updPlain.value);

console.log(`\n[6] rotation: PUT resets rotation_due_at + re-encrypts`);
const rot = await c.updateSecret(secretId, 'DB Password', 'new-hunter3');
check('rotation deadline in future', new Date(rot.json.secret.rotationDueAt) > new Date());
check('rotationDue flag false', rot.json.secret.rotationDue === false);

console.log(`\n[7] delete`);
const del = await c.deleteSecret(secretId);
check('delete 200', del.status === 200 && del.json.ok === true);
const after = await c.listSecrets();
check('list empty after delete', after.json.secrets?.length === 0);

console.log(`\n[8] auth enforcement (no cookies)`);
const anon = new VaultClient(API);
const unauth = await anon.call('/secrets');
check('unauthenticated list -> 401', unauth.status === 401);

console.log(`\n[9] ownership: other user cannot read/delete`);
const c2 = new VaultClient(API);
const reg2 = await c2.register(`sec2_${Date.now().toString(36)}`, 'AnotherMasterPw!2');
check('second user registered', reg2.status === 201);
const owned = await c.createSecret('Private', 'mine');
const others = await c2.getSecret(owned.json.secret.id);
check('foreign read -> 404', others.status === 404);
const foreignDel = await c2.deleteSecret(owned.json.secret.id);
check('foreign delete -> 404', foreignDel.status === 404);

console.log(`\nResult: ${passed} passed, ${failed} failed`);
process.exit(failed === 0 ? 0 : 1);
