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

const ts = Date.now().toString(36);
const lead = new VaultClient(API);
const dev = new VaultClient(API);
const dev2 = new VaultClient(API);

console.log(`\n[1] register admin (owner) + two developers`);
const rLead = await lead.register(`lead_${ts}`, 'SuperSecretMasterPw1!');
check('admin registered', rLead.status === 201 && rLead.json.user.role === 'admin');
const rDev = await dev.register(`dev_${ts}`, 'DevMasterPw!123');
const rDev2 = await dev2.register(`dev2_${ts}`, 'DevMasterPw!123');
check('developers registered', rDev.status === 201 && rDev2.status === 201);

console.log(`\n[2] owner creates a secret`);
const created = await lead.createSecret('CI Credentials', 'token_super_secret_xyz');
check('create 201', created.status === 201);
const secretId = created.json.secret.id;

console.log(`\n[3] search + fetch public key`);
const found = await lead.searchUsers('dev_');
check('search finds developers', found.status === 200 && found.json.users.some((u) => u.username === `dev_${ts}`));
const devRow = found.json.users.find((u) => u.username === `dev_${ts}`);
const pk = await lead.getPublicKey(devRow.id);
check('public key PEM fetched', pk.status === 200 && pk.json.publicKey.startsWith('-----BEGIN PUBLIC KEY-----'));

console.log(`\n[4] share (hybrid: AES-GCM + RSA-OAEP wrap)`);
const shared = await lead.shareSecret(secretId, devRow.id, 'CI Credentials', 'token_super_secret_xyz');
check('share 201', shared.status === 201, `${shared.status} ${JSON.stringify(shared.json)}`);
check('server stores no plaintext in share', !JSON.stringify(shared.json).includes('token_super_secret_xyz'));

console.log(`\n[5] recipient lists + decrypts the shared secret`);
const sh = await dev.sharedWithMe();
check('shared-with-me 200', sh.status === 200);
check('recipient sees 1 share', sh.json.shares?.length === 1, `${sh.json.shares?.length}`);
const plain = await dev.decryptShare(sh.json.shares[0].encryptedBlob);
check('recipient decrypts name+value', plain.name === 'CI Credentials' && plain.value === 'token_super_secret_xyz', JSON.stringify(plain));

console.log(`\n[6] another user does NOT see the share`);
const sh2 = await dev2.sharedWithMe();
check('unrelated user sees 0 shares', sh2.json.shares?.length === 0);

console.log(`\n[7] owner lists recipients + revoke`);
const shares = await lead.listShares(secretId);
check('owner lists 1 recipient', shares.json.shares?.length === 1 && shares.json.shares[0].username === `dev_${ts}`);
const revoke = await lead.revokeShare(secretId, devRow.id);
check('revoke ok', revoke.status === 200 && revoke.json.ok === true);
const sh3 = await dev.sharedWithMe();
check('recipient sees 0 after revoke', sh3.json.shares?.length === 0);

console.log(`\n[8] RBAC: a developer cannot share (only owner with team_lead/admin)`);
const devSecret = await dev.createSecret('Dev Only', 'dev_secret');
check('developer created own secret', devSecret.status === 201);
const forbidden = await dev.shareSecret(devSecret.json.secret.id, rDev2.json.user.id, 'Dev Only', 'dev_secret');
check('developer share -> 403', forbidden.status === 403, `${forbidden.status} ${JSON.stringify(forbidden.json)}`);

console.log(`\n[9] owner (admin/team_lead) can share the same secret with multiple recipients`);
const secondShare = await lead.shareSecret(secretId, rDev2.json.user.id, 'CI Credentials', 'token_super_secret_xyz');
check('second recipient share 201', secondShare.status === 201, `${secondShare.status}`);
const sh4 = await dev2.sharedWithMe();
check('dev2 decrypts it', (await dev2.decryptShare(sh4.json.shares[0].encryptedBlob)).value === 'token_super_secret_xyz');

console.log(`\n[10] share to non-existent user -> 404, share with self -> 400`);
const badPk = await lead.getPublicKey('00000000-0000-0000-0000-000000000000');
check('non-existent public-key -> 404', badPk.status === 404);
const self = await lead.shareSecret(secretId, rLead.json.user.id, 'x', 'y');
check('share with self -> 400', self.status === 400, `${self.status} ${JSON.stringify(self.json)}`);

console.log(`\nResult: ${passed} passed, ${failed} failed`);
process.exit(failed === 0 ? 0 : 1);
