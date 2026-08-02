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
const admin = new VaultClient(API);
const dev1 = new VaultClient(API);
const dev2 = new VaultClient(API);

console.log(`\n[1] register admin + two developers`);
await admin.register(`adm_${ts}`, 'AdminMasterPw!123');
const r1 = await dev1.register(`dev1_${ts}`, 'DevMasterPw!123');
const r2 = await dev2.register(`dev2_${ts}`, 'DevMasterPw!123');
check('roles assigned', admin.profile.role === 'admin' && r1.json.user.role === 'developer' && r2.json.user.role === 'developer');

console.log(`\n[2] RBAC: developer cannot reach admin endpoints`);
const forbidUsers = await dev1.call('/admin/users');
const forbidPolicies = await dev1.call('/admin/policies');
check('admin/users as developer -> 403', forbidUsers.status === 403);
check('admin/policies as developer -> 403', forbidPolicies.status === 403);

console.log(`\n[3] admin lists users`);
const list = await admin.call('/admin/users');
check('list 200 + 3 users', list.status === 200 && list.json.users.length === 3, JSON.stringify(list.json.users?.length));
check('list hides secrets (no master material)', !JSON.stringify(list.json).includes('masterSalt'));

console.log(`\n[4] promote developer -> team_lead, then demote`);
const dev1Id = dev1.profile.id;
const promote = await admin.call(`/admin/users/${dev1Id}/role`, 'PUT', { role: 'team_lead' });
check('promote 200', promote.status === 200 && promote.json.user.role === 'team_lead');
const dev2Id = dev2.profile.id;
const promote2 = await admin.call(`/admin/users/${dev2Id}/role`, 'PUT', { role: 'team_lead' });
const demote2 = await admin.call(`/admin/users/${dev2Id}/role`, 'PUT', { role: 'developer' });
check('admin can demote other admin-track roles', demote2.status === 200);

console.log(`\n[5] promoted team_lead can now share (after token refresh)`);
const secret = await dev1.createSecret('SharedByLead', 'lead_value');
check('team_lead created secret', secret.status === 201);
await dev1.refresh();
const share = await dev1.shareSecret(secret.json.secret.id, dev2Id, 'SharedByLead', 'lead_value');
check('team_lead share -> 201', share.status === 201, `${share.status} ${JSON.stringify(share.json)}`);
const sh = await dev2.sharedWithMe();
check('recipient received it', sh.json.shares.length === 1);

console.log(`\n[6] demote back to developer -> sharing refused again`);
const demote = await admin.call(`/admin/users/${dev1Id}/role`, 'PUT', { role: 'developer' });
check('demote 200', demote.status === 200 && demote.json.user.role === 'developer');
await dev1.refresh();
const share2 = await dev1.shareSecret(secret.json.secret.id, dev2Id, 'SharedByLead', 'lead_value');
check('developer share -> 403', share2.status === 403, `${share2.status}`);

console.log(`\n[7] guards: self role change, invalid role, unknown user`);
const selfChange = await admin.call(`/admin/users/${admin.profile.id}/role`, 'PUT', { role: 'developer' });
check('cannot change own role -> 400', selfChange.status === 400);
const badRole = await admin.call(`/admin/users/${dev1Id}/role`, 'PUT', { role: 'root' });
check('invalid role -> 400', badRole.status === 400);
const missing = await admin.call('/admin/users/00000000-0000-0000-0000-000000000000/role', 'PUT', { role: 'team_lead' });
check('unknown user -> 404', missing.status === 404);

console.log(`\n[8] policy updates reflected in /auth/config`);
const p1 = await admin.call('/admin/policies', 'PUT', { key: 'min_password_length', value: 10 });
check('set min_password_length=10 -> 200', p1.status === 200);
const cfg = await admin.call('/auth/config');
check('config reflects 10', cfg.json.minPasswordLength === 10, String(cfg.json.minPasswordLength));
const tooSmall = await admin.call('/admin/policies', 'PUT', { key: 'min_password_length', value: 3 });
check('out-of-range -> 400', tooSmall.status === 400);
const unknown = await admin.call('/admin/policies', 'PUT', { key: 'not_a_policy', value: 1 });
check('unknown policy -> 400', unknown.status === 400);
const boolPolicy = await admin.call('/admin/policies', 'PUT', { key: 'mfa_required', value: true });
check('set mfa_required=true -> 200', boolPolicy.status === 200);
const cfg2 = await admin.call('/auth/config');
check('config reflects mfa_required', cfg2.json.mfaRequired === true);

console.log(`\n[9] admin can list policies`);
const plist = await admin.call('/admin/policies');
check('policies list 200 + 6 entries', plist.status === 200 && plist.json.policies.length === 6, `${plist.json.policies?.length}`);

console.log(`\nResult: ${passed} passed, ${failed} failed`);
process.exit(failed === 0 ? 0 : 1);
