import { describe, it, before, after, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import request from 'supertest';
import {
  getTestContext,
  resetDatabase,
  closeTestContext,
  createTestUser,
  getRefreshCookie,
} from './helpers/test-context.js';

const PASSWORD = 'Password123';

describe('RBAC: users and roles slices', () => {
  let app;

  before(async () => {
    ({ app } = await getTestContext());
  });

  beforeEach(async () => {
    await resetDatabase();
  });

  after(async () => {
    await closeTestContext();
  });

  async function login(email, password = PASSWORD) {
    const res = await request(app).post('/api/v1/auth/login').send({ email, password });
    assert.equal(res.status, 200, `login failed for ${email}: ${JSON.stringify(res.body)}`);
    return {
      accessToken: res.body.accessToken,
      cookie: getRefreshCookie(res),
      user: res.body.user,
      auth: { Authorization: `Bearer ${res.body.accessToken}` },
    };
  }

  async function createAdmin(email = 'admin@example.com') {
    await createTestUser({ email, roleName: 'admin', fullName: 'Admin User' });
    return login(email);
  }

  describe('authentication and permission guards', () => {
    it('requires authentication on every users and roles endpoint', async () => {
      const requests = [
        request(app).get('/api/v1/users'),
        request(app).get('/api/v1/users/00000000-0000-4000-8000-000000000000'),
        request(app).patch('/api/v1/users/00000000-0000-4000-8000-000000000000/role').send({ role: 'admin' }),
        request(app).patch('/api/v1/users/00000000-0000-4000-8000-000000000000/status').send({ isActive: false }),
        request(app).delete('/api/v1/users/00000000-0000-4000-8000-000000000000'),
        request(app).get('/api/v1/roles'),
        request(app).get('/api/v1/roles/permissions'),
        request(app).post('/api/v1/roles').send({ name: 'tester' }),
        request(app).patch('/api/v1/roles/1/permissions').send({ permissions: [] }),
      ];

      for (const res of await Promise.all(requests)) {
        assert.equal(res.status, 401);
        assert.equal(res.body.error.code, 'MISSING_ACCESS_TOKEN');
      }
    });

    it('denies a standard user every admin capability with 403', async () => {
      const admin = await createAdmin();
      const registered = await request(app).post('/api/v1/auth/register').send({
        email: 'alice@example.com',
        password: PASSWORD,
        fullName: 'Alice Smith',
      });
      const auth = { Authorization: `Bearer ${registered.body.accessToken}` };
      const aliceId = registered.body.user.id;

      const attempts = [
        request(app).get('/api/v1/users').set(auth),
        request(app).get(`/api/v1/users/${admin.user.id}`).set(auth),
        request(app).patch(`/api/v1/users/${aliceId}/role`).set(auth).send({ role: 'admin' }),
        request(app).patch(`/api/v1/users/${admin.user.id}/status`).set(auth).send({ isActive: false }),
        request(app).delete(`/api/v1/users/${admin.user.id}`).set(auth),
        request(app).get('/api/v1/roles').set(auth),
        request(app).get('/api/v1/roles/permissions').set(auth),
        request(app).post('/api/v1/roles').set(auth).send({ name: 'tester' }),
      ];

      for (const res of await Promise.all(attempts)) {
        assert.equal(res.status, 403);
        assert.equal(res.body.error.code, 'FORBIDDEN');
      }
    });

    it('lets a manager read users and roles but not modify anything', async () => {
      await createAdmin();
      await createTestUser({ email: 'manager@example.com', roleName: 'manager', fullName: 'Morgan Manager' });
      await createTestUser({ email: 'alice@example.com', fullName: 'Alice Smith' });
      const manager = await login('manager@example.com');

      const users = await request(app).get('/api/v1/users').set(manager.auth);
      assert.equal(users.status, 200);
      assert.equal(users.body.meta.total, 3);

      const oneUser = await request(app).get(`/api/v1/users/${manager.user.id}`).set(manager.auth);
      assert.equal(oneUser.status, 200);
      assert.equal(oneUser.body.user.email, 'manager@example.com');

      const roles = await request(app).get('/api/v1/roles').set(manager.auth);
      assert.equal(roles.status, 200);
      const managerRole = roles.body.roles.find((role) => role.name === 'manager');
      assert.deepEqual(managerRole.permissions, ['roles:read', 'users:read']);

      const permissions = await request(app).get('/api/v1/roles/permissions').set(manager.auth);
      assert.equal(permissions.status, 200);
      assert.equal(permissions.body.permissions.length, 6);

      const target = await createTestUser({ email: 'bob@example.com' });
      const writes = [
        request(app).patch(`/api/v1/users/${target.id}/role`).set(manager.auth).send({ role: 'manager' }),
        request(app).patch(`/api/v1/users/${target.id}/status`).set(manager.auth).send({ isActive: false }),
        request(app).delete(`/api/v1/users/${target.id}`).set(manager.auth),
        request(app).post('/api/v1/roles').set(manager.auth).send({ name: 'tester' }),
        request(app).patch(`/api/v1/roles/${managerRole.id}/permissions`).set(manager.auth).send({ permissions: [] }),
      ];

      for (const res of await Promise.all(writes)) {
        assert.equal(res.status, 403);
        assert.equal(res.body.error.code, 'FORBIDDEN');
      }
    });
  });

  describe('users slice', () => {
    it('lists, filters and paginates users without leaking secrets', async () => {
      const admin = await createAdmin();
      await createTestUser({ email: 'alice@example.com', fullName: 'Alice Anderson' });
      await createTestUser({ email: 'bob@example.com', fullName: 'Bob Brown' });
      await createTestUser({ email: 'carol@example.com', fullName: 'Carol Clark', roleName: 'manager' });
      await createTestUser({ email: 'dave@example.com', fullName: 'Dave Davis', isActive: false });

      const all = await request(app).get('/api/v1/users').set(admin.auth);
      assert.equal(all.status, 200);
      assert.equal(all.body.data.length, 5);
      assert.deepEqual(all.body.meta, { page: 1, limit: 20, total: 5, totalPages: 1 });
      for (const user of all.body.data) {
        assert.equal(user.password_hash, undefined);
        assert.equal(user.passwordHash, undefined);
        assert.equal(user.token_version, undefined);
        assert.ok(user.role);
      }

      const page2 = await request(app).get('/api/v1/users').query({ page: 2, limit: 2 }).set(admin.auth);
      assert.equal(page2.status, 200);
      assert.equal(page2.body.data.length, 2);
      assert.deepEqual(page2.body.meta, { page: 2, limit: 2, total: 5, totalPages: 3 });

      const byRole = await request(app).get('/api/v1/users').query({ role: 'MANAGER' }).set(admin.auth);
      assert.equal(byRole.status, 200);
      assert.deepEqual(byRole.body.data.map((user) => user.email), ['carol@example.com']);

      const inactive = await request(app).get('/api/v1/users').query({ isActive: 'false' }).set(admin.auth);
      assert.equal(inactive.status, 200);
      assert.deepEqual(inactive.body.data.map((user) => user.email), ['dave@example.com']);

      const byName = await request(app).get('/api/v1/users').query({ search: 'carol' }).set(admin.auth);
      assert.equal(byName.status, 200);
      assert.deepEqual(byName.body.data.map((user) => user.email), ['carol@example.com']);

      const byEmailDomain = await request(app).get('/api/v1/users').query({ search: 'example.com', role: 'user' }).set(admin.auth);
      assert.equal(byEmailDomain.status, 200);
      assert.equal(byEmailDomain.body.meta.total, 3);

      // LIKE wildcards in the search term are treated as literal characters.
      const wildcard = await request(app).get('/api/v1/users').query({ search: '%' }).set(admin.auth);
      assert.equal(wildcard.status, 200);
      assert.equal(wildcard.body.meta.total, 0);

      const invalidQuery = await request(app).get('/api/v1/users').query({ limit: 1000 }).set(admin.auth);
      assert.equal(invalidQuery.status, 400);
      assert.equal(invalidQuery.body.error.code, 'VALIDATION_ERROR');
    });

    it('fetches a single user and validates the id', async () => {
      const admin = await createAdmin();
      const alice = await createTestUser({ email: 'alice@example.com', fullName: 'Alice Anderson' });

      const found = await request(app).get(`/api/v1/users/${alice.id}`).set(admin.auth);
      assert.equal(found.status, 200);
      assert.equal(found.body.user.email, 'alice@example.com');
      assert.equal(found.body.user.role, 'user');

      const missing = await request(app).get('/api/v1/users/00000000-0000-4000-8000-000000000000').set(admin.auth);
      assert.equal(missing.status, 404);

      const invalid = await request(app).get('/api/v1/users/not-a-uuid').set(admin.auth);
      assert.equal(invalid.status, 400);
      assert.equal(invalid.body.error.code, 'VALIDATION_ERROR');

      // A malformed id on a guarded write route is rejected before reaching the service.
      const badWrite = await request(app).patch('/api/v1/users/not-a-uuid/role').set(admin.auth).send({ role: 'manager' });
      assert.equal(badWrite.status, 400);
    });

    it('applies role changes immediately to already-issued access tokens', async () => {
      const admin = await createAdmin();
      const registered = await request(app).post('/api/v1/auth/register').send({
        email: 'alice@example.com',
        password: PASSWORD,
        fullName: 'Alice Smith',
      });
      const aliceId = registered.body.user.id;
      const aliceAuth = { Authorization: `Bearer ${registered.body.accessToken}` };

      const before = await request(app).get('/api/v1/users').set(aliceAuth);
      assert.equal(before.status, 403);

      const promoted = await request(app).patch(`/api/v1/users/${aliceId}/role`).set(admin.auth).send({ role: 'MANAGER' });
      assert.equal(promoted.status, 200);
      assert.equal(promoted.body.user.role, 'manager');

      // Same access token, no re-login: permissions are resolved from the database on every request.
      const afterPromotion = await request(app).get('/api/v1/users').set(aliceAuth);
      assert.equal(afterPromotion.status, 200);

      const me = await request(app).get('/api/v1/auth/me').set(aliceAuth);
      assert.equal(me.status, 200);
      assert.equal(me.body.user.role, 'manager');
      assert.deepEqual(me.body.user.permissions, ['roles:read', 'users:read']);

      const demoted = await request(app).patch(`/api/v1/users/${aliceId}/role`).set(admin.auth).send({ role: 'user' });
      assert.equal(demoted.status, 200);

      const afterDemotion = await request(app).get('/api/v1/users').set(aliceAuth);
      assert.equal(afterDemotion.status, 403);
    });

    it('validates the role and target when assigning roles', async () => {
      const admin = await createAdmin();
      const alice = await createTestUser({ email: 'alice@example.com' });

      const unknownRole = await request(app).patch(`/api/v1/users/${alice.id}/role`).set(admin.auth).send({ role: 'superuser' });
      assert.equal(unknownRole.status, 400);
      assert.equal(unknownRole.body.error.code, 'UNKNOWN_ROLE');

      const unknownUser = await request(app)
        .patch('/api/v1/users/00000000-0000-4000-8000-000000000000/role')
        .set(admin.auth)
        .send({ role: 'manager' });
      assert.equal(unknownUser.status, 404);

      const invalidBody = await request(app).patch(`/api/v1/users/${alice.id}/role`).set(admin.auth).send({ role: 42 });
      assert.equal(invalidBody.status, 400);
      assert.equal(invalidBody.body.error.code, 'VALIDATION_ERROR');

      const extraField = await request(app)
        .patch(`/api/v1/users/${alice.id}/role`)
        .set(admin.auth)
        .send({ role: 'manager', isActive: false });
      assert.equal(extraField.status, 400);
    });

    it('prevents admins from changing their own role, status or deleting themselves', async () => {
      const admin = await createAdmin();

      const ownRole = await request(app).patch(`/api/v1/users/${admin.user.id}/role`).set(admin.auth).send({ role: 'user' });
      assert.equal(ownRole.status, 400);
      assert.equal(ownRole.body.error.code, 'CANNOT_MODIFY_SELF');

      const ownStatus = await request(app)
        .patch(`/api/v1/users/${admin.user.id}/status`)
        .set(admin.auth)
        .send({ isActive: false });
      assert.equal(ownStatus.status, 400);
      assert.equal(ownStatus.body.error.code, 'CANNOT_MODIFY_SELF');

      const ownDelete = await request(app).delete(`/api/v1/users/${admin.user.id}`).set(admin.auth);
      assert.equal(ownDelete.status, 400);
      assert.equal(ownDelete.body.error.code, 'CANNOT_MODIFY_SELF');
    });

    it('deactivating a user ends their sessions immediately and blocks login until reactivated', async () => {
      const admin = await createAdmin();
      await createTestUser({ email: 'alice@example.com' });
      const alice = await login('alice@example.com');

      const deactivated = await request(app)
        .patch(`/api/v1/users/${alice.user.id}/status`)
        .set(admin.auth)
        .send({ isActive: false });
      assert.equal(deactivated.status, 200);
      assert.equal(deactivated.body.user.isActive, false);

      const me = await request(app).get('/api/v1/auth/me').set(alice.auth);
      assert.equal(me.status, 401);
      assert.equal(me.body.error.code, 'SESSION_REVOKED');

      const refresh = await request(app).post('/api/v1/auth/refresh').set('Cookie', alice.cookie);
      assert.equal(refresh.status, 401);

      const loginWhileDisabled = await request(app)
        .post('/api/v1/auth/login')
        .send({ email: 'alice@example.com', password: PASSWORD });
      assert.equal(loginWhileDisabled.status, 403);
      assert.equal(loginWhileDisabled.body.error.code, 'ACCOUNT_DISABLED');

      const reactivated = await request(app)
        .patch(`/api/v1/users/${alice.user.id}/status`)
        .set(admin.auth)
        .send({ isActive: true });
      assert.equal(reactivated.status, 200);
      assert.equal(reactivated.body.user.isActive, true);

      // The old access token must stay dead even though the account is active again.
      const oldToken = await request(app).get('/api/v1/auth/me').set(alice.auth);
      assert.equal(oldToken.status, 401);
      assert.equal(oldToken.body.error.code, 'SESSION_REVOKED');

      const freshLogin = await request(app)
        .post('/api/v1/auth/login')
        .send({ email: 'alice@example.com', password: PASSWORD });
      assert.equal(freshLogin.status, 200);
    });

    it('deletes a user and all of their sessions', async () => {
      const admin = await createAdmin();
      await createTestUser({ email: 'alice@example.com' });
      const alice = await login('alice@example.com');

      const deleted = await request(app).delete(`/api/v1/users/${alice.user.id}`).set(admin.auth);
      assert.equal(deleted.status, 204);

      const fetched = await request(app).get(`/api/v1/users/${alice.user.id}`).set(admin.auth);
      assert.equal(fetched.status, 404);

      const me = await request(app).get('/api/v1/auth/me').set(alice.auth);
      assert.equal(me.status, 401);

      const refresh = await request(app).post('/api/v1/auth/refresh').set('Cookie', alice.cookie);
      assert.equal(refresh.status, 401);

      const loginAgain = await request(app)
        .post('/api/v1/auth/login')
        .send({ email: 'alice@example.com', password: PASSWORD });
      assert.equal(loginAgain.status, 401);
      assert.equal(loginAgain.body.error.code, 'INVALID_CREDENTIALS');

      const deleteAgain = await request(app).delete(`/api/v1/users/${alice.user.id}`).set(admin.auth);
      assert.equal(deleteAgain.status, 404);
    });

    it('protects the last active administrator from demotion, deactivation and deletion', async () => {
      const admin = await createAdmin();

      // A non-admin role that is allowed to manage users.
      const operatorRole = await request(app)
        .post('/api/v1/roles')
        .set(admin.auth)
        .send({
          name: 'operator',
          description: 'Manages user accounts',
          permissions: ['users:read', 'users:assign_role', 'users:update', 'users:delete'],
        });
      assert.equal(operatorRole.status, 201);

      await createTestUser({ email: 'operator@example.com', roleName: 'operator' });
      const operator = await login('operator@example.com');

      const demote = await request(app).patch(`/api/v1/users/${admin.user.id}/role`).set(operator.auth).send({ role: 'user' });
      assert.equal(demote.status, 409);
      assert.equal(demote.body.error.code, 'LAST_ADMIN');

      const deactivate = await request(app)
        .patch(`/api/v1/users/${admin.user.id}/status`)
        .set(operator.auth)
        .send({ isActive: false });
      assert.equal(deactivate.status, 409);
      assert.equal(deactivate.body.error.code, 'LAST_ADMIN');

      const remove = await request(app).delete(`/api/v1/users/${admin.user.id}`).set(operator.auth);
      assert.equal(remove.status, 409);
      assert.equal(remove.body.error.code, 'LAST_ADMIN');

      // With a second active admin, the first one may be demoted...
      const secondAdmin = await createTestUser({ email: 'admin2@example.com', roleName: 'admin' });
      const demoteFirst = await request(app).patch(`/api/v1/users/${admin.user.id}/role`).set(operator.auth).send({ role: 'user' });
      assert.equal(demoteFirst.status, 200);
      assert.equal(demoteFirst.body.user.role, 'user');

      // ...but the second admin is now the last one and is protected too.
      const deactivateSecond = await request(app)
        .patch(`/api/v1/users/${secondAdmin.id}/status`)
        .set(operator.auth)
        .send({ isActive: false });
      assert.equal(deactivateSecond.status, 409);
      assert.equal(deactivateSecond.body.error.code, 'LAST_ADMIN');
    });
  });

  describe('roles slice', () => {
    it('lists roles with their permissions and user counts, and lists permissions', async () => {
      await createAdmin();
      await createTestUser({ email: 'manager@example.com', roleName: 'manager' });
      const admin = await login('admin@example.com');

      const roles = await request(app).get('/api/v1/roles').set(admin.auth);
      assert.equal(roles.status, 200);
      assert.deepEqual(roles.body.roles.map((role) => role.name), ['admin', 'manager', 'user']);

      const [adminRole, managerRole, userRole] = roles.body.roles;
      assert.equal(adminRole.permissions.length, 6);
      assert.ok(adminRole.permissions.includes('roles:manage'));
      assert.ok(adminRole.permissions.includes('users:assign_role'));
      assert.equal(adminRole.userCount, 1);
      assert.deepEqual(managerRole.permissions, ['roles:read', 'users:read']);
      assert.equal(managerRole.userCount, 1);
      assert.deepEqual(userRole.permissions, []);
      assert.equal(userRole.userCount, 0);

      const permissions = await request(app).get('/api/v1/roles/permissions').set(admin.auth);
      assert.equal(permissions.status, 200);
      assert.deepEqual(
        permissions.body.permissions.map((permission) => permission.name),
        ['roles:manage', 'roles:read', 'users:assign_role', 'users:delete', 'users:read', 'users:update'],
      );
    });

    it('creates roles with normalized names, de-duplicated permissions and validation', async () => {
      const admin = await createAdmin();

      const created = await request(app)
        .post('/api/v1/roles')
        .set(admin.auth)
        .send({
          name: 'Content-Editor',
          description: 'Can view users',
          permissions: ['users:read', 'users:read'],
        });
      assert.equal(created.status, 201);
      assert.equal(created.body.role.name, 'content-editor');
      assert.equal(created.body.role.description, 'Can view users');
      assert.deepEqual(created.body.role.permissions, ['users:read']);
      assert.equal(created.body.role.userCount, 0);

      const duplicate = await request(app).post('/api/v1/roles').set(admin.auth).send({ name: 'content-editor' });
      assert.equal(duplicate.status, 409);
      assert.equal(duplicate.body.error.code, 'ROLE_EXISTS');

      const unknownPermission = await request(app)
        .post('/api/v1/roles')
        .set(admin.auth)
        .send({ name: 'auditor', permissions: ['users:read', 'does:not-exist'] });
      assert.equal(unknownPermission.status, 400);
      assert.equal(unknownPermission.body.error.code, 'UNKNOWN_PERMISSION');
      assert.equal(unknownPermission.body.error.details[0].message, 'Unknown permission: does:not-exist');

      const invalidName = await request(app).post('/api/v1/roles').set(admin.auth).send({ name: '1 bad name!' });
      assert.equal(invalidName.status, 400);
      assert.equal(invalidName.body.error.code, 'VALIDATION_ERROR');

      // The failed creation must not have left a partial role behind.
      const roles = await request(app).get('/api/v1/roles').set(admin.auth);
      assert.deepEqual(roles.body.roles.map((role) => role.name), ['admin', 'manager', 'user', 'content-editor']);
    });

    it('replaces the permissions of a role and protects the built-in admin role', async () => {
      const admin = await createAdmin();
      const created = await request(app)
        .post('/api/v1/roles')
        .set(admin.auth)
        .send({ name: 'auditor', permissions: ['users:read'] });
      const roleId = created.body.role.id;

      const replaced = await request(app)
        .patch(`/api/v1/roles/${roleId}/permissions`)
        .set(admin.auth)
        .send({ permissions: ['roles:read', 'users:read', 'roles:read'] });
      assert.equal(replaced.status, 200);
      assert.deepEqual(replaced.body.role.permissions, ['roles:read', 'users:read']);

      const cleared = await request(app).patch(`/api/v1/roles/${roleId}/permissions`).set(admin.auth).send({ permissions: [] });
      assert.equal(cleared.status, 200);
      assert.deepEqual(cleared.body.role.permissions, []);

      const unknownPermission = await request(app)
        .patch(`/api/v1/roles/${roleId}/permissions`)
        .set(admin.auth)
        .send({ permissions: ['users:read', 'nope:nope'] });
      assert.equal(unknownPermission.status, 400);
      assert.equal(unknownPermission.body.error.code, 'UNKNOWN_PERMISSION');

      // The rejected update was rolled back.
      const rolesAfterFailure = await request(app).get('/api/v1/roles').set(admin.auth);
      assert.deepEqual(rolesAfterFailure.body.roles.find((role) => role.name === 'auditor').permissions, []);

      const adminRole = rolesAfterFailure.body.roles.find((role) => role.name === 'admin');
      const protectedRole = await request(app)
        .patch(`/api/v1/roles/${adminRole.id}/permissions`)
        .set(admin.auth)
        .send({ permissions: [] });
      assert.equal(protectedRole.status, 409);
      assert.equal(protectedRole.body.error.code, 'ADMIN_ROLE_PROTECTED');

      const missingRole = await request(app).patch('/api/v1/roles/999999/permissions').set(admin.auth).send({ permissions: [] });
      assert.equal(missingRole.status, 404);

      const invalidId = await request(app).patch('/api/v1/roles/abc/permissions').set(admin.auth).send({ permissions: [] });
      assert.equal(invalidId.status, 400);

      const invalidBody = await request(app).patch(`/api/v1/roles/${roleId}/permissions`).set(admin.auth).send({ permissions: 'all' });
      assert.equal(invalidBody.status, 400);
    });

    it('applies permission changes immediately to sessions that already exist', async () => {
      const admin = await createAdmin();
      const created = await request(app)
        .post('/api/v1/roles')
        .set(admin.auth)
        .send({ name: 'auditor', permissions: ['users:read'] });
      const roleId = created.body.role.id;

      await createTestUser({ email: 'auditor@example.com', roleName: 'auditor' });
      const auditor = await login('auditor@example.com');

      const canListUsers = await request(app).get('/api/v1/users').set(auditor.auth);
      assert.equal(canListUsers.status, 200);
      const cannotListRolesYet = await request(app).get('/api/v1/roles').set(auditor.auth);
      assert.equal(cannotListRolesYet.status, 403);

      const granted = await request(app)
        .patch(`/api/v1/roles/${roleId}/permissions`)
        .set(admin.auth)
        .send({ permissions: ['users:read', 'roles:read'] });
      assert.equal(granted.status, 200);

      // Same access token: the new permission is effective on the very next request.
      const canListRolesNow = await request(app).get('/api/v1/roles').set(auditor.auth);
      assert.equal(canListRolesNow.status, 200);

      const revoked = await request(app)
        .patch(`/api/v1/roles/${roleId}/permissions`)
        .set(admin.auth)
        .send({ permissions: [] });
      assert.equal(revoked.status, 200);

      const cannotListUsersNow = await request(app).get('/api/v1/users').set(auditor.auth);
      assert.equal(cannotListUsersNow.status, 403);
    });
  });
});
