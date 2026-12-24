import { describe, it, before, after, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import request from 'supertest';
import {
  getTestContext,
  resetDatabase,
  closeTestContext,
  createTestUser,
  getRefreshCookie,
  getRawSetCookie,
} from './helpers/test-context.js';

const PASSWORD = 'Password123';
const NEW_PASSWORD = 'NewPassword456';

describe('auth slice', () => {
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

  async function register(agentOrApp, overrides = {}) {
    return agentOrApp.post('/api/v1/auth/register').send({
      email: 'alice@example.com',
      password: PASSWORD,
      fullName: 'Alice Smith',
      ...overrides,
    });
  }

  describe('POST /api/v1/auth/register', () => {
    it('creates a standard user, returns an access token and sets an httpOnly refresh cookie', async () => {
      const res = await register(request(app), { email: '  Alice@Example.COM  ' });

      assert.equal(res.status, 201);
      assert.equal(res.body.user.email, 'alice@example.com');
      assert.equal(res.body.user.fullName, 'Alice Smith');
      assert.equal(res.body.user.role, 'user');
      assert.equal(res.body.user.isActive, true);
      assert.ok(res.body.user.id);
      assert.equal(res.body.tokenType, 'Bearer');
      assert.equal(res.body.expiresIn, 900);
      assert.ok(res.body.accessToken);
      // Secrets never appear in the response.
      assert.equal(res.body.refreshToken, undefined);
      assert.equal(res.body.user.passwordHash, undefined);
      assert.equal(res.body.user.password_hash, undefined);
      assert.equal(res.body.user.token_version, undefined);

      const setCookie = getRawSetCookie(res);
      assert.ok(setCookie, 'refresh cookie should be set');
      assert.match(setCookie, /^refresh_token=[\w-]{50,}/);
      assert.match(setCookie, /HttpOnly/i);
      assert.match(setCookie, /Path=\/api\/v1\/auth/);
      assert.match(setCookie, /SameSite=Lax/i);
    });

    it('rejects a duplicate email case-insensitively with 409', async () => {
      await register(request(app));

      const duplicate = await register(request(app), { email: 'ALICE@example.com', fullName: 'Other Alice' });

      assert.equal(duplicate.status, 409);
      assert.equal(duplicate.body.error.code, 'EMAIL_TAKEN');
    });

    it('validates input and rejects unknown fields such as role', async () => {
      const weakPassword = await register(request(app), { password: 'short' });
      assert.equal(weakPassword.status, 400);
      assert.equal(weakPassword.body.error.code, 'VALIDATION_ERROR');
      assert.ok(weakPassword.body.error.details.some((detail) => detail.path === 'password'));

      const badEmail = await register(request(app), { email: 'not-an-email' });
      assert.equal(badEmail.status, 400);
      assert.ok(badEmail.body.error.details.some((detail) => detail.path === 'email'));

      // Mass-assignment attempt: clients must not be able to pick their own role.
      const roleInjection = await register(request(app), { role: 'admin' });
      assert.equal(roleInjection.status, 400);
      assert.equal(roleInjection.body.error.code, 'VALIDATION_ERROR');
    });

    it('returns 400 INVALID_JSON for a malformed JSON body', async () => {
      const res = await request(app)
        .post('/api/v1/auth/register')
        .set('Content-Type', 'application/json')
        .send('{"email":');

      assert.equal(res.status, 400);
      assert.equal(res.body.error.code, 'INVALID_JSON');
    });
  });

  describe('POST /api/v1/auth/login', () => {
    it('returns tokens for valid credentials and records last login', async () => {
      await createTestUser({ email: 'bob@example.com', fullName: 'Bob Jones' });

      const res = await request(app).post('/api/v1/auth/login').send({ email: 'BOB@example.com', password: PASSWORD });

      assert.equal(res.status, 200);
      assert.equal(res.body.user.email, 'bob@example.com');
      assert.equal(res.body.user.role, 'user');
      assert.ok(res.body.accessToken);
      assert.ok(res.body.user.lastLoginAt);
      assert.ok(getRefreshCookie(res));
    });

    it('rejects a wrong password and an unknown email with the same 401 error', async () => {
      await createTestUser({ email: 'bob@example.com' });

      const wrongPassword = await request(app)
        .post('/api/v1/auth/login')
        .send({ email: 'bob@example.com', password: 'WrongPassword1' });
      assert.equal(wrongPassword.status, 401);
      assert.equal(wrongPassword.body.error.code, 'INVALID_CREDENTIALS');

      const unknownEmail = await request(app)
        .post('/api/v1/auth/login')
        .send({ email: 'nobody@example.com', password: PASSWORD });
      assert.equal(unknownEmail.status, 401);
      assert.equal(unknownEmail.body.error.code, 'INVALID_CREDENTIALS');
    });

    it('refuses deactivated accounts with 403', async () => {
      await createTestUser({ email: 'bob@example.com', isActive: false });

      const res = await request(app).post('/api/v1/auth/login').send({ email: 'bob@example.com', password: PASSWORD });

      assert.equal(res.status, 403);
      assert.equal(res.body.error.code, 'ACCOUNT_DISABLED');
    });
  });

  describe('GET /api/v1/auth/me', () => {
    it('returns the current profile and permissions for a valid access token', async () => {
      const registered = await register(request(app));

      const res = await request(app)
        .get('/api/v1/auth/me')
        .set('Authorization', `Bearer ${registered.body.accessToken}`);

      assert.equal(res.status, 200);
      assert.equal(res.body.user.email, 'alice@example.com');
      assert.equal(res.body.user.role, 'user');
      assert.deepEqual(res.body.user.permissions, []);
    });

    it('rejects missing, malformed and tampered tokens with 401', async () => {
      const registered = await register(request(app));

      const missing = await request(app).get('/api/v1/auth/me');
      assert.equal(missing.status, 401);
      assert.equal(missing.body.error.code, 'MISSING_ACCESS_TOKEN');

      const malformed = await request(app).get('/api/v1/auth/me').set('Authorization', 'Token abc');
      assert.equal(malformed.status, 401);
      assert.equal(malformed.body.error.code, 'MISSING_ACCESS_TOKEN');

      const tampered = await request(app)
        .get('/api/v1/auth/me')
        .set('Authorization', `Bearer ${registered.body.accessToken}tampered`);
      assert.equal(tampered.status, 401);
      assert.equal(tampered.body.error.code, 'INVALID_TOKEN');
    });
  });

  describe('POST /api/v1/auth/refresh', () => {
    it('rotates the refresh token and issues a new access token', async () => {
      const registered = await register(request(app));
      const firstCookie = getRefreshCookie(registered);

      const refreshed = await request(app).post('/api/v1/auth/refresh').set('Cookie', firstCookie);

      assert.equal(refreshed.status, 200);
      assert.equal(refreshed.body.user.email, 'alice@example.com');
      assert.ok(refreshed.body.accessToken);
      const secondCookie = getRefreshCookie(refreshed);
      assert.ok(secondCookie);
      assert.notEqual(secondCookie, firstCookie);

      // The new access token works.
      const me = await request(app).get('/api/v1/auth/me').set('Authorization', `Bearer ${refreshed.body.accessToken}`);
      assert.equal(me.status, 200);

      // The rotated cookie can be used again...
      const refreshedAgain = await request(app).post('/api/v1/auth/refresh').set('Cookie', secondCookie);
      assert.equal(refreshedAgain.status, 200);
    });

    it('treats reuse of an already-rotated token as theft and revokes the whole family', async () => {
      const registered = await register(request(app));
      const firstCookie = getRefreshCookie(registered);

      const rotated = await request(app).post('/api/v1/auth/refresh').set('Cookie', firstCookie);
      assert.equal(rotated.status, 200);
      const secondCookie = getRefreshCookie(rotated);

      // Replay the old token: rejected, and it must also invalidate the newer token in the family.
      const replay = await request(app).post('/api/v1/auth/refresh').set('Cookie', firstCookie);
      assert.equal(replay.status, 401);
      assert.equal(replay.body.error.code, 'REFRESH_TOKEN_REUSED');
      assert.match(getRawSetCookie(replay) ?? '', /refresh_token=;/);

      const afterReuse = await request(app).post('/api/v1/auth/refresh').set('Cookie', secondCookie);
      assert.equal(afterReuse.status, 401);
      assert.equal(afterReuse.body.error.code, 'REFRESH_TOKEN_REUSED');
    });

    it('rejects missing and unknown refresh tokens', async () => {
      const missing = await request(app).post('/api/v1/auth/refresh');
      assert.equal(missing.status, 401);
      assert.equal(missing.body.error.code, 'REFRESH_TOKEN_MISSING');

      const unknown = await request(app).post('/api/v1/auth/refresh').set('Cookie', 'refresh_token=not-a-real-token');
      assert.equal(unknown.status, 401);
      assert.equal(unknown.body.error.code, 'INVALID_REFRESH_TOKEN');
    });

    it('keeps separate login sessions independent', async () => {
      await createTestUser({ email: 'bob@example.com' });

      const sessionA = await request(app).post('/api/v1/auth/login').send({ email: 'bob@example.com', password: PASSWORD });
      const sessionB = await request(app).post('/api/v1/auth/login').send({ email: 'bob@example.com', password: PASSWORD });
      const cookieA = getRefreshCookie(sessionA);
      const cookieB = getRefreshCookie(sessionB);

      await request(app).post('/api/v1/auth/logout').set('Cookie', cookieA).expect(204);

      const refreshA = await request(app).post('/api/v1/auth/refresh').set('Cookie', cookieA);
      assert.equal(refreshA.status, 401);

      const refreshB = await request(app).post('/api/v1/auth/refresh').set('Cookie', cookieB);
      assert.equal(refreshB.status, 200);
    });
  });

  describe('POST /api/v1/auth/logout and /logout-all', () => {
    it('logout revokes the session and clears the cookie', async () => {
      const registered = await register(request(app));
      const cookie = getRefreshCookie(registered);

      const logout = await request(app).post('/api/v1/auth/logout').set('Cookie', cookie);
      assert.equal(logout.status, 204);
      assert.match(getRawSetCookie(logout) ?? '', /refresh_token=;/);

      const refresh = await request(app).post('/api/v1/auth/refresh').set('Cookie', cookie);
      assert.equal(refresh.status, 401);
    });

    it('logout without a cookie is still 204', async () => {
      const res = await request(app).post('/api/v1/auth/logout');
      assert.equal(res.status, 204);
    });

    it('logout-all invalidates every refresh token and every access token', async () => {
      await createTestUser({ email: 'bob@example.com' });

      const sessionA = await request(app).post('/api/v1/auth/login').send({ email: 'bob@example.com', password: PASSWORD });
      const sessionB = await request(app).post('/api/v1/auth/login').send({ email: 'bob@example.com', password: PASSWORD });

      const res = await request(app)
        .post('/api/v1/auth/logout-all')
        .set('Authorization', `Bearer ${sessionA.body.accessToken}`);
      assert.equal(res.status, 204);

      for (const session of [sessionA, sessionB]) {
        const refresh = await request(app).post('/api/v1/auth/refresh').set('Cookie', getRefreshCookie(session));
        assert.equal(refresh.status, 401);

        const me = await request(app).get('/api/v1/auth/me').set('Authorization', `Bearer ${session.body.accessToken}`);
        assert.equal(me.status, 401);
        assert.equal(me.body.error.code, 'SESSION_REVOKED');
      }

      const relogin = await request(app).post('/api/v1/auth/login').send({ email: 'bob@example.com', password: PASSWORD });
      assert.equal(relogin.status, 200);
    });
  });

  describe('POST /api/v1/auth/change-password', () => {
    it('changes the password and revokes all existing sessions', async () => {
      const registered = await register(request(app));
      const cookie = getRefreshCookie(registered);
      const accessToken = registered.body.accessToken;

      const res = await request(app)
        .post('/api/v1/auth/change-password')
        .set('Authorization', `Bearer ${accessToken}`)
        .send({ currentPassword: PASSWORD, newPassword: NEW_PASSWORD });
      assert.equal(res.status, 204);

      const me = await request(app).get('/api/v1/auth/me').set('Authorization', `Bearer ${accessToken}`);
      assert.equal(me.status, 401);
      assert.equal(me.body.error.code, 'SESSION_REVOKED');

      const refresh = await request(app).post('/api/v1/auth/refresh').set('Cookie', cookie);
      assert.equal(refresh.status, 401);

      const oldLogin = await request(app).post('/api/v1/auth/login').send({ email: 'alice@example.com', password: PASSWORD });
      assert.equal(oldLogin.status, 401);

      const newLogin = await request(app).post('/api/v1/auth/login').send({ email: 'alice@example.com', password: NEW_PASSWORD });
      assert.equal(newLogin.status, 200);
    });

    it('rejects a wrong current password and an unchanged password', async () => {
      const registered = await register(request(app));
      const accessToken = registered.body.accessToken;

      const wrongCurrent = await request(app)
        .post('/api/v1/auth/change-password')
        .set('Authorization', `Bearer ${accessToken}`)
        .send({ currentPassword: 'WrongPassword1', newPassword: NEW_PASSWORD });
      assert.equal(wrongCurrent.status, 400);
      assert.equal(wrongCurrent.body.error.code, 'INVALID_CURRENT_PASSWORD');

      const unchanged = await request(app)
        .post('/api/v1/auth/change-password')
        .set('Authorization', `Bearer ${accessToken}`)
        .send({ currentPassword: PASSWORD, newPassword: PASSWORD });
      assert.equal(unchanged.status, 400);
      assert.equal(unchanged.body.error.code, 'PASSWORD_UNCHANGED');

      const weakNew = await request(app)
        .post('/api/v1/auth/change-password')
        .set('Authorization', `Bearer ${accessToken}`)
        .send({ currentPassword: PASSWORD, newPassword: 'weak' });
      assert.equal(weakNew.status, 400);
      assert.equal(weakNew.body.error.code, 'VALIDATION_ERROR');
    });
  });

  describe('password reset flow', () => {
    it('forgot -> reset -> login with the new password; tokens are single-use', async () => {
      const registered = await register(request(app));
      const oldCookie = getRefreshCookie(registered);
      const oldAccessToken = registered.body.accessToken;

      const forgot = await request(app).post('/api/v1/auth/forgot-password').send({ email: 'alice@example.com' });
      assert.equal(forgot.status, 200);
      assert.ok(forgot.body.resetToken, 'non-production responses include the token for manual testing');

      // Requesting a second token invalidates the first one.
      const forgotAgain = await request(app).post('/api/v1/auth/forgot-password').send({ email: 'alice@example.com' });
      assert.equal(forgotAgain.status, 200);
      const token = forgotAgain.body.resetToken;
      assert.notEqual(token, forgot.body.resetToken);

      const superseded = await request(app)
        .post('/api/v1/auth/reset-password')
        .send({ token: forgot.body.resetToken, newPassword: NEW_PASSWORD });
      assert.equal(superseded.status, 401);
      assert.equal(superseded.body.error.code, 'INVALID_RESET_TOKEN');

      const reset = await request(app)
        .post('/api/v1/auth/reset-password')
        .send({ token, newPassword: NEW_PASSWORD });
      assert.equal(reset.status, 204);

      // Reset token cannot be reused.
      const reuse = await request(app)
        .post('/api/v1/auth/reset-password')
        .send({ token, newPassword: 'AnotherPassword789' });
      assert.equal(reuse.status, 401);
      assert.equal(reuse.body.error.code, 'INVALID_RESET_TOKEN');

      // Every existing session is gone.
      const oldAccess = await request(app).get('/api/v1/auth/me').set('Authorization', `Bearer ${oldAccessToken}`);
      assert.equal(oldAccess.status, 401);
      const oldRefresh = await request(app).post('/api/v1/auth/refresh').set('Cookie', oldCookie);
      assert.equal(oldRefresh.status, 401);

      const oldLogin = await request(app).post('/api/v1/auth/login').send({ email: 'alice@example.com', password: PASSWORD });
      assert.equal(oldLogin.status, 401);

      const newLogin = await request(app)
        .post('/api/v1/auth/login')
        .send({ email: 'alice@example.com', password: NEW_PASSWORD });
      assert.equal(newLogin.status, 200);
    });

    it('forgot-password does not reveal whether an email exists', async () => {
      const res = await request(app).post('/api/v1/auth/forgot-password').send({ email: 'ghost@example.com' });
      assert.equal(res.status, 200);
      assert.equal(res.body.resetToken, undefined);
      assert.match(res.body.message, /If an account with that email exists/);
    });

    it('rejects an unknown reset token', async () => {
      const res = await request(app)
        .post('/api/v1/auth/reset-password')
        .send({ token: 'unknown-token', newPassword: NEW_PASSWORD });
      assert.equal(res.status, 401);
      assert.equal(res.body.error.code, 'INVALID_RESET_TOKEN');
    });
  });

  describe('unmatched routes', () => {
    it('returns a JSON 404', async () => {
      const res = await request(app).get('/api/v1/does-not-exist');
      assert.equal(res.status, 404);
      assert.equal(res.body.error.code, 'ROUTE_NOT_FOUND');
    });
  });
});
