# RoleBase API

A role-based authentication and authorization API built with **Node.js**, **Express 5** and **PostgreSQL**, organized as **vertical feature slices**.

- Access tokens are short-lived JWTs; refresh tokens are opaque, rotated on every use, stored only as SHA-256 hashes and sent to browsers in an `httpOnly` cookie.
- Permissions are resolved from the database on every authenticated request, so role and permission changes take effect immediately — no re-login required.
- Users, roles and permissions are managed through the API, with guard rails such as "cannot modify yourself" and "cannot remove the last active administrator".

---

## Quick start

Requirements: Node.js 20+, PostgreSQL 14+ (or Docker).

```bash
# 1. Install dependencies
npm install

# 2. Create your environment file and set a real secret
cp .env.example .env
node -e "console.log(require('crypto').randomBytes(48).toString('hex'))"
#   -> paste the output into JWT_ACCESS_SECRET in .env

# 3. Start PostgreSQL (skip if you already have one; set DATABASE_URL instead)
docker compose up -d db

# 4. Create tables, seed roles/permissions and create an admin account
npm run migrate
npm run create-admin -- admin@example.com "Admin@12345" "Admin User"

# 5. Run the API
npm run dev        # node --watch
# or: npm start
```

Check it is up:

```bash
curl http://localhost:3000/health
# {"status":"ok","database":"up","timestamp":"..."}
```

---

## Environment variables

| Variable | Default | Description |
| --- | --- | --- |
| `NODE_ENV` | `development` | `development`, `test` or `production` |
| `PORT` | `3000` | HTTP port |
| `DATABASE_URL` | — (required) | PostgreSQL connection string |
| `JWT_ACCESS_SECRET` | — (required) | Signing key for access tokens, at least 32 characters |
| `JWT_ACCESS_TTL_SECONDS` | `900` | Access token lifetime (60–86400) |
| `REFRESH_TOKEN_TTL_DAYS` | `30` | Refresh token/session lifetime |
| `PASSWORD_RESET_TTL_MINUTES` | `15` | Password reset token lifetime |
| `BCRYPT_ROUNDS` | `12` | Password hashing cost (4–15) |
| `CORS_ORIGIN` | empty | Comma-separated allowed browser origins; empty disables CORS |
| `TRUST_PROXY` | `false` | Set `true` behind a reverse proxy (for correct client IPs in rate limiting) |
| `COOKIE_SAME_SITE` | `lax` | `lax`, `strict` or `none` (use `none` + secure cookie for cross-site frontends) |
| `COOKIE_SECURE` | `auto` | `auto` (true only in production), `true` or `false` |

The process refuses to start if required variables are missing or invalid. See [.env.example](.env.example).

---

## Project structure (slice folder structure)

Each feature is a **vertical slice** under `src/slices/<name>/` that owns its routes, controller, service (business rules), repository (SQL), request schemas and response serializer. Cross-cutting concerns live in `src/shared/`.

```
role_base/
├── docker-compose.yml          PostgreSQL for local development
├── .env.example
├── scripts/
│   └── create-admin.js         Creates an admin or promotes an existing account
├── src/
│   ├── app.js                  Express app wiring (createApp)
│   ├── server.js               Startup, DB check, graceful shutdown
│   ├── config/
│   │   └── env.js              Validated environment configuration
│   ├── db/
│   │   ├── pool.js             pg Pool, query(), withTransaction()
│   │   ├── migrate.js          SQL migration runner
│   │   └── migrations/
│   │       ├── 001_init.sql        Tables, indexes, triggers
│   │       └── 002_seed_rbac.sql   Built-in roles and permissions
│   ├── shared/
│   │   ├── errors.js           AppError + HTTP error subclasses
│   │   ├── mailer.js           Password reset "email" (swap in a real provider)
│   │   └── middleware/
│   │       ├── authenticate.js Verifies JWT, loads user + permissions from DB
│   │       ├── authorize.js    requirePermission(), requireRole()
│   │       ├── error-handler.js
│   │       ├── rate-limit.js
│   │       └── validate.js     Zod validation -> req.validated
│   └── slices/
│       ├── auth/
│       │   ├── auth.routes.js
│       │   ├── auth.controller.js
│       │   ├── auth.service.js
│       │   ├── auth.repository.js
│       │   ├── auth.schemas.js
│       │   ├── auth.cookies.js
│       │   └── tokens.js
│       ├── users/
│       │   ├── users.routes.js
│       │   ├── users.controller.js
│       │   ├── users.service.js
│       │   ├── users.repository.js
│       │   ├── users.schemas.js
│       │   └── users.serializer.js
│       ├── roles/
│       │   ├── roles.routes.js
│       │   ├── roles.controller.js
│       │   ├── roles.service.js
│       │   ├── roles.repository.js
│       │   ├── roles.schemas.js
│       │   └── roles.serializer.js
│       └── health/
│           └── health.routes.js
└── tests/
    ├── auth.test.js
    ├── rbac.test.js
    └── helpers/
        └── test-context.js
```

### How a request flows

```
HTTP request
  -> route (auth.routes.js)        authenticate -> validate -> requirePermission -> controller
  -> controller                     maps req.validated / req.user to a service call
  -> service                        business rules, transactions, throws AppError subclasses
  -> repository                     parameterized SQL via pg
  -> controller                     serializes the response
  -> error handler                  AppError -> JSON { error: { code, message, details? } }
```

Controllers are thin, services never touch `req`/`res`, repositories never contain business rules, and every SQL statement is parameterized.

### Adding a new slice

1. Create `src/slices/<feature>/` with `*.routes.js`, `*.controller.js`, `*.service.js`, `*.repository.js`, `*.schemas.js` (and `*.serializer.js` if the slice returns data).
2. Guard routes with `authenticate` and `requirePermission('your:permission')`.
3. Mount the router in `src/app.js` under `${API_PREFIX}/<feature>`.
4. Add the permission in a new migration (`003_...sql`) and grant it to roles as needed.
5. Add integration tests under `tests/`.

---

## Role-based access control

Three tables model RBAC: `roles`, `permissions` and `role_permissions` (many-to-many). A user has exactly one role. Routes are guarded by **permissions**, not role names, so new roles can be composed without code changes. `requireRole()` is also available for simple cases.

### Built-in roles

| Role | Permissions |
| --- | --- |
| `admin` | all permissions (protected: its permission set cannot be edited) |
| `manager` | `users:read`, `roles:read` |
| `user` | none (the role assigned on registration) |

### Permissions

| Permission | Grants access to |
| --- | --- |
| `users:read` | `GET /users`, `GET /users/:id` |
| `users:update` | `PATCH /users/:id/status` |
| `users:assign_role` | `PATCH /users/:id/role` |
| `users:delete` | `DELETE /users/:id` |
| `roles:read` | `GET /roles`, `GET /roles/permissions` |
| `roles:manage` | `POST /roles`, `PATCH /roles/:id/permissions` |

### Rules enforced by the `users` slice

- You cannot change your own role, deactivate yourself, or delete yourself.
- The **last active administrator** cannot be demoted, deactivated or deleted (checked under row locks, so concurrent requests cannot race past it).
- Role changes apply immediately to existing access tokens.
- Deactivating a user revokes their refresh sessions and invalidates their access tokens immediately; if reactivated later, tokens issued before deactivation stay invalid.
- The built-in `admin` role's permissions cannot be modified, so the system cannot lock itself out of role management.

---

## Auth flow

```
POST /auth/register or /auth/login
  -> { user, accessToken, tokenType, expiresIn } in JSON
  -> Set-Cookie: refresh_token=<opaque>; HttpOnly; Path=/api/v1/auth; SameSite=Lax; Max-Age=30d

POST /auth/refresh   (browser sends the cookie automatically)
  -> old refresh token is revoked and linked to its replacement
  -> new refresh cookie + new access token

POST /auth/refresh with an already-revoked token
  -> 401 REFRESH_TOKEN_REUSED; the whole token family is revoked (stolen-token defense)
```

- **Access token** — JWT (HS256, 15 min) containing only `sub` (user id), `ver` (user's `token_version`) and `type`. It carries no roles or permissions. On each request `authenticate` loads the user's current `is_active`, `token_version`, role and permissions from the database. Changing a password, resetting a password, `logout-all` or deactivating an account bumps `token_version`, which invalidates every access token issued before that moment.
- **Refresh token** — 48 random bytes, base64url. Only the SHA-256 hash is stored. Each login starts a new token *family*; each refresh revokes the presented token and inserts a successor in the same family. Replaying a revoked token revokes the entire family, so both the attacker's and the victim's refresh tokens stop working (the victim simply logs in again).
- **Refresh cookie** — `httpOnly` (not readable by JavaScript), path-scoped to `/api/v1/auth` (sent only to the auth endpoints), `SameSite=Lax` by default, `Secure` automatically in production. The refresh token never appears in a JSON response.
- **Password reset** — `forgot-password` always returns the same generic message. Outside production the raw token is also returned as `resetToken` and logged by the stub mailer so the flow can be exercised without an email provider. Resetting a password consumes the token, revokes all refresh tokens and invalidates all access tokens.

---

## API reference

Base URL: `/api/v1`. Authenticated endpoints expect `Authorization: Bearer <accessToken>`.

Errors always use this shape:

```json
{ "error": { "code": "VALIDATION_ERROR", "message": "Validation failed", "details": [{ "path": "password", "message": "Password must be at least 8 characters" }] } }
```

Common codes: `VALIDATION_ERROR` (400), `MISSING_ACCESS_TOKEN` / `INVALID_TOKEN` / `SESSION_REVOKED` (401), `INVALID_CREDENTIALS` (401), `REFRESH_TOKEN_MISSING` / `INVALID_REFRESH_TOKEN` / `REFRESH_TOKEN_REUSED` / `REFRESH_TOKEN_EXPIRED` (401), `INVALID_RESET_TOKEN` (401), `FORBIDDEN` (403), `ACCOUNT_DISABLED` (403), `NOT_FOUND` (404), `EMAIL_TAKEN` / `ROLE_EXISTS` / `LAST_ADMIN` / `ADMIN_ROLE_PROTECTED` / `CANNOT_MODIFY_SELF` (409 for `LAST_ADMIN`, `ROLE_EXISTS`, `ADMIN_ROLE_PROTECTED`; 400 for `CANNOT_MODIFY_SELF`), `TOO_MANY_REQUESTS` (429), `INTERNAL_ERROR` (500).

### Auth — `/api/v1/auth`

| Method | Path | Access | Description |
| --- | --- | --- | --- |
| POST | `/register` | public, rate-limited | Body `{ email, password, fullName }`. Creates a `user`, returns `201 { user, accessToken, tokenType, expiresIn }` and sets the refresh cookie |
| POST | `/login` | public, rate-limited | Body `{ email, password }`. Returns `200 { user, accessToken, tokenType, expiresIn }` and sets the refresh cookie |
| POST | `/refresh` | refresh cookie | Rotates the refresh token, returns a new access token and sets a new cookie |
| POST | `/logout` | refresh cookie (optional) | Revokes the session family and clears the cookie. Always `204` |
| POST | `/logout-all` | Bearer | Revokes every session for the user and invalidates all access tokens. `204` |
| GET | `/me` | Bearer | `200 { user }` including `role` and `permissions[]` |
| POST | `/change-password` | Bearer | Body `{ currentPassword, newPassword }`. Revokes all sessions. `204` |
| POST | `/forgot-password` | public, rate-limited | Body `{ email }`. Always `200` with a generic message; non-production also returns `resetToken` |
| POST | `/reset-password` | public, rate-limited | Body `{ token, newPassword }`. Revokes all sessions. `204` |

Password policy: 8–72 characters, at least one letter and one number. Emails are trimmed and lowercased.

### Users — `/api/v1/users`

| Method | Path | Permission | Description |
| --- | --- | --- | --- |
| GET | `/` | `users:read` | Paginated list. Query: `page` (default 1), `limit` (1–100, default 20), `search` (email or name), `role`, `isActive` (`true`/`false`). Returns `{ data: [user], meta: { page, limit, total, totalPages } }` |
| GET | `/:id` | `users:read` | `200 { user }` |
| PATCH | `/:id/role` | `users:assign_role` | Body `{ role }` (role name). `200 { user }` |
| PATCH | `/:id/status` | `users:update` | Body `{ isActive: boolean }`. `200 { user }` |
| DELETE | `/:id` | `users:delete` | Deletes the user and cascades sessions/reset tokens. `204` |

A user object: `{ id, email, fullName, role, isActive, lastLoginAt, createdAt, updatedAt }`. Password hashes and token versions are never returned.

### Roles — `/api/v1/roles`

| Method | Path | Permission | Description |
| --- | --- | --- | --- |
| GET | `/` | `roles:read` | `200 { roles: [{ id, name, description, permissions[], userCount, createdAt, updatedAt }] }` |
| GET | `/permissions` | `roles:read` | `200 { permissions: [{ id, name, description }] }` |
| POST | `/` | `roles:manage` | Body `{ name, description?, permissions? }`. Name is lowercased; must match `^[a-z][a-z0-9_-]*$`. `201 { role }` |
| PATCH | `/:id/permissions` | `roles:manage` | Body `{ permissions: string[] }`. Replaces the role's permission set. `200 { role }` |

### Health

`GET /health` → `200 { status: "ok", database: "up", timestamp }`, or `503` when the database is unreachable.

---

## Walkthrough with curl

```bash
BASE=http://localhost:3000/api/v1

# Log in as admin (cookie jar stores the refresh cookie)
curl -s -c cookies.txt -H 'Content-Type: application/json' \
  -d '{"email":"admin@example.com","password":"Admin@12345"}' \
  $BASE/auth/login

# Register a normal user
curl -s -c user-cookies.txt -H 'Content-Type: application/json' \
  -d '{"email":"alice@example.com","password":"Password123","fullName":"Alice Smith"}' \
  $BASE/auth/register

# Use the access token from the response
TOKEN='<paste accessToken here>'
curl -s -H "Authorization: Bearer $TOKEN" $BASE/auth/me

# Standard users get 403 on admin routes
curl -s -H "Authorization: Bearer $TOKEN" $BASE/users

# Rotate the refresh cookie and get a fresh access token
curl -s -b user-cookies.txt -c user-cookies.txt -X POST $BASE/auth/refresh
```

A longer worked example: promote Alice to `manager` using the admin token, then call `GET /users` with Alice's **existing** token — it succeeds immediately.

```bash
curl -s -b cookies.txt -c cookies.txt -H 'Content-Type: application/json' \
  -d '{"email":"admin@example.com","password":"Admin@12345"}' $BASE/auth/login
ADMIN_TOKEN='<admin accessToken>'
ALICE_ID='<alice id>'

curl -s -X PATCH -H "Authorization: Bearer $ADMIN_TOKEN" -H 'Content-Type: application/json' \
  -d '{"role":"manager"}' $BASE/users/$ALICE_ID/role

curl -s -H "Authorization: Bearer $TOKEN" $BASE/users   # 200 now
```

---

## Database

| Table | Purpose |
| --- | --- |
| `roles` | Role names and descriptions |
| `permissions` | Permission names (`resource:action`) |
| `role_permissions` | Many-to-many link between roles and permissions |
| `users` | Accounts; `role_id`, `is_active`, `token_version` (incremented to invalidate access tokens), `last_login_at` |
| `refresh_tokens` | Hashed refresh tokens; `family_id`, `expires_at`, `revoked_at`, `replaced_by_token_id` |
| `password_reset_tokens` | Hashed single-use reset tokens with expiry and `used_at` |
| `schema_migrations` | Applied migration files (created by the migration runner) |

Migrations are plain SQL files in `src/db/migrations/`, applied in filename order, each in its own transaction. Add a new numbered file (for example `003_add_reports_permission.sql`) and run `npm run migrate`. Already-applied files are never re-run.

`npm run create-admin -- <email> <password> [fullName]` creates a new admin account, or promotes an existing account to `admin`, resets its password, reactivates it and revokes its sessions.

---

## Testing

The suite in `tests/` is an integration suite: it exercises the Express app with Supertest against a **real PostgreSQL database**.

```bash
docker compose up -d db
npm test
```

- Tests use `NODE_ENV=test`, bcrypt cost 4 and disable rate limiting, so the suite finishes in a few seconds.
- The helper connects to `TEST_DATABASE_URL` (default `postgres://rolebase:rolebase@localhost:5432/rolebase_test`), creates that database if it does not exist, runs migrations, and truncates + re-seeds tables before every test. Your development database is never touched.
- With the bundled Docker setup the `rolebase` user owns the server and can create the test database. With an external PostgreSQL server, create the test database ahead of time.

Coverage includes: registration validation and duplicate handling, login failures and deactivated accounts, token tampering, refresh rotation and reuse detection, session independence, logout/logout-all, password change, the full forgot/reset password flow, permission guards for user/manager/admin, user filtering and pagination, search-wildcard escaping, self-modification and last-admin protections, deactivation/deletion session revocation, role creation and permission updates, and immediate effect of role/permission changes.

---

## Security notes and production checklist

- **Secrets**: set a long random `JWT_ACCESS_SECRET`; never reuse the example value. All configuration is validated at startup.
- **HTTPS & cookies**: run behind TLS and keep `COOKIE_SECURE=auto` (secure in production). For a frontend on a different site, set `COOKIE_SAME_SITE=none` (requires HTTPS), list the frontend origin in `CORS_ORIGIN`, and send requests with credentials. For same-site frontends (including different localhost ports in development) `lax` is sufficient.
- **CSRF**: refresh/logout rely on the cookie. `SameSite=Lax/Strict` plus the `CORS_ORIGIN` allow-list and JSON-only body parsing prevent cross-site misuse. Do not add `GET` endpoints that change state.
- **Email**: `src/shared/mailer.js` only logs the reset token. Replace it with a real provider before production; production responses never include `resetToken`.
- **Rate limiting**: the in-memory store is per process. For multiple instances, plug a shared store (for example Redis) into `src/shared/middleware/rate-limit.js`. Set `TRUST_PROXY=true` when behind a reverse proxy so client IPs are detected correctly.
- **Password storage**: bcrypt with configurable cost. Unknown-email logins still perform a bcrypt comparison to reduce timing differences.
- **Refresh token hygiene**: tokens are stored hashed, rotated on every use, and reused tokens revoke their whole family. Expired/revoked rows are kept for audit/reuse detection; schedule periodic cleanup of rows that expired long ago if the table grows.
- **Access tokens** cannot be revoked individually, but are invalidated en masse via `token_version` and live for 15 minutes by default.
- **Transport hardening**: `helmet`, disabled `x-powered-by`, 100 kb JSON body limit, strict object schemas on request bodies (unknown fields such as `role` on registration are rejected).

---

## Scripts

| Command | What it does |
| --- | --- |
| `npm run dev` | Start with file watching (`node --watch`) |
| `npm start` | Start the server |
| `npm run migrate` | Apply pending SQL migrations |
| `npm run create-admin -- <email> <password> [fullName]` | Create or promote an administrator |
| `npm test` | Run the integration test suite (needs PostgreSQL) |
#   r o l e - b a s e - s y s t e m  
 