import { pool } from '../../db/pool.js';

const AUTH_USER_COLUMNS = `
  u.id,
  u.email,
  u.full_name,
  u.role_id,
  u.password_hash,
  u.is_active,
  u.token_version,
  u.last_login_at,
  u.created_at,
  u.updated_at,
  r.name AS role_name
`;

export async function findUserByEmail(email, db = pool) {
  const { rows } = await db.query(
    `
      SELECT ${AUTH_USER_COLUMNS}
      FROM users u
      JOIN roles r ON r.id = u.role_id
      WHERE lower(u.email) = lower($1)
    `,
    [email],
  );
  return rows[0] ?? null;
}

export async function findUserById(id, db = pool) {
  const { rows } = await db.query(
    `
      SELECT ${AUTH_USER_COLUMNS}
      FROM users u
      JOIN roles r ON r.id = u.role_id
      WHERE u.id = $1
    `,
    [id],
  );
  return rows[0] ?? null;
}

/**
 * Creates a user with the given role. Returns undefined if the role does not
 * exist (the caller decides how to surface that).
 */
export async function createUser({ email, passwordHash, fullName, roleName = 'user' }, db = pool) {
  const { rows } = await db.query(
    `
      WITH inserted AS (
        INSERT INTO users (email, password_hash, full_name, role_id)
        SELECT $1, $2, $3, r.id
        FROM roles r
        WHERE r.name = $4
        RETURNING
          id, email, full_name, role_id, password_hash, is_active,
          token_version, last_login_at, created_at, updated_at
      )
      SELECT
        i.id, i.email, i.full_name, i.role_id, i.password_hash, i.is_active,
        i.token_version, i.last_login_at, i.created_at, i.updated_at,
        r.name AS role_name
      FROM inserted i
      JOIN roles r ON r.id = i.role_id
    `,
    [email, passwordHash, fullName, roleName],
  );

  if (!rows[0]) {
    throw new Error(`Cannot create user: role "${roleName}" does not exist`);
  }
  return rows[0];
}

export async function updateLastLogin(userId, db = pool) {
  const { rows } = await db.query(
    'UPDATE users SET last_login_at = now() WHERE id = $1 RETURNING last_login_at',
    [userId],
  );
  return rows[0]?.last_login_at ?? null;
}

// ---------------------------------------------------------------------------
// Refresh tokens
// ---------------------------------------------------------------------------

export async function insertRefreshToken({ id, userId, familyId, tokenHash, expiresAt }, db = pool) {
  await db.query(
    `
      INSERT INTO refresh_tokens (id, user_id, family_id, token_hash, expires_at)
      VALUES ($1, $2, $3, $4, $5)
    `,
    [id, userId, familyId, tokenHash, expiresAt],
  );
}

export async function findRefreshTokenByHashForUpdate(tokenHash, db = pool) {
  const { rows } = await db.query(
    `
      SELECT
        id,
        user_id,
        family_id,
        expires_at,
        revoked_at,
        (expires_at <= now()) AS is_expired
      FROM refresh_tokens
      WHERE token_hash = $1
      FOR UPDATE
    `,
    [tokenHash],
  );
  return rows[0] ?? null;
}

export async function markRefreshTokenRotated(id, replacedByTokenId, db = pool) {
  await db.query(
    'UPDATE refresh_tokens SET revoked_at = now(), replaced_by_token_id = $2 WHERE id = $1',
    [id, replacedByTokenId],
  );
}

export async function revokeRefreshTokenFamily(familyId, db = pool) {
  await db.query('UPDATE refresh_tokens SET revoked_at = now() WHERE family_id = $1 AND revoked_at IS NULL', [familyId]);
}

export async function revokeRefreshTokenFamilyByHash(tokenHash, db = pool) {
  await db.query(
    `
      UPDATE refresh_tokens
      SET revoked_at = now()
      WHERE revoked_at IS NULL
        AND family_id = (SELECT family_id FROM refresh_tokens WHERE token_hash = $1)
    `,
    [tokenHash],
  );
}

export async function revokeAllRefreshTokensForUser(userId, db = pool) {
  await db.query('UPDATE refresh_tokens SET revoked_at = now() WHERE user_id = $1 AND revoked_at IS NULL', [userId]);
}

// ---------------------------------------------------------------------------
// Password and token version
// ---------------------------------------------------------------------------

/** Updates the password hash and bumps token_version, invalidating all access tokens. */
export async function updatePassword(userId, passwordHash, db = pool) {
  const { rows } = await db.query(
    `
      UPDATE users
      SET password_hash = $2, token_version = token_version + 1
      WHERE id = $1
      RETURNING id, token_version
    `,
    [userId, passwordHash],
  );
  return rows[0] ?? null;
}

export async function incrementTokenVersion(userId, db = pool) {
  const { rows } = await db.query(
    'UPDATE users SET token_version = token_version + 1 WHERE id = $1 RETURNING token_version',
    [userId],
  );
  return rows[0]?.token_version ?? null;
}

// ---------------------------------------------------------------------------
// Password reset tokens
// ---------------------------------------------------------------------------

export async function deletePasswordResetTokensForUser(userId, db = pool) {
  await db.query('DELETE FROM password_reset_tokens WHERE user_id = $1', [userId]);
}

export async function insertPasswordResetToken({ id, userId, tokenHash, expiresAt }, db = pool) {
  await db.query(
    'INSERT INTO password_reset_tokens (id, user_id, token_hash, expires_at) VALUES ($1, $2, $3, $4)',
    [id, userId, tokenHash, expiresAt],
  );
}

export async function findPasswordResetTokenForUpdate(tokenHash, db = pool) {
  const { rows } = await db.query(
    `
      SELECT
        id,
        user_id,
        expires_at,
        used_at,
        (expires_at <= now()) AS is_expired,
        (used_at IS NOT NULL) AS is_used
      FROM password_reset_tokens
      WHERE token_hash = $1
      FOR UPDATE
    `,
    [tokenHash],
  );
  return rows[0] ?? null;
}

export async function markPasswordResetTokenUsed(id, db = pool) {
  await db.query('UPDATE password_reset_tokens SET used_at = now() WHERE id = $1', [id]);
}
