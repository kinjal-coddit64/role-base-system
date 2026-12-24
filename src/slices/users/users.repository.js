import { pool } from '../../db/pool.js';

const USER_COLUMNS = `
  u.id,
  u.email,
  u.full_name,
  u.role_id,
  u.is_active,
  u.token_version,
  u.last_login_at,
  u.created_at,
  u.updated_at,
  r.name AS role_name
`;

/**
 * Everything the auth middleware needs to authorize a request:
 * account state, token version, role name and the role's permissions.
 */
export async function findAuthContextById(id, db = pool) {
  const { rows } = await db.query(
    `
      SELECT
        u.id,
        u.email,
        u.full_name,
        u.role_id,
        u.is_active,
        u.token_version,
        u.last_login_at,
        u.created_at,
        u.updated_at,
        r.name AS role_name,
        COALESCE(
          ARRAY_AGG(p.name ORDER BY p.name) FILTER (WHERE p.name IS NOT NULL),
          '{}'
        ) AS permissions
      FROM users u
      JOIN roles r ON r.id = u.role_id
      LEFT JOIN role_permissions rp ON rp.role_id = r.id
      LEFT JOIN permissions p ON p.id = rp.permission_id
      WHERE u.id = $1
      GROUP BY u.id, r.name
    `,
    [id],
  );
  return rows[0] ?? null;
}

function buildFilters({ search, role, isActive }) {
  const conditions = [];
  const params = [];

  if (search) {
    params.push(`%${search.replace(/[\\%_]/g, '\\$&')}%`);
    conditions.push(`(u.email ILIKE $${params.length} ESCAPE '\\' OR u.full_name ILIKE $${params.length} ESCAPE '\\')`);
  }
  if (role) {
    params.push(role);
    conditions.push(`r.name = $${params.length}`);
  }
  if (isActive !== undefined) {
    params.push(isActive);
    conditions.push(`u.is_active = $${params.length}`);
  }

  return { where: conditions.length ? `WHERE ${conditions.join(' AND ')}` : '', params };
}

export async function listUsers({ limit, offset, search, role, isActive }, db = pool) {
  const { where, params } = buildFilters({ search, role, isActive });
  params.push(limit, offset);

  const { rows } = await db.query(
    `
      SELECT ${USER_COLUMNS}
      FROM users u
      JOIN roles r ON r.id = u.role_id
      ${where}
      ORDER BY u.created_at DESC, u.id
      LIMIT $${params.length - 1} OFFSET $${params.length}
    `,
    params,
  );
  return rows;
}

export async function countUsers({ search, role, isActive }, db = pool) {
  const { where, params } = buildFilters({ search, role, isActive });

  const { rows } = await db.query(
    `
      SELECT COUNT(*)::int AS total
      FROM users u
      JOIN roles r ON r.id = u.role_id
      ${where}
    `,
    params,
  );
  return rows[0].total;
}

export async function findUserById(id, db = pool) {
  const { rows } = await db.query(
    `
      SELECT ${USER_COLUMNS}
      FROM users u
      JOIN roles r ON r.id = u.role_id
      WHERE u.id = $1
    `,
    [id],
  );
  return rows[0] ?? null;
}

/**
 * Locks every active admin row for the rest of the transaction so concurrent
 * demotions/deactivations cannot remove the last administrator.
 */
export async function lockActiveAdminIds(db = pool) {
  const { rows } = await db.query(
    `
      SELECT u.id
      FROM users u
      JOIN roles r ON r.id = u.role_id
      WHERE r.name = 'admin' AND u.is_active = TRUE
      ORDER BY u.id
      FOR UPDATE OF u
    `,
  );
  return rows.map((row) => row.id);
}

export async function updateUserRole(id, roleId, db = pool) {
  const { rows } = await db.query(
    `
      UPDATE users u
      SET role_id = $2
      FROM roles r
      WHERE u.id = $1 AND r.id = $2
      RETURNING ${USER_COLUMNS}
    `,
    [id, roleId],
  );
  return rows[0] ?? null;
}

/**
 * Updates is_active. Deactivating also bumps token_version so any access token
 * issued before deactivation stays invalid even if the account is reactivated.
 */
export async function updateUserActive(id, isActive, db = pool) {
  const { rows } = await db.query(
    `
      UPDATE users u
      SET is_active = $2,
          token_version = u.token_version + CASE WHEN $2 THEN 0 ELSE 1 END
      FROM roles r
      WHERE u.id = $1 AND r.id = u.role_id
      RETURNING ${USER_COLUMNS}
    `,
    [id, isActive],
  );
  return rows[0] ?? null;
}

export async function deleteUserById(id, db = pool) {
  const { rowCount } = await db.query('DELETE FROM users WHERE id = $1', [id]);
  return rowCount > 0;
}
