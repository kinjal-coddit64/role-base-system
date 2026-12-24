import { pool } from '../../db/pool.js';

const ROLE_SELECT = `
  SELECT
    r.id,
    r.name,
    r.description,
    r.created_at,
    r.updated_at,
    COALESCE(
      ARRAY_AGG(p.name ORDER BY p.name) FILTER (WHERE p.name IS NOT NULL),
      '{}'
    ) AS permissions,
    (SELECT COUNT(*)::int FROM users u WHERE u.role_id = r.id) AS user_count
  FROM roles r
  LEFT JOIN role_permissions rp ON rp.role_id = r.id
  LEFT JOIN permissions p ON p.id = rp.permission_id
`;

export async function listRoles(db = pool) {
  const { rows } = await db.query(`${ROLE_SELECT} GROUP BY r.id ORDER BY r.id`);
  return rows;
}

export async function findRoleById(id, db = pool) {
  const { rows } = await db.query('SELECT id, name, description FROM roles WHERE id = $1', [id]);
  return rows[0] ?? null;
}

export async function findRoleByName(name, db = pool) {
  const { rows } = await db.query('SELECT id, name, description FROM roles WHERE name = $1', [name]);
  return rows[0] ?? null;
}

export async function findRoleWithPermissionsById(id, db = pool) {
  const { rows } = await db.query(`${ROLE_SELECT} WHERE r.id = $1 GROUP BY r.id`, [id]);
  return rows[0] ?? null;
}

export async function createRole({ name, description }, db = pool) {
  const { rows } = await db.query(
    'INSERT INTO roles (name, description) VALUES ($1, $2) RETURNING id, name, description',
    [name, description ?? null],
  );
  return rows[0];
}

export async function setRolePermissions(roleId, permissionNames, db = pool) {
  await db.query('DELETE FROM role_permissions WHERE role_id = $1', [roleId]);
  if (permissionNames.length === 0) return;
  await db.query(
    `
      INSERT INTO role_permissions (role_id, permission_id)
      SELECT $1, p.id
      FROM permissions p
      WHERE p.name = ANY($2::text[])
    `,
    [roleId, permissionNames],
  );
}

export async function listPermissions(db = pool) {
  const { rows } = await db.query('SELECT id, name, description FROM permissions ORDER BY name');
  return rows;
}

export async function findPermissionsByNames(names, db = pool) {
  if (names.length === 0) return [];
  const { rows } = await db.query('SELECT id, name FROM permissions WHERE name = ANY($1::text[])', [names]);
  return rows;
}
