import { withTransaction } from '../../db/pool.js';
import { BadRequestError, ConflictError, NotFoundError } from '../../shared/errors.js';
import * as rolesRepository from './roles.repository.js';
import { toPermissionResponse, toRoleResponse } from './roles.serializer.js';

export async function listRoles() {
  const rows = await rolesRepository.listRoles();
  return rows.map(toRoleResponse);
}

export async function listPermissions() {
  const rows = await rolesRepository.listPermissions();
  return rows.map(toPermissionResponse);
}

async function assertPermissionsExist(permissionNames, client) {
  const found = await rolesRepository.findPermissionsByNames(permissionNames, client);
  const foundNames = new Set(found.map((row) => row.name));
  const unknown = permissionNames.filter((name) => !foundNames.has(name));

  if (unknown.length > 0) {
    throw new BadRequestError(
      `Unknown permission(s): ${unknown.join(', ')}`,
      unknown.map((name) => ({ path: 'permissions', message: `Unknown permission: ${name}` })),
      'UNKNOWN_PERMISSION',
    );
  }
}

export async function createRole({ name, description, permissions = [] }) {
  const uniquePermissions = [...new Set(permissions)];

  return withTransaction(async (client) => {
    const existing = await rolesRepository.findRoleByName(name, client);
    if (existing) {
      throw new ConflictError(`Role "${name}" already exists`, 'ROLE_EXISTS');
    }

    await assertPermissionsExist(uniquePermissions, client);

    const role = await rolesRepository.createRole({ name, description }, client);
    await rolesRepository.setRolePermissions(role.id, uniquePermissions, client);

    const created = await rolesRepository.findRoleWithPermissionsById(role.id, client);
    return toRoleResponse(created);
  });
}

export async function updateRolePermissions(roleId, permissions) {
  const uniquePermissions = [...new Set(permissions)];

  return withTransaction(async (client) => {
    const role = await rolesRepository.findRoleById(roleId, client);
    if (!role) throw new NotFoundError('Role not found');

    if (role.name === 'admin') {
      throw new ConflictError('Permissions of the built-in admin role cannot be changed', 'ADMIN_ROLE_PROTECTED');
    }

    await assertPermissionsExist(uniquePermissions, client);
    await rolesRepository.setRolePermissions(roleId, uniquePermissions, client);

    const updated = await rolesRepository.findRoleWithPermissionsById(roleId, client);
    return toRoleResponse(updated);
  });
}
