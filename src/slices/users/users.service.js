import { withTransaction } from '../../db/pool.js';
import { BadRequestError, ConflictError, NotFoundError } from '../../shared/errors.js';
import * as authRepository from '../auth/auth.repository.js';
import * as rolesRepository from '../roles/roles.repository.js';
import * as usersRepository from './users.repository.js';
import { toPublicUser } from './users.serializer.js';

export async function listUsers(filters) {
  const { page, limit } = filters;
  const offset = (page - 1) * limit;

  const [rows, total] = await Promise.all([
    usersRepository.listUsers({ ...filters, offset }),
    usersRepository.countUsers(filters),
  ]);

  return {
    data: rows.map(toPublicUser),
    meta: {
      page,
      limit,
      total,
      totalPages: total === 0 ? 0 : Math.ceil(total / limit),
    },
  };
}

export async function getUserById(id) {
  const user = await usersRepository.findUserById(id);
  if (!user) throw new NotFoundError('User not found');
  return toPublicUser(user);
}

export async function updateUserRole(actorId, targetId, roleName) {
  if (actorId === targetId) {
    throw new BadRequestError('You cannot change your own role', undefined, 'CANNOT_MODIFY_SELF');
  }

  return withTransaction(async (client) => {
    const target = await usersRepository.findUserById(targetId, client);
    if (!target) throw new NotFoundError('User not found');

    const role = await rolesRepository.findRoleByName(roleName, client);
    if (!role) {
      throw new BadRequestError(`Role "${roleName}" does not exist`, [{ path: 'role', message: 'Unknown role' }], 'UNKNOWN_ROLE');
    }

    if (target.role_name === roleName) return toPublicUser(target);

    if (target.role_name === 'admin' && target.is_active) {
      const adminIds = await usersRepository.lockActiveAdminIds(client);
      const otherAdmins = adminIds.filter((id) => id !== targetId);
      if (otherAdmins.length === 0) {
        throw new ConflictError('Cannot demote the last active administrator', 'LAST_ADMIN');
      }
    }

    const updated = await usersRepository.updateUserRole(targetId, role.id, client);
    return toPublicUser(updated);
  });
}

export async function updateUserStatus(actorId, targetId, isActive) {
  if (actorId === targetId) {
    throw new BadRequestError('You cannot change your own account status', undefined, 'CANNOT_MODIFY_SELF');
  }

  return withTransaction(async (client) => {
    const target = await usersRepository.findUserById(targetId, client);
    if (!target) throw new NotFoundError('User not found');
    if (target.is_active === isActive) return toPublicUser(target);

    if (!isActive && target.role_name === 'admin') {
      const adminIds = await usersRepository.lockActiveAdminIds(client);
      const otherAdmins = adminIds.filter((id) => id !== targetId);
      if (otherAdmins.length === 0) {
        throw new ConflictError('Cannot deactivate the last active administrator', 'LAST_ADMIN');
      }
    }

    const updated = await usersRepository.updateUserActive(targetId, isActive, client);

    // Kill every refresh session; token_version was bumped for deactivation.
    if (!isActive) {
      await authRepository.revokeAllRefreshTokensForUser(targetId, client);
    }

    return toPublicUser(updated);
  });
}

export async function deleteUser(actorId, targetId) {
  if (actorId === targetId) {
    throw new BadRequestError('You cannot delete your own account', undefined, 'CANNOT_MODIFY_SELF');
  }

  await withTransaction(async (client) => {
    const target = await usersRepository.findUserById(targetId, client);
    if (!target) throw new NotFoundError('User not found');

    if (target.role_name === 'admin' && target.is_active) {
      const adminIds = await usersRepository.lockActiveAdminIds(client);
      const otherAdmins = adminIds.filter((id) => id !== targetId);
      if (otherAdmins.length === 0) {
        throw new ConflictError('Cannot delete the last active administrator', 'LAST_ADMIN');
      }
    }

    await usersRepository.deleteUserById(targetId, client);
  });
}
