import { ForbiddenError, UnauthorizedError } from '../errors.js';

/**
 * Allows the request only if the authenticated user's role grants ALL of the
 * listed permissions. Permissions are resolved fresh on every request.
 *
 * Note: requires `authenticate` to have run first.
 */
export function requirePermission(...requiredPermissions) {
  return (req, res, next) => {
    if (!req.user) throw new UnauthorizedError('Authentication required');

    const granted = req.user.permissions ?? [];
    const allowed = requiredPermissions.every((permission) => granted.includes(permission));
    if (!allowed) {
      throw new ForbiddenError('You do not have permission to perform this action');
    }
    next();
  };
}

/** Role-name based guard, for endpoints that are not tied to a permission. */
export function requireRole(...allowedRoles) {
  return (req, res, next) => {
    if (!req.user) throw new UnauthorizedError('Authentication required');
    if (!allowedRoles.includes(req.user.role)) {
      throw new ForbiddenError('You do not have permission to perform this action');
    }
    next();
  };
}
