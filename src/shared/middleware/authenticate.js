import { UnauthorizedError } from '../errors.js';
import { verifyAccessToken } from '../../slices/auth/tokens.js';
import { findAuthContextById } from '../../slices/users/users.repository.js';

/**
 * Verifies the Bearer access token, then loads the user's current state,
 * role and permissions from the database. This means role changes, password
 * changes and deactivations take effect immediately instead of when the
 * access token happens to expire.
 */
export async function authenticate(req, res, next) {
  const match = /^Bearer\s+(.+)$/i.exec(req.headers.authorization ?? '');
  if (!match) {
    throw new UnauthorizedError('Missing or malformed Authorization header', 'MISSING_ACCESS_TOKEN');
  }

  const payload = verifyAccessToken(match[1].trim());
  const user = await findAuthContextById(payload.sub);

  if (!user || !user.is_active || user.token_version !== payload.ver) {
    throw new UnauthorizedError('Session is no longer valid. Please sign in again.', 'SESSION_REVOKED');
  }

  req.user = {
    id: user.id,
    email: user.email,
    fullName: user.full_name,
    role: user.role_name,
    isActive: user.is_active,
    permissions: user.permissions,
  };
  next();
}
