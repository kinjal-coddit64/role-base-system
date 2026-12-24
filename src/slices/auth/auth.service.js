import crypto from 'node:crypto';
import bcrypt from 'bcryptjs';
import { config } from '../../config/env.js';
import { pool, withTransaction } from '../../db/pool.js';
import { AppError, BadRequestError, ConflictError, ForbiddenError, UnauthorizedError } from '../../shared/errors.js';
import { sendPasswordResetEmail } from '../../shared/mailer.js';
import { toPublicUser } from '../users/users.serializer.js';
import * as usersRepository from '../users/users.repository.js';
import * as authRepository from './auth.repository.js';
import { generateOpaqueToken, hashToken, signAccessToken } from './tokens.js';

const REFRESH_TTL_MS = config.refreshTokenTtlDays * 24 * 60 * 60 * 1000;
const PASSWORD_RESET_TTL_MS = config.passwordResetTtlMinutes * 60 * 1000;

// Compared against when the email is unknown, so response timing does not
// reveal whether an account exists.
const DUMMY_PASSWORD_HASH = bcrypt.hashSync('not-a-real-password', config.bcryptRounds);

function buildAuthResponse(user, refreshToken) {
  return {
    user: toPublicUser(user),
    tokenType: 'Bearer',
    accessToken: signAccessToken({ userId: user.id, tokenVersion: user.token_version }),
    expiresIn: config.jwt.accessTtlSeconds,
    refreshToken,
  };
}

async function insertSession(user, db = pool) {
  const refreshToken = generateOpaqueToken(48);
  await authRepository.insertRefreshToken(
    {
      id: crypto.randomUUID(),
      userId: user.id,
      familyId: crypto.randomUUID(),
      tokenHash: hashToken(refreshToken),
      expiresAt: new Date(Date.now() + REFRESH_TTL_MS),
    },
    db,
  );
  return refreshToken;
}

export async function register({ email, password, fullName }) {
  const passwordHash = await bcrypt.hash(password, config.bcryptRounds);

  try {
    return await withTransaction(async (client) => {
      // New accounts always start with the "user" role; roles are granted by an admin.
      const user = await authRepository.createUser({ email, passwordHash, fullName, roleName: 'user' }, client);
      const refreshToken = await insertSession(user, client);
      return buildAuthResponse(user, refreshToken);
    });
  } catch (error) {
    if (error?.code === '23505') {
      throw new ConflictError('An account with this email already exists', 'EMAIL_TAKEN');
    }
    throw error;
  }
}

export async function login({ email, password }) {
  const user = await authRepository.findUserByEmail(email);
  const passwordMatches = await bcrypt.compare(password, user?.password_hash ?? DUMMY_PASSWORD_HASH);

  if (!user || !passwordMatches) {
    throw new UnauthorizedError('Invalid email or password', 'INVALID_CREDENTIALS');
  }
  if (!user.is_active) {
    throw new ForbiddenError('This account has been deactivated', 'ACCOUNT_DISABLED');
  }

  user.last_login_at = await authRepository.updateLastLogin(user.id);
  const refreshToken = await insertSession(user);
  return buildAuthResponse(user, refreshToken);
}

/**
 * Rotates a refresh token. The presented token is revoked and a replacement is
 * issued in the same family. Presenting an already-revoked token is treated as
 * token theft: the entire family is revoked and the request is rejected.
 */
export async function refreshSession(rawRefreshToken) {
  if (!rawRefreshToken) {
    throw new UnauthorizedError('Refresh token is missing', 'REFRESH_TOKEN_MISSING');
  }

  const tokenHash = hashToken(rawRefreshToken);

  const outcome = await withTransaction(async (client) => {
    const existing = await authRepository.findRefreshTokenByHashForUpdate(tokenHash, client);
    if (!existing) {
      return { error: new UnauthorizedError('Invalid refresh token', 'INVALID_REFRESH_TOKEN') };
    }

    if (existing.revoked_at) {
      await authRepository.revokeRefreshTokenFamily(existing.family_id, client);
      return { error: new UnauthorizedError('Refresh token has already been used', 'REFRESH_TOKEN_REUSED') };
    }

    if (existing.is_expired) {
      return { error: new UnauthorizedError('Refresh token has expired', 'REFRESH_TOKEN_EXPIRED') };
    }

    const user = await authRepository.findUserById(existing.user_id, client);
    if (!user || !user.is_active) {
      await authRepository.revokeRefreshTokenFamily(existing.family_id, client);
      return { error: new UnauthorizedError('Account is no longer active', 'ACCOUNT_DISABLED') };
    }

    const newRefreshToken = generateOpaqueToken(48);
    const newTokenId = crypto.randomUUID();
    await authRepository.insertRefreshToken(
      {
        id: newTokenId,
        userId: user.id,
        familyId: existing.family_id,
        tokenHash: hashToken(newRefreshToken),
        expiresAt: new Date(Date.now() + REFRESH_TTL_MS),
      },
      client,
    );
    await authRepository.markRefreshTokenRotated(existing.id, newTokenId, client);

    return { user, refreshToken: newRefreshToken };
  });

  if (outcome.error) throw outcome.error;
  return buildAuthResponse(outcome.user, outcome.refreshToken);
}

/** Revokes the whole session family that the refresh token belongs to. Idempotent. */
export async function logout(rawRefreshToken) {
  if (!rawRefreshToken) return;
  await authRepository.revokeRefreshTokenFamilyByHash(hashToken(rawRefreshToken));
}

/** Signs the user out everywhere: kills refresh tokens and invalidates access tokens. */
export async function logoutAll(userId) {
  await withTransaction(async (client) => {
    await authRepository.revokeAllRefreshTokensForUser(userId, client);
    await authRepository.incrementTokenVersion(userId, client);
  });
}

export async function getCurrentUser(userId) {
  const user = await usersRepository.findAuthContextById(userId);
  if (!user) throw new UnauthorizedError('Account no longer exists', 'ACCOUNT_NOT_FOUND');
  return { ...toPublicUser(user), permissions: user.permissions };
}

export async function changePassword(userId, { currentPassword, newPassword }) {
  const user = await authRepository.findUserById(userId);
  if (!user) throw new UnauthorizedError('Account no longer exists', 'ACCOUNT_NOT_FOUND');

  const matches = await bcrypt.compare(currentPassword, user.password_hash);
  if (!matches) {
    throw new AppError(400, 'INVALID_CURRENT_PASSWORD', 'Current password is incorrect');
  }
  if (currentPassword === newPassword) {
    throw new BadRequestError('New password must be different from the current password', undefined, 'PASSWORD_UNCHANGED');
  }

  const passwordHash = await bcrypt.hash(newPassword, config.bcryptRounds);
  await withTransaction(async (client) => {
    await authRepository.updatePassword(userId, passwordHash, client);
    await authRepository.revokeAllRefreshTokensForUser(userId, client);
  });
}

/**
 * Issues a single-use reset token. Always resolves without revealing whether
 * the email belongs to an account. Outside production the raw token is
 * returned so the flow can be exercised without a real mail provider.
 */
export async function forgotPassword(email) {
  const user = await authRepository.findUserByEmail(email);
  if (!user || !user.is_active) return {};

  const rawToken = generateOpaqueToken(32);
  await withTransaction(async (client) => {
    await authRepository.deletePasswordResetTokensForUser(user.id, client);
    await authRepository.insertPasswordResetToken(
      {
        id: crypto.randomUUID(),
        userId: user.id,
        tokenHash: hashToken(rawToken),
        expiresAt: new Date(Date.now() + PASSWORD_RESET_TTL_MS),
      },
      client,
    );
  });

  await sendPasswordResetEmail({ to: user.email, fullName: user.full_name, token: rawToken });

  return config.isProduction ? {} : { resetToken: rawToken };
}

export async function resetPassword({ token, newPassword }) {
  const tokenHash = hashToken(token);
  const passwordHash = await bcrypt.hash(newPassword, config.bcryptRounds);

  const outcome = await withTransaction(async (client) => {
    const resetToken = await authRepository.findPasswordResetTokenForUpdate(tokenHash, client);
    if (!resetToken || resetToken.is_used || resetToken.is_expired) {
      return { error: new UnauthorizedError('Password reset token is invalid or has expired', 'INVALID_RESET_TOKEN') };
    }

    await authRepository.updatePassword(resetToken.user_id, passwordHash, client);
    await authRepository.markPasswordResetTokenUsed(resetToken.id, client);
    await authRepository.revokeAllRefreshTokensForUser(resetToken.user_id, client);
    return {};
  });

  if (outcome.error) throw outcome.error;
}
