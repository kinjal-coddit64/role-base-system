import crypto from 'node:crypto';
import jwt from 'jsonwebtoken';
import { config } from '../../config/env.js';
import { UnauthorizedError } from '../../shared/errors.js';

/** Short-lived JWT. Carries only the user id and token version (no roles/permissions). */
export function signAccessToken({ userId, tokenVersion }) {
  return jwt.sign({ sub: userId, ver: tokenVersion, type: 'access' }, config.jwt.accessSecret, {
    algorithm: 'HS256',
    expiresIn: config.jwt.accessTtlSeconds,
    issuer: config.jwt.issuer,
    audience: config.jwt.audience,
  });
}

export function verifyAccessToken(token) {
  let payload;
  try {
    payload = jwt.verify(token, config.jwt.accessSecret, {
      algorithms: ['HS256'],
      issuer: config.jwt.issuer,
      audience: config.jwt.audience,
    });
  } catch {
    throw new UnauthorizedError('Invalid or expired access token', 'INVALID_TOKEN');
  }

  if (payload.type !== 'access' || typeof payload.sub !== 'string' || typeof payload.ver !== 'number') {
    throw new UnauthorizedError('Invalid access token', 'INVALID_TOKEN');
  }
  return payload;
}

/** Opaque high-entropy token used for refresh tokens and password reset tokens. */
export function generateOpaqueToken(bytes = 48) {
  return crypto.randomBytes(bytes).toString('base64url');
}

/** Tokens are stored in the database only as SHA-256 hashes. */
export function hashToken(token) {
  return crypto.createHash('sha256').update(token).digest('hex');
}
