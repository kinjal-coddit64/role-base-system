/**
 * Shared test bootstrap. Environment variables must be set BEFORE any src/
 * module is imported, because src/config/env.js reads process.env at import
 * time. That is why src modules are only ever loaded through dynamic import()
 * from this file.
 */
import { readFile } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import pg from 'pg';

const { Client } = pg;

const TEST_DATABASE_URL =
  process.env.TEST_DATABASE_URL ?? 'postgres://rolebase:rolebase@localhost:5432/rolebase_test';

process.env.NODE_ENV = 'test';
process.env.DATABASE_URL = TEST_DATABASE_URL;
process.env.JWT_ACCESS_SECRET = 'test-only-access-secret-that-is-at-least-32-chars-long';
process.env.JWT_ACCESS_TTL_SECONDS = '900';
process.env.REFRESH_TOKEN_TTL_DAYS = '30';
process.env.PASSWORD_RESET_TTL_MINUTES = '15';
process.env.BCRYPT_ROUNDS = '4';
process.env.CORS_ORIGIN = '';
process.env.TRUST_PROXY = 'false';
process.env.COOKIE_SAME_SITE = 'lax';
process.env.COOKIE_SECURE = 'false';

const migrationsDir = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', '..', 'src', 'db', 'migrations');

async function ensureTestDatabase() {
  const url = new URL(TEST_DATABASE_URL);
  const databaseName = url.pathname.replace(/^\//, '');
  if (!/^[A-Za-z0-9_]+$/.test(databaseName)) {
    throw new Error(`Unsafe test database name: ${databaseName}`);
  }

  url.pathname = '/postgres';
  const admin = new Client({ connectionString: url.toString() });
  await admin.connect();
  try {
    const { rows } = await admin.query('SELECT 1 FROM pg_database WHERE datname = $1', [databaseName]);
    if (rows.length === 0) {
      await admin.query(`CREATE DATABASE "${databaseName}"`);
    }
  } finally {
    await admin.end();
  }
}

let contextPromise;

async function loadContext() {
  await ensureTestDatabase();

  const { createApp } = await import('../../src/app.js');
  const { pool } = await import('../../src/db/pool.js');
  const { runMigrations } = await import('../../src/db/migrate.js');

  await runMigrations();
  const seedSql = await readFile(path.join(migrationsDir, '002_seed_rbac.sql'), 'utf8');

  return { app: createApp(), pool, seedSql };
}

export async function getTestContext() {
  contextPromise ??= loadContext();
  return contextPromise;
}

/** Empties all tables and re-applies the RBAC seed so each test starts clean. */
export async function resetDatabase() {
  const context = await getTestContext();
  await context.pool.query(
    'TRUNCATE TABLE users, refresh_tokens, password_reset_tokens, roles, permissions, role_permissions RESTART IDENTITY CASCADE',
  );
  await context.pool.query(context.seedSql);
  return context;
}

export async function closeTestContext() {
  if (!contextPromise) return;
  const { pool } = await contextPromise;
  contextPromise = undefined;
  await pool.end();
}

/** Inserts a user directly, bypassing the API. Password defaults to "Password123". */
export async function createTestUser({
  email,
  password = 'Password123',
  fullName = 'Test User',
  roleName = 'user',
  isActive = true,
}) {
  const context = await getTestContext();
  const bcrypt = (await import('bcryptjs')).default;
  const authRepository = await import('../../src/slices/auth/auth.repository.js');

  const passwordHash = await bcrypt.hash(password, 4);
  const user = await authRepository.createUser({ email, passwordHash, fullName, roleName });

  if (!isActive) {
    await context.pool.query('UPDATE users SET is_active = FALSE WHERE id = $1', [user.id]);
  }
  return user;
}

/** Extracts "refresh_token=<value>" from a response's Set-Cookie header. */
export function getRefreshCookie(response) {
  const header = response.headers['set-cookie'] ?? [];
  const cookie = header.find((entry) => entry.startsWith('refresh_token='));
  return cookie ? cookie.split(';')[0] : null;
}

export function getRawSetCookie(response) {
  return (response.headers['set-cookie'] ?? []).find((entry) => entry.startsWith('refresh_token=')) ?? null;
}
