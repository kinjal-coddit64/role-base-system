/**
 * Creates an administrator, or promotes/resets an existing account to admin.
 *
 * Usage:
 *   npm run create-admin -- <email> <password> [fullName]
 */
import bcrypt from 'bcryptjs';
import { config } from '../src/config/env.js';
import { pool, withTransaction } from '../src/db/pool.js';
import { passwordSchema } from '../src/slices/auth/auth.schemas.js';

const [emailArg, password, ...nameParts] = process.argv.slice(2);
const fullName = nameParts.join(' ').trim() || 'Administrator';

function fail(message) {
  console.error(message);
  console.error('Usage: npm run create-admin -- <email> <password> [fullName]');
  process.exit(1);
}

if (!emailArg || !password) fail('Email and password are required.');

const email = emailArg.trim().toLowerCase();
if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) fail('Email address is not valid.');

const passwordResult = passwordSchema.safeParse(password);
if (!passwordResult.success) {
  fail(`Password does not meet the policy: ${passwordResult.error.issues.map((issue) => issue.message).join('; ')}`);
}

const passwordHash = await bcrypt.hash(password, config.bcryptRounds);

try {
  const result = await withTransaction(async (client) => {
    const { rows: roleRows } = await client.query("SELECT id FROM roles WHERE name = 'admin'");
    if (!roleRows[0]) {
      throw new Error('The admin role does not exist. Run "npm run migrate" first.');
    }
    const adminRoleId = roleRows[0].id;

    const { rows: existingRows } = await client.query(
      'SELECT id FROM users WHERE lower(email) = lower($1) FOR UPDATE',
      [email],
    );

    if (existingRows[0]) {
      const userId = existingRows[0].id;
      await client.query(
        `
          UPDATE users
          SET role_id = $2,
              password_hash = $3,
              full_name = $4,
              is_active = TRUE,
              token_version = token_version + 1
          WHERE id = $1
        `,
        [userId, adminRoleId, passwordHash, fullName],
      );
      await client.query('UPDATE refresh_tokens SET revoked_at = now() WHERE user_id = $1 AND revoked_at IS NULL', [userId]);
      return { id: userId, created: false };
    }

    const { rows: insertedRows } = await client.query(
      `
        INSERT INTO users (email, password_hash, full_name, role_id, is_active)
        VALUES ($1, $2, $3, $4, TRUE)
        RETURNING id
      `,
      [email, passwordHash, fullName, adminRoleId],
    );
    return { id: insertedRows[0].id, created: true };
  });

  console.log(
    result.created
      ? `Admin account created: ${email} (${result.id})`
      : `Existing account promoted to admin and password reset: ${email} (${result.id})`,
  );
} catch (error) {
  console.error(`Failed to create admin: ${error.message}`);
  process.exitCode = 1;
} finally {
  await pool.end();
}
