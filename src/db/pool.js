import pg from 'pg';
import { config } from '../config/env.js';

const { Pool } = pg;

export const pool = new Pool({
  connectionString: config.databaseUrl,
  max: 10,
  idleTimeoutMillis: 30_000,
  connectionTimeoutMillis: 5_000,
});

pool.on('error', (error) => {
  console.error('Unexpected error on idle PostgreSQL client:', error.message);
});

export function query(text, params) {
  return pool.query(text, params);
}

/**
 * Runs `work(client)` inside a transaction. Commits when the callback resolves,
 * rolls back when it throws. Always use `client` (not `pool`) inside `work`.
 */
export async function withTransaction(work) {
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const result = await work(client);
    await client.query('COMMIT');
    return result;
  } catch (error) {
    try {
      await client.query('ROLLBACK');
    } catch {
      // Connection is already broken; the original error is more useful.
    }
    throw error;
  } finally {
    client.release();
  }
}
