import { createApp } from './app.js';
import { config } from './config/env.js';
import { pool } from './db/pool.js';

async function main() {
  try {
    await pool.query('SELECT 1');
  } catch (error) {
    console.error('Unable to connect to PostgreSQL. Check DATABASE_URL and that the database is running.');
    console.error(error.message);
    process.exit(1);
  }

  const app = createApp();
  const server = app.listen(config.port, () => {
    console.log(`RoleBase API listening on http://localhost:${config.port} (${config.nodeEnv})`);
  });

  let shuttingDown = false;
  const shutdown = (signal) => {
    if (shuttingDown) return;
    shuttingDown = true;
    console.log(`\n${signal} received, shutting down gracefully...`);

    server.close(async () => {
      await pool.end();
      process.exit(0);
    });

    // Do not hang forever on keep-alive connections.
    setTimeout(() => process.exit(1), 10_000).unref();
  };

  process.on('SIGINT', () => shutdown('SIGINT'));
  process.on('SIGTERM', () => shutdown('SIGTERM'));
}

main();
