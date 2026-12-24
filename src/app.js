import express from 'express';
import helmet from 'helmet';
import cors from 'cors';
import cookieParser from 'cookie-parser';
import { API_PREFIX, config } from './config/env.js';
import { errorHandler, notFoundHandler } from './shared/middleware/error-handler.js';
import { authRouter } from './slices/auth/auth.routes.js';
import { usersRouter } from './slices/users/users.routes.js';
import { rolesRouter } from './slices/roles/roles.routes.js';
import { healthRouter } from './slices/health/health.routes.js';

export function createApp() {
  const app = express();

  app.disable('x-powered-by');
  if (config.trustProxy) {
    app.set('trust proxy', 1);
  }

  app.use(helmet());

  if (config.corsOrigins.length > 0) {
    app.use(
      cors({
        origin: config.corsOrigins,
        credentials: true,
      }),
    );
  }

  app.use(express.json({ limit: '100kb' }));
  app.use(cookieParser());

  app.use('/health', healthRouter);
  app.use(`${API_PREFIX}/auth`, authRouter);
  app.use(`${API_PREFIX}/users`, usersRouter);
  app.use(`${API_PREFIX}/roles`, rolesRouter);

  app.use(notFoundHandler);
  app.use(errorHandler);

  return app;
}
