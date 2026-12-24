import { rateLimit } from 'express-rate-limit';
import { config } from '../../config/env.js';

/**
 * Brute-force protection for credential endpoints. Disabled under NODE_ENV=test
 * so the test suite is not throttled.
 */
export const authRateLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 20,
  standardHeaders: 'draft-8',
  legacyHeaders: false,
  skip: () => config.isTest,
  message: {
    error: {
      code: 'TOO_MANY_REQUESTS',
      message: 'Too many attempts. Please try again later.',
    },
  },
});
