import { Router } from 'express';
import { authenticate } from '../../shared/middleware/authenticate.js';
import { requirePermission } from '../../shared/middleware/authorize.js';
import { validate } from '../../shared/middleware/validate.js';
import * as usersController from './users.controller.js';
import {
  listUsersQuerySchema,
  updateUserRoleSchema,
  updateUserStatusSchema,
  userIdParamsSchema,
} from './users.schemas.js';

export const usersRouter = Router();

usersRouter.use(authenticate);

usersRouter.get(
  '/',
  requirePermission('users:read'),
  validate({ query: listUsersQuerySchema }),
  usersController.listUsers,
);

usersRouter.get(
  '/:id',
  requirePermission('users:read'),
  validate({ params: userIdParamsSchema }),
  usersController.getUser,
);

usersRouter.patch(
  '/:id/role',
  requirePermission('users:assign_role'),
  validate({ params: userIdParamsSchema, body: updateUserRoleSchema }),
  usersController.updateUserRole,
);

usersRouter.patch(
  '/:id/status',
  requirePermission('users:update'),
  validate({ params: userIdParamsSchema, body: updateUserStatusSchema }),
  usersController.updateUserStatus,
);

usersRouter.delete(
  '/:id',
  requirePermission('users:delete'),
  validate({ params: userIdParamsSchema }),
  usersController.deleteUser,
);
