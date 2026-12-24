import { Router } from 'express';
import { authenticate } from '../../shared/middleware/authenticate.js';
import { requirePermission } from '../../shared/middleware/authorize.js';
import { validate } from '../../shared/middleware/validate.js';
import * as rolesController from './roles.controller.js';
import { createRoleSchema, roleIdParamsSchema, updateRolePermissionsSchema } from './roles.schemas.js';

export const rolesRouter = Router();

rolesRouter.use(authenticate);

rolesRouter.get('/', requirePermission('roles:read'), rolesController.listRoles);

rolesRouter.get('/permissions', requirePermission('roles:read'), rolesController.listPermissions);

rolesRouter.post(
  '/',
  requirePermission('roles:manage'),
  validate({ body: createRoleSchema }),
  rolesController.createRole,
);

rolesRouter.patch(
  '/:id/permissions',
  requirePermission('roles:manage'),
  validate({ params: roleIdParamsSchema, body: updateRolePermissionsSchema }),
  rolesController.updateRolePermissions,
);
