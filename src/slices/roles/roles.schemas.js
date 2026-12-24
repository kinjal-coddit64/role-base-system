import { z } from 'zod';

const roleNameSchema = z
  .string()
  .trim()
  .min(2, 'Role name must be at least 2 characters')
  .max(50, 'Role name must be at most 50 characters')
  .regex(/^[A-Za-z][A-Za-z0-9_-]*$/, 'Use letters, numbers, "_" or "-" (must start with a letter)')
  .transform((value) => value.toLowerCase());

const permissionNameSchema = z.string().trim().min(1).max(100);

export const roleIdParamsSchema = z.object({
  id: z.coerce.number().int().positive(),
});

export const createRoleSchema = z.strictObject({
  name: roleNameSchema,
  description: z.string().trim().max(255).optional(),
  permissions: z.array(permissionNameSchema).max(100).optional(),
});

export const updateRolePermissionsSchema = z.strictObject({
  permissions: z.array(permissionNameSchema).max(100),
});
