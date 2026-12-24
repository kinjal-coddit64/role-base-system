import { z } from 'zod';

export const userIdParamsSchema = z.object({
  id: z.uuid(),
});

export const listUsersQuerySchema = z.object({
  page: z.coerce.number().int().min(1).default(1),
  limit: z.coerce.number().int().min(1).max(100).default(20),
  search: z.string().trim().max(100).optional(),
  role: z
    .string()
    .trim()
    .max(50)
    .transform((value) => value.toLowerCase())
    .optional(),
  isActive: z
    .enum(['true', 'false'])
    .transform((value) => value === 'true')
    .optional(),
});

export const updateUserRoleSchema = z.strictObject({
  role: z
    .string()
    .trim()
    .min(1)
    .max(50)
    .transform((value) => value.toLowerCase()),
});

export const updateUserStatusSchema = z.strictObject({
  isActive: z.boolean(),
});
