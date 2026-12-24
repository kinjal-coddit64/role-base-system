import { BadRequestError } from '../errors.js';

/**
 * Validates request parts against zod schemas and stores the parsed (and
 * transformed) values on `req.validated` so controllers never touch raw input.
 *
 * Usage: router.post('/', validate({ body: createUserSchema }), controller)
 */
export function validate(schemas) {
  return (req, res, next) => {
    const validated = {};

    for (const part of ['params', 'query', 'body']) {
      const schema = schemas[part];
      if (!schema) continue;

      const result = schema.safeParse(req[part]);
      if (!result.success) {
        const details = result.error.issues.map((issue) => ({
          path: issue.path.join('.') || part,
          message: issue.message,
        }));
        throw new BadRequestError('Validation failed', details, 'VALIDATION_ERROR');
      }
      validated[part] = result.data;
    }

    req.validated = validated;
    next();
  };
}
