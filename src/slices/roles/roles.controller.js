import * as rolesService from './roles.service.js';

export async function listRoles(req, res) {
  const roles = await rolesService.listRoles();
  res.status(200).json({ roles });
}

export async function listPermissions(req, res) {
  const permissions = await rolesService.listPermissions();
  res.status(200).json({ permissions });
}

export async function createRole(req, res) {
  const role = await rolesService.createRole(req.validated.body);
  res.status(201).json({ role });
}

export async function updateRolePermissions(req, res) {
  const role = await rolesService.updateRolePermissions(req.validated.params.id, req.validated.body.permissions);
  res.status(200).json({ role });
}
