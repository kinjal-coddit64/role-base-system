import * as usersService from './users.service.js';

export async function listUsers(req, res) {
  const result = await usersService.listUsers(req.validated.query);
  res.status(200).json(result);
}

export async function getUser(req, res) {
  const user = await usersService.getUserById(req.validated.params.id);
  res.status(200).json({ user });
}

export async function updateUserRole(req, res) {
  const user = await usersService.updateUserRole(req.user.id, req.validated.params.id, req.validated.body.role);
  res.status(200).json({ user });
}

export async function updateUserStatus(req, res) {
  const user = await usersService.updateUserStatus(req.user.id, req.validated.params.id, req.validated.body.isActive);
  res.status(200).json({ user });
}

export async function deleteUser(req, res) {
  await usersService.deleteUser(req.user.id, req.validated.params.id);
  res.status(204).end();
}
