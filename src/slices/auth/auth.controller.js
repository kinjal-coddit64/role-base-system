import * as authService from './auth.service.js';
import { clearRefreshCookie, readRefreshCookie, setRefreshCookie } from './auth.cookies.js';

/** Sets the refresh cookie and keeps the refresh token out of the JSON body. */
function respondWithSession(res, statusCode, session) {
  const { refreshToken, ...body } = session;
  setRefreshCookie(res, refreshToken);
  res.status(statusCode).json(body);
}

export async function register(req, res) {
  const session = await authService.register(req.validated.body);
  respondWithSession(res, 201, session);
}

export async function login(req, res) {
  const session = await authService.login(req.validated.body);
  respondWithSession(res, 200, session);
}

export async function refresh(req, res) {
  try {
    const session = await authService.refreshSession(readRefreshCookie(req));
    respondWithSession(res, 200, session);
  } catch (error) {
    // Expired, revoked or reused tokens should not stay in the browser.
    clearRefreshCookie(res);
    throw error;
  }
}

export async function logout(req, res) {
  await authService.logout(readRefreshCookie(req));
  clearRefreshCookie(res);
  res.status(204).end();
}

export async function logoutAll(req, res) {
  await authService.logoutAll(req.user.id);
  clearRefreshCookie(res);
  res.status(204).end();
}

export async function me(req, res) {
  const user = await authService.getCurrentUser(req.user.id);
  res.status(200).json({ user });
}

export async function changePassword(req, res) {
  await authService.changePassword(req.user.id, req.validated.body);
  clearRefreshCookie(res);
  res.status(204).end();
}

export async function forgotPassword(req, res) {
  const extra = await authService.forgotPassword(req.validated.body.email);
  res.status(200).json({
    message: 'If an account with that email exists, a password reset link has been sent.',
    ...extra,
  });
}

export async function resetPassword(req, res) {
  await authService.resetPassword(req.validated.body);
  clearRefreshCookie(res);
  res.status(204).end();
}
