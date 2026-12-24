import { config } from '../../config/env.js';

const baseCookieOptions = {
  httpOnly: true,
  secure: config.cookie.secure,
  sameSite: config.cookie.sameSite,
  path: config.cookie.path,
};

export function setRefreshCookie(res, token) {
  res.cookie(config.cookie.name, token, { ...baseCookieOptions, maxAge: config.cookie.maxAgeMs });
}

export function clearRefreshCookie(res) {
  res.clearCookie(config.cookie.name, baseCookieOptions);
}

export function readRefreshCookie(req) {
  return req.cookies?.[config.cookie.name];
}
