import { config } from '../config/env.js';

/**
 * Stand-in for a real email provider. In development the reset token is
 * printed to the server log; in tests the mailer is silent (and the token is
 * returned by the API instead). Replace the body with your provider's SDK.
 */
export async function sendPasswordResetEmail({ to, fullName, token }) {
  if (config.isTest) return;
  console.log(`[mail] Password reset requested for ${fullName} <${to}>`);
  console.log(`[mail] Reset token (expires in ${config.passwordResetTtlMinutes} min): ${token}`);
}
