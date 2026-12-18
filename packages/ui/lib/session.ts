import type { SessionOptions } from 'iron-session';

export interface SessionData {
  authenticated: boolean;
}

const DEV_FALLBACK_PASSWORD = 'dev-only-password-change-in-production';

// Iron-session requires a password of at least 32 characters.
const SESSION_PASSWORD_MIN_LEN = 32;

export function checkSessionConfig(): void {
  if (process.env.NODE_ENV !== 'production') return;
  const pw = process.env.SESSION_PASSWORD;
  if (!pw || pw.length < SESSION_PASSWORD_MIN_LEN || pw === DEV_FALLBACK_PASSWORD) {
    throw new Error(
      'SESSION_PASSWORD must be set to a string of at least 32 characters in production ' +
      '(generate with: openssl rand -base64 32)',
    );
  }
}

checkSessionConfig();

export const sessionOptions: SessionOptions = {
  password: process.env.SESSION_PASSWORD ?? DEV_FALLBACK_PASSWORD,
  cookieName: 'agentgate_session',
  cookieOptions: {
    secure: process.env.NODE_ENV === 'production',
    sameSite: 'strict',
    httpOnly: true,
    maxAge: 60 * 60 * 8,
  },
};
