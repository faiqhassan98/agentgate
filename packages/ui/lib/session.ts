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

/** The session cookie's name (also used by lib/serverConsole.ts to scrub it from logs). */
export const SESSION_COOKIE_NAME = 'pactra_session';

/** How long a sign-in lasts. */
export const SESSION_TTL_SECONDS = 60 * 60 * 8;

/**
 * `ttl` bounds the sealed value itself: the server rejects a seal older than
 * 8 hours even if the cookie was copied out of the browser. iron-session
 * derives the cookie's Max-Age from it (ttl minus 60 s), so cookieOptions must
 * not set maxAge: setting only maxAge left the seal valid for iron-session's
 * default of 14 days.
 */
export const sessionOptions: SessionOptions = {
  password: process.env.SESSION_PASSWORD ?? DEV_FALLBACK_PASSWORD,
  cookieName: SESSION_COOKIE_NAME,
  ttl: SESSION_TTL_SECONDS,
  cookieOptions: {
    secure: process.env.NODE_ENV === 'production',
    sameSite: 'strict',
    httpOnly: true,
  },
};
