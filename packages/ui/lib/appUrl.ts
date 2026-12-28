/**
 * The address the UI is opened at, used for the CSRF check (lib/checkOrigin.ts).
 *
 * Read at runtime from APP_URL, so changing it needs only a restart, not a
 * rebuild. The old name, NEXT_PUBLIC_APP_URL, is still accepted as a fallback.
 * Next.js replaces `process.env.NEXT_PUBLIC_…` with its build-time value, so
 * that name is looked up with a computed key Next can't inline.
 *
 * The value must be a bare origin: http(s) scheme, host, optional port and at
 * most a trailing slash. It is compared as `new URL(value).origin`, so a
 * trailing slash or capitals in the host don't matter.
 */

export type AppUrlErrorCode = 'APP_URL_NOT_SET' | 'APP_URL_INVALID';

export class AppUrlError extends Error {
  constructor(readonly code: AppUrlErrorCode, message: string) {
    super(message);
    this.name = 'AppUrlError';
  }
}

const EXAMPLE = 'http://localhost:3001';
/** NEXT_PUBLIC_APP_URL, spelled so the bundler can't substitute a build-time value. */
const LEGACY_NAME = ['NEXT', 'PUBLIC', 'APP', 'URL'].join('_');

/**
 * The configured origin, e.g. "http://localhost:3001". Throws AppUrlError if
 * neither variable is set or the value isn't a bare http(s) origin. The value
 * itself is never put in the message.
 */
export function appOrigin(env: Record<string, string | undefined> = process.env): string {
  const primary = env['APP_URL']?.trim();
  const legacy = env[LEGACY_NAME]?.trim();
  const name = primary ? 'APP_URL' : 'NEXT_PUBLIC_APP_URL';
  const raw = primary || legacy;
  if (!raw) {
    throw new AppUrlError(
      'APP_URL_NOT_SET',
      `APP_URL is not set. Set it to the address you open the UI at, e.g. ${EXAMPLE}`,
    );
  }
  const invalid = (why: string) =>
    new AppUrlError('APP_URL_INVALID', `${name} ${why}. Use only the scheme, host and port, e.g. ${EXAMPLE}`);

  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    throw invalid('is not a valid address');
  }
  if (url.protocol !== 'http:' && url.protocol !== 'https:') throw invalid('must start with http:// or https://');
  if (url.username || url.password) throw invalid('must not contain a user name or password');
  // A literal "?" or "#" with nothing after it leaves search/hash empty, so check the raw text too.
  if (url.search || url.hash || raw.includes('?') || raw.includes('#')) throw invalid('must not contain a query or fragment');
  if (url.pathname !== '/') throw invalid('must not contain a path');
  return url.origin;
}
