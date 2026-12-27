/**
 * Pages sign-in may return to. The value must equal one of these exactly:
 * anything else (another origin, `//host`, `/\host`, extra path, a query
 * string, a fragment, double encoding) falls back to the queue.
 */
export const NEXT_PATHS: ReadonlySet<string> = new Set(['/', '/history', '/audit', '/system']);

export function safeNext(raw: string | null | undefined): string {
  return typeof raw === 'string' && NEXT_PATHS.has(raw) ? raw : '/';
}

/** The sign-in URL that returns to `pathname` afterwards, if it is allowed. */
export function signInUrl(pathname: string): string {
  return NEXT_PATHS.has(pathname) && pathname !== '/' ? `/login?next=${encodeURIComponent(pathname)}` : '/login';
}
