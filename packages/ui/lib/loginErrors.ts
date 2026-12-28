export const INVALID_TOKEN_TEXT = 'Invalid token. Please try again.';
export const FORBIDDEN_TEXT =
  'Sign-in was refused: this page’s address doesn’t match APP_URL in the UI’s settings. Open the UI at that address, or change the setting and restart the UI.';
export const APP_URL_NOT_SET_TEXT =
  'Sign-in is unavailable: APP_URL isn’t set in the UI’s settings. Set it to the address you open the UI at (for example http://localhost:3001) and restart the UI.';
export const APP_URL_INVALID_TEXT =
  'Sign-in is unavailable: APP_URL in the UI’s settings isn’t a plain web address. Use only the scheme, host and port (for example http://localhost:3001) and restart the UI.';

/** "in 5 minutes" / "in 30 seconds" from a Retry-After header (seconds); null if absent or not a number. */
function retryIn(retryAfter: string | null): string | null {
  if (retryAfter === null || !/^\d{1,7}$/.test(retryAfter.trim())) return null;
  const s = Number(retryAfter.trim());
  if (s < 60) return `in ${s} second${s === 1 ? '' : 's'}`;
  const m = Math.ceil(s / 60);
  return `in ${m} minute${m === 1 ? '' : 's'}`;
}

/**
 * What a failed sign-in says. Only a 401 means the token was wrong; the
 * others (origin refused, rate limited, server errors) are not the token's fault.
 */
export function loginErrorText(status: number, retryAfter: string | null, code: string | null = null): string {
  if (status === 401) return INVALID_TOKEN_TEXT;
  if (status === 500 && code === 'APP_URL_NOT_SET') return APP_URL_NOT_SET_TEXT;
  if (status === 500 && code === 'APP_URL_INVALID') return APP_URL_INVALID_TEXT;
  if (status === 403) return FORBIDDEN_TEXT;
  if (status === 429) {
    const when = retryIn(retryAfter);
    return `Too many sign-in attempts. Try again ${when ?? 'later'}.`;
  }
  return `Sign-in failed (HTTP ${status}). Please try again.`;
}

/** The `error` code from a JSON error body, or null if there isn't one. */
export async function errorCode(res: Response): Promise<string | null> {
  try {
    const body: unknown = await res.json();
    if (body && typeof body === 'object' && 'error' in body && typeof body.error === 'string') return body.error;
  } catch { /* not JSON */ }
  return null;
}
