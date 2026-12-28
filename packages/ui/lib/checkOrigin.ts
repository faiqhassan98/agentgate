import type { NextRequest } from 'next/server';
import { appOrigin, AppUrlError } from './appUrl';
import { jsonNoStore } from './proxy';

/**
 * CSRF check for state-changing routes. The Origin header must equal the
 * configured origin exactly (APP_URL, see lib/appUrl.ts); Referer is used only
 * when Origin is missing. Refuses when neither header is present, and when the
 * setting is missing or invalid.
 */
export function checkOrigin(req: NextRequest): boolean {
  let expected: string;
  try {
    expected = appOrigin();
  } catch {
    return false;
  }
  const origin = req.headers.get('origin');
  if (origin) return origin === expected;
  const referer = req.headers.get('referer');
  if (referer) {
    try {
      return new URL(referer).origin === expected;
    } catch {
      return false;
    }
  }
  return false;
}

/**
 * For sign-in and sign-out: null when the request may proceed; otherwise the
 * response. A missing or invalid APP_URL is a server setup problem (500 with
 * its code), not the caller's fault; a mismatch is 403 FORBIDDEN.
 */
export function refuseCrossOrigin(req: NextRequest) {
  try {
    appOrigin();
  } catch (err) {
    if (err instanceof AppUrlError) return jsonNoStore(500, { error: err.code });
    throw err;
  }
  return checkOrigin(req) ? null : jsonNoStore(403, { error: 'FORBIDDEN' });
}
