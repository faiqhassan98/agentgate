import type { NextRequest, NextResponse } from 'next/server';
import { getIronSession } from 'iron-session';
import { cookies } from 'next/headers';
import { timingSafeEqual } from 'crypto';
import { sessionOptions, type SessionData } from '@/lib/session';
import { refuseCrossOrigin } from '@/lib/checkOrigin';
import { jsonNoStore, readRequestJson } from '@/lib/proxy';
import { extractIp, checkLoginRateLimit, recordLoginFailure, clearLoginBucket } from '@/lib/loginBucket';

export async function POST(req: NextRequest): Promise<NextResponse> {
  // Checked first: a cross-site attempt is refused without touching the rate limit.
  const refused = refuseCrossOrigin(req);
  if (refused) return refused;
  const ip = extractIp(req.headers);
  const rateCheck = checkLoginRateLimit(ip);
  if (rateCheck.limited) {
    return jsonNoStore(429, { error: 'TOO_MANY_REQUESTS' }, { 'Retry-After': String(rateCheck.retryAfterSec) });
  }

  const body = await readRequestJson(req) as { token?: unknown } | null;
  if (body === null || typeof body !== 'object' || Array.isArray(body) || (body.token !== undefined && typeof body.token !== 'string')) {
    return jsonNoStore(400, { error: 'INVALID_BODY' });
  }
  const submittedToken = typeof body.token === 'string' ? body.token : '';
  const expectedToken = process.env.APPROVER_TOKEN ?? '';

  // Never log the submitted token value
  let authenticated = false;
  if (submittedToken.length > 0 && expectedToken.length > 0) {
    try {
      const a = Buffer.from(submittedToken);
      const b = Buffer.from(expectedToken);
      if (a.length === b.length) {
        authenticated = timingSafeEqual(a, b);
      }
    } catch {
      authenticated = false;
    }
  }

  if (!authenticated) {
    recordLoginFailure(ip);
    return jsonNoStore(401, { error: 'INVALID_TOKEN' });
  }

  clearLoginBucket(ip);

  const cookieStore = await cookies();
  const session = await getIronSession<SessionData>(cookieStore, sessionOptions);
  session.authenticated = true;
  await session.save();

  return jsonNoStore(200, { ok: true });
}
