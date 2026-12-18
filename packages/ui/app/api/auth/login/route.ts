import { NextRequest, NextResponse } from 'next/server';
import { getIronSession } from 'iron-session';
import { cookies } from 'next/headers';
import { timingSafeEqual } from 'crypto';
import { sessionOptions, type SessionData } from '@/lib/session';
import { extractIp, checkLoginRateLimit, recordLoginFailure, clearLoginBucket } from '@/lib/loginBucket';

export async function POST(req: NextRequest): Promise<NextResponse> {
  const ip = extractIp(req.headers);
  const rateCheck = checkLoginRateLimit(ip);
  if (rateCheck.limited) {
    return NextResponse.json(
      { error: 'TOO_MANY_REQUESTS' },
      { status: 429, headers: { 'Retry-After': String(rateCheck.retryAfterSec) } },
    );
  }

  const body = await req.json() as { token?: string };
  const submittedToken = body.token ?? '';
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
    return NextResponse.json({ error: 'INVALID_TOKEN' }, { status: 401 });
  }

  clearLoginBucket(ip);

  const cookieStore = await cookies();
  const session = await getIronSession<SessionData>(cookieStore, sessionOptions);
  session.authenticated = true;
  await session.save();

  return NextResponse.json({ ok: true });
}
