import type { NextResponse } from 'next/server';
import { cookies } from 'next/headers';
import { getIronSession } from 'iron-session';
import { sessionOptions, type SessionData } from './session';
import { jsonNoStore } from './proxy';

// Route-level auth check; middleware alone is not a trust boundary (CVE-2025-29927).
export async function requireSession(): Promise<NextResponse | null> {
  const session = await getIronSession<SessionData>(await cookies(), sessionOptions);
  if (session.authenticated !== true) {
    return jsonNoStore(401, { error: 'UNAUTHENTICATED' });
  }
  return null;
}
