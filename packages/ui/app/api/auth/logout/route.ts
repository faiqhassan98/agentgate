import type { NextRequest, NextResponse } from 'next/server';
import { getIronSession } from 'iron-session';
import { cookies } from 'next/headers';
import { sessionOptions, type SessionData } from '@/lib/session';
import { refuseCrossOrigin } from '@/lib/checkOrigin';
import { jsonNoStore } from '@/lib/proxy';

/** Origin-checked, so another site can't sign the user out. */
export async function POST(req: NextRequest): Promise<NextResponse> {
  const refused = refuseCrossOrigin(req);
  if (refused) return refused;
  const cookieStore = await cookies();
  const session = await getIronSession<SessionData>(cookieStore, sessionOptions);
  session.destroy();
  return jsonNoStore(200, { ok: true });
}
