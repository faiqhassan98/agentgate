import type { NextRequest, NextResponse } from 'next/server';
import { getIronSession } from 'iron-session';
import { cookies } from 'next/headers';
import { sessionOptions, type SessionData } from '@/lib/session';
import { checkOrigin } from '@/lib/checkOrigin';
import { jsonNoStore } from '@/lib/proxy';

/** Origin-checked, so another site can't sign the user out. */
export async function POST(req: NextRequest): Promise<NextResponse> {
  if (!checkOrigin(req)) return jsonNoStore(403, { error: 'FORBIDDEN' });
  const cookieStore = await cookies();
  const session = await getIronSession<SessionData>(cookieStore, sessionOptions);
  session.destroy();
  return jsonNoStore(200, { ok: true });
}
