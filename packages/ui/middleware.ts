import { NextResponse } from 'next/server';
import type { NextRequest } from 'next/server';
import { getIronSession } from 'iron-session';
import { sessionOptions, type SessionData } from '@/lib/session';
import { cookies } from 'next/headers';
import { NO_STORE } from '@/lib/proxy';
import { NEXT_PATHS } from '@/lib/nextPath';

// Static assets the logged-out login page needs. Exact paths only; public/ has other files.
const PUBLIC_ASSETS = new Set(['/pactra-loader.gif', '/icon.svg', '/favicon.ico']);

export async function middleware(req: NextRequest) {
  const { pathname } = req.nextUrl;

  if (pathname === '/login' || pathname.startsWith('/api/auth/') || PUBLIC_ASSETS.has(pathname)) {
    return NextResponse.next();
  }

  const cookieStore = await cookies();
  const session = await getIronSession<SessionData>(cookieStore, sessionOptions);

  if (!session.authenticated) {
    if (pathname.startsWith('/api/')) {
      return NextResponse.json({ error: 'UNAUTHENTICATED' }, { status: 401, headers: NO_STORE });
    }
    // Back to this page after sign-in, if it is one of the allowed pages (exact match).
    const url = req.nextUrl.clone();
    url.pathname = '/login';
    url.search = NEXT_PATHS.has(pathname) && pathname !== '/' ? `?next=${encodeURIComponent(pathname)}` : '';
    return NextResponse.redirect(url);
  }

  return NextResponse.next();
}

export const config = {
  matcher: ['/((?!_next/static|_next/image|favicon.ico).*)'],
};
