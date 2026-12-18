import type { NextRequest } from 'next/server';

export function checkOrigin(req: NextRequest): boolean {
  const appUrl = process.env.NEXT_PUBLIC_APP_URL ?? '';
  const origin = req.headers.get('origin');
  if (origin) return origin === appUrl;
  const referer = req.headers.get('referer');
  if (referer) {
    try {
      return new URL(referer).origin === new URL(appUrl).origin;
    } catch {
      return false;
    }
  }
  return false;
}
