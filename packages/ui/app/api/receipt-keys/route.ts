import { NextResponse } from 'next/server';
import { gatewayFetch } from '@/lib/gateway';
import { requireSession } from '@/lib/requireSession';
import { passThroughJson } from '@/lib/proxy';

/** Receipt signing public keys (the gateway route is public; this proxy still requires a session). */
export async function GET(): Promise<NextResponse> {
  const denied = await requireSession();
  if (denied) return denied;
  return passThroughJson(await gatewayFetch('/receipt-keys'));
}
