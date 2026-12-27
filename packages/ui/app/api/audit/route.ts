import type { NextRequest, NextResponse } from 'next/server';
import { gatewayFetch } from '@/lib/gateway';
import { requireSession } from '@/lib/requireSession';
import { passThroughJson } from '@/lib/proxy';

export async function GET(req: NextRequest): Promise<NextResponse> {
  const denied = await requireSession();
  if (denied) return denied;
  const qs = req.nextUrl.searchParams.toString();
  return passThroughJson(await gatewayFetch(`/audit${qs ? `?${qs}` : ''}`));
}
