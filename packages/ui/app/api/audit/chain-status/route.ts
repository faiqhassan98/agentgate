import type { NextResponse } from 'next/server';
import { gatewayFetch } from '@/lib/gateway';
import { requireSession } from '@/lib/requireSession';
import { passThroughJson } from '@/lib/proxy';

export async function GET(): Promise<NextResponse> {
  const denied = await requireSession();
  if (denied) return denied;
  return passThroughJson(await gatewayFetch('/audit/chain-status'));
}
