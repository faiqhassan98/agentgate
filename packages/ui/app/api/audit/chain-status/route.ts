import { NextResponse } from 'next/server';
import { gatewayFetch } from '@/lib/gateway';
import { requireSession } from '@/lib/requireSession';

export async function GET(): Promise<NextResponse> {
  const denied = await requireSession();
  if (denied) return denied;
  const res = await gatewayFetch('/audit/chain-status');
  const data: unknown = await res.json();
  return NextResponse.json(data, { status: res.status });
}
