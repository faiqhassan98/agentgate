import { NextResponse } from 'next/server';
import { gatewayFetch } from '@/lib/gateway';

export async function GET(): Promise<NextResponse> {
  const res = await gatewayFetch('/audit/chain-status');
  const data: unknown = await res.json();
  return NextResponse.json(data, { status: res.status });
}
