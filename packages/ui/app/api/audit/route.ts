import { NextRequest, NextResponse } from 'next/server';
import { gatewayFetch } from '@/lib/gateway';
import { requireSession } from '@/lib/requireSession';

export async function GET(req: NextRequest): Promise<NextResponse> {
  const denied = await requireSession();
  if (denied) return denied;
  const { searchParams } = req.nextUrl;
  const qs = searchParams.toString();
  const res = await gatewayFetch(`/audit${qs ? `?${qs}` : ''}`);
  const data: unknown = await res.json();
  return NextResponse.json(data, { status: res.status });
}
