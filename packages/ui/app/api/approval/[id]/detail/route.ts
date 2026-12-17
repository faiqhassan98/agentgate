import { NextRequest, NextResponse } from 'next/server';
import { gatewayFetch } from '@/lib/gateway';

export async function GET(
  _req: NextRequest,
  { params }: { params: Promise<{ id: string }> },
): Promise<NextResponse> {
  const { id } = await params;
  const res = await gatewayFetch(`/approval/${encodeURIComponent(id)}/detail`);
  const data: unknown = await res.json();
  return NextResponse.json(data, { status: res.status });
}
