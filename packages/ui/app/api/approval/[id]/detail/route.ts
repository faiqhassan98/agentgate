import { NextRequest, NextResponse } from 'next/server';
import { gatewayFetch } from '@/lib/gateway';
import { requireSession } from '@/lib/requireSession';

export async function GET(
  _req: NextRequest,
  { params }: { params: Promise<{ id: string }> },
): Promise<NextResponse> {
  const denied = await requireSession();
  if (denied) return denied;
  const { id } = await params;
  const res = await gatewayFetch(`/approval/${encodeURIComponent(id)}/detail`);
  const data: unknown = await res.json();
  return NextResponse.json(data, { status: res.status });
}
