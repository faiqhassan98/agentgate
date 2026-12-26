import type { NextRequest, NextResponse } from 'next/server';
import { gatewayFetch } from '@/lib/gateway';
import { requireSession } from '@/lib/requireSession';
import { jsonNoStore, passThroughJson } from '@/lib/proxy';
import { UUID_RE } from '@/lib/runLookup';

/** Signed approval receipt for one run (read-only; 404 when none is stored). */
export async function GET(
  _req: NextRequest,
  { params }: { params: Promise<{ id: string }> },
): Promise<NextResponse> {
  const denied = await requireSession();
  if (denied) return denied;
  const { id } = await params;
  if (!UUID_RE.test(id)) return jsonNoStore(400, { error: 'INVALID_ID' });
  return passThroughJson(await gatewayFetch(`/approval/${encodeURIComponent(id)}/receipt`));
}
