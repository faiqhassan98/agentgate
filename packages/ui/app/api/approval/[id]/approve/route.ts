import type { NextRequest, NextResponse } from 'next/server';
import { gatewayFetch } from '@/lib/gateway';
import { requireSession } from '@/lib/requireSession';
import { checkOrigin } from '@/lib/checkOrigin';
import { jsonNoStore, passThroughJson, readRequestJson } from '@/lib/proxy';
import { UUID_RE } from '@/lib/runLookup';

/**
 * Approve a pending run. Session, origin, id and body are all checked before
 * anything is sent to the gateway, so a 401/403/400 here means nothing was sent.
 */
export async function POST(
  req: NextRequest,
  { params }: { params: Promise<{ id: string }> },
): Promise<NextResponse> {
  const denied = await requireSession();
  if (denied) return denied;
  if (!checkOrigin(req)) return jsonNoStore(403, { error: 'FORBIDDEN' });
  const { id } = await params;
  if (!UUID_RE.test(id)) return jsonNoStore(400, { error: 'INVALID_ID' });
  const body = await readRequestJson(req);
  if (body === null || typeof body !== 'object' || Array.isArray(body)) return jsonNoStore(400, { error: 'INVALID_BODY' });
  return passThroughJson(await gatewayFetch(`/approval/${encodeURIComponent(id)}/approve`, {
    method: 'POST',
    body: JSON.stringify(body),
  }));
}
