import { NextResponse, type NextRequest } from 'next/server';
import { gatewayFetch } from '@/lib/gateway';
import { requireSession } from '@/lib/requireSession';
import { checkOrigin } from '@/lib/checkOrigin';
import { bodyReadErrorCode, jsonNoStore, NO_STORE, passThroughJson } from '@/lib/proxy';
import { UUID_RE } from '@/lib/runLookup';

/**
 * Evidence bundle for one finished run. POST (with the origin check) even
 * though the gateway route is a GET: every export writes an evidence_exported
 * audit event, so it must never be triggered by a link, prefetch or cache.
 * A 200 is passed through byte for byte so its signature stays checkable.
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

  const res = await gatewayFetch(`/actions/${encodeURIComponent(id)}/evidence`, { method: 'GET' });
  if (res.status !== 200) return passThroughJson(res);

  let bytes: ArrayBuffer;
  try {
    bytes = await res.arrayBuffer();
  } catch (err) {
    return jsonNoStore(502, { error: bodyReadErrorCode(err) });
  }
  try {
    JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes));
  } catch {
    return jsonNoStore(502, { error: 'GATEWAY_BAD_RESPONSE' });
  }
  return new NextResponse(bytes, {
    status: 200,
    headers: {
      ...NO_STORE,
      'Content-Type': 'application/json; charset=utf-8',
      'Content-Disposition': `attachment; filename="pactra-evidence-${id}.json"`,
      'X-Content-Type-Options': 'nosniff',
    },
  });
}
