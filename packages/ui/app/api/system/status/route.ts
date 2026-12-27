import { NextResponse } from 'next/server';
import { gatewayFetch } from '@/lib/gateway';
import { requireSession } from '@/lib/requireSession';
import { jsonNoStore, readGatewayJson } from '@/lib/proxy';

const UNREACHABLE = new Set(['GATEWAY_UNREACHABLE', 'GATEWAY_TIMEOUT', 'GATEWAY_CONNECTION_LOST']);

function errorCode(body: unknown): string | null {
  const e = (body as { error?: unknown } | null)?.error;
  return typeof e === 'string' ? e : null;
}

/**
 * The gateway's liveness (/health) and readiness (/ready), checked together.
 * Each part keeps its own HTTP status and body. If neither answered, the whole
 * response is 502 with the proxy's error code (the gateway is unreachable).
 */
export async function GET(): Promise<NextResponse> {
  const denied = await requireSession();
  if (denied) return denied;
  const [health, ready] = await Promise.all([
    gatewayFetch('/health').then(readGatewayJson),
    gatewayFetch('/ready').then(readGatewayJson),
  ]);
  const hCode = errorCode(health.body);
  const rCode = errorCode(ready.body);
  if (health.status === 502 && ready.status === 502 && hCode && UNREACHABLE.has(hCode) && rCode && UNREACHABLE.has(rCode)) {
    return jsonNoStore(502, { error: hCode });
  }
  return jsonNoStore(200, { health: health, ready: ready });
}
