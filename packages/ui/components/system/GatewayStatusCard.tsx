'use client';

import { Badge } from '@/components/ui/Badge';
import { Card } from '@/components/ui/Card';
import { LoadError } from '@/components/ui/LoadError';
import { GhostText, Shimmer } from '@/components/ui/Shimmer';
import { fetchJson } from '@/lib/fetchJson';
import { formatDateTime } from '@/lib/datetime';
import { LIVENESS_OK_DETAIL, READY_OK_DETAIL, livenessVerdict, readinessVerdict, runIndexVerdict, type SystemStatus, type Verdict } from '@/lib/system';
import { SYSTEM_REFRESH_MS, useSystemCard } from './SystemRefresh';

/** Same cycle as every System health card. */
export const SYSTEM_STATUS_REFRESH_MS = SYSTEM_REFRESH_MS;

interface Checked { status: SystemStatus; receivedAt: number }

const fetchStatus = async (url: string): Promise<Checked> =>
  ({ status: await fetchJson<SystemStatus>(url), receivedAt: Date.now() });

function VerdictRow({ name, route, v, check }: { name: string; route: string; v: Verdict; check?: string }) {
  return (
    <div data-gateway-check={check ?? route} className="flex flex-wrap items-start justify-between gap-x-4 gap-y-1 py-3">
      <div className="min-w-0">
        <p className="text-sm font-medium text-fg">{name} <code className="font-mono text-xs text-fg-muted">{route}</code></p>
        <p className="mt-0.5 text-xs text-fg-muted">{v.detail}</p>
      </div>
      <Badge tone={v.tone} dot>{v.label}</Badge>
    </div>
  );
}

/** Gateway liveness and readiness. Read-only. */
export function GatewayStatusCard() {
  const { data, error, isLoading, mutate } = useSystemCard<Checked>('status', ([, url]: readonly [string, string]) => fetchStatus(url));

  return (
    <Card aria-labelledby="gateway-status-title" role="region" data-system-card="gateway" tabIndex={-1} className="p-5 focus:outline-none focus-visible:ring-2 focus-visible:ring-focus">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h2 id="gateway-status-title" className="font-display text-base font-semibold text-fg">Gateway</h2>
          <p className="mt-0.5 text-xs text-fg-muted">
            {data ? <>{error ? 'Last successful check at' : 'Checked at'} <time dateTime={new Date(data.receivedAt).toISOString()}>{formatDateTime(new Date(data.receivedAt))}</time> (this browser’s clock)</>
              : !error ? <><span className="sr-only">Liveness and readiness probes</span><GhostText>Checked at Mmm 00, 00:00:00 AM (this browser’s clock)</GhostText></>
              : 'Liveness and readiness probes'}
          </p>
        </div>
      </div>

      {error ? (
        <div className="mt-3"><LoadError compact title="Couldn’t check the gateway." error={error} onRetry={() => void mutate()}
          focusTarget={() => document.querySelector<HTMLElement>('[data-system-card="gateway"]')} /></div>
      ) : isLoading || !data ? (
        // Shaped like the loaded rows (with the usual answers' text), so the cards below don't move.
        <div className="mt-2 divide-y divide-line" aria-hidden="true" data-gateway-skeleton>
          {([['Liveness', '/health', LIVENESS_OK_DETAIL], ['Readiness', '/ready', READY_OK_DETAIL]] as const).map(([name, route, detail]) => (
            <div key={route} className="flex flex-wrap items-start justify-between gap-x-4 gap-y-1 py-3">
              <div className="min-w-0">
                <p className="text-sm font-medium text-fg">{name} <code className="font-mono text-xs text-fg-muted">{route}</code></p>
                <p className="mt-0.5 text-xs"><GhostText>{detail}</GhostText></p>
              </div>
              <Shimmer className="h-[22px] w-24 rounded-full" />
            </div>
          ))}
        </div>
      ) : (
        <div className="mt-2 divide-y divide-line">
          <VerdictRow name="Liveness" route="/health" v={livenessVerdict(data.status.health)} />
          <VerdictRow name="Readiness" route="/ready" v={readinessVerdict(data.status.ready)} />
          {(() => {
            const idx = runIndexVerdict(data.status.ready);
            return idx ? <VerdictRow name="Run index" route="/ready" check="run-index" v={idx} /> : null;
          })()}
        </div>
      )}
      <p className="mt-3 text-xs text-fg-muted">
        The gateway doesn’t report executor, sweeper or connector health, so they aren’t shown.
      </p>
    </Card>
  );
}
