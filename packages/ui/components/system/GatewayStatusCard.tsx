'use client';

import useSWR from 'swr';
import { Badge } from '@/components/ui/Badge';
import { Button } from '@/components/ui/Button';
import { Card } from '@/components/ui/Card';
import { LoadError } from '@/components/ui/LoadError';
import { Shimmer } from '@/components/ui/Shimmer';
import { fetchJson } from '@/lib/fetchJson';
import { formatDateTime } from '@/lib/datetime';
import { livenessVerdict, readinessVerdict, type SystemStatus, type Verdict } from '@/lib/system';

export const SYSTEM_STATUS_REFRESH_MS = 15_000;

interface Checked { status: SystemStatus; receivedAt: number }

const fetchStatus = async (url: string): Promise<Checked> =>
  ({ status: await fetchJson<SystemStatus>(url), receivedAt: Date.now() });

function VerdictRow({ name, route, v }: { name: string; route: string; v: Verdict }) {
  return (
    <div data-gateway-check={route} className="flex flex-wrap items-start justify-between gap-x-4 gap-y-1 py-3">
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
  const { data, error, isLoading, mutate } = useSWR<Checked>(['system-status', '/api/system/status'], ([, url]: [string, string]) => fetchStatus(url), {
    refreshInterval: SYSTEM_STATUS_REFRESH_MS,
    revalidateOnFocus: false,
  });

  return (
    <Card aria-labelledby="gateway-status-title" role="region" data-system-card="gateway" tabIndex={-1} className="p-5 focus:outline-none focus-visible:ring-2 focus-visible:ring-focus">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h2 id="gateway-status-title" className="font-display text-base font-semibold text-fg">Gateway</h2>
          <p className="mt-0.5 text-xs text-fg-muted">
            {data ? <>Checked at <time dateTime={new Date(data.receivedAt).toISOString()}>{formatDateTime(new Date(data.receivedAt))}</time> (this browser’s clock)</> : 'Liveness and readiness probes'}
          </p>
        </div>
        {data && <Button size="sm" onClick={() => void mutate()}>Check again</Button>}
      </div>

      {error ? (
        <div className="mt-3"><LoadError compact title="Couldn’t check the gateway." error={error} onRetry={() => void mutate()}
          focusTarget={() => document.querySelector<HTMLElement>('[data-system-card="gateway"]')} /></div>
      ) : isLoading || !data ? (
        <div className="mt-4 space-y-3" aria-hidden="true">
          <Shimmer className="h-10 w-full" /><Shimmer className="h-10 w-full" />
        </div>
      ) : (
        <div className="mt-2 divide-y divide-line">
          <VerdictRow name="Liveness" route="/health" v={livenessVerdict(data.status.health)} />
          <VerdictRow name="Readiness" route="/ready" v={readinessVerdict(data.status.ready)} />
        </div>
      )}
      <p className="mt-3 text-xs text-fg-muted">
        The gateway doesn’t report executor, sweeper or connector health, so they aren’t shown.
      </p>
    </Card>
  );
}
