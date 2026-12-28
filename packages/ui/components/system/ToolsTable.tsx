'use client';

import { Badge } from '@/components/ui/Badge';
import { Card } from '@/components/ui/Card';
import { LoadError } from '@/components/ui/LoadError';
import { Shimmer } from '@/components/ui/Shimmer';
import { SafeText } from '@/components/ui/SafeText';
import { Table, TBody, TD, TH, THead, TR } from '@/components/ui/Table';
import { fetchJson } from '@/lib/fetchJson';
import { formatDateTime } from '@/lib/datetime';
import { ACTION_CLASS_TONE, RISK_SHORT, RISK_TONE, isActionClass } from '@/lib/runDisplay';
import { breakerVerdict, type CatalogResponse, type CircuitBreaker } from '@/lib/system';
import { SYSTEM_REFRESH_MS, useSystemCard } from './SystemRefresh';
import { BLOCKED_TOOL_LABEL, BLOCKED_TOOL_NOTE, isBlockedTool } from '@/lib/blockedTools';

/** Same cycle as every System health card (the catalog too, so an outage shows at once). */
export const BREAKERS_REFRESH_MS = SYSTEM_REFRESH_MS;

interface Row { name: string; inCatalog: boolean; blocked?: boolean; actionClass?: string; riskTier?: number; breaker?: CircuitBreaker }

function rowsOf(catalog: CatalogResponse, breakers: CircuitBreaker[]): Row[] {
  const byTool = new Map(breakers.map(b => [b.tool_name, b]));
  const rows: Row[] = catalog.tools.map(t => ({ name: t.name, inCatalog: true, blocked: isBlockedTool(t), actionClass: t.action_class, riskTier: t.risk_tier, breaker: byTool.get(t.name) }));
  const known = new Set(catalog.tools.map(t => t.name));
  for (const b of breakers) if (!known.has(b.tool_name)) rows.push({ name: b.tool_name, inCatalog: false, breaker: b });
  return rows;
}

/** Header count: tripped circuit breakers only. */
export function trippedText(n: number): string {
  return `${n} circuit breaker${n === 1 ? '' : 's'} tripped`;
}

function BreakerCell({ b }: { b?: CircuitBreaker }) {
  const v = breakerVerdict(b);
  return (
    <div data-breaker-status={v.label} className="space-y-1">
      <Badge tone={v.tone} dot>{v.label}</Badge>
      <p className="text-xs text-fg-muted">{v.detail}</p>
      {b && (b.last_error_at || b.tripped_at || b.reset_at) && (
        <p className="text-xs text-fg-muted">
          {b.last_error_at && <>Last error {formatDateTime(b.last_error_at)}. </>}
          {b.tripped && b.tripped_at && <>Tripped {formatDateTime(b.tripped_at)}. </>}
          {b.tripped && b.reset_at && <>Resets {formatDateTime(b.reset_at)}.</>}
        </p>
      )}
    </div>
  );
}

/** Catalog tools with their circuit-breaker state, marking tools whose every call is blocked. Read-only; no allowlists (the approver catalog has none). */
export function ToolsTable() {
  const catalog = useSystemCard<CatalogResponse>('catalog', (url: string) => fetchJson<CatalogResponse>(url));
  // Own SWR key: the sidebar strip reads the same route with a fetcher that doesn't throw.
  const breakers = useSystemCard<{ circuit_breakers: CircuitBreaker[] }>('breakers', ([, url]: readonly [string, string]) => fetchJson<{ circuit_breakers: CircuitBreaker[] }>(url));
  // Old breaker states are never shown as current: an error replaces the table, and says when it last loaded.
  const lastOkAt = catalog.lastOkAt !== null && breakers.lastOkAt !== null ? Math.min(catalog.lastOkAt, breakers.lastOkAt) : null;

  const error = catalog.error ?? breakers.error;
  const retry = () => { void catalog.mutate(); void breakers.mutate(); };
  const loading = !error && (!catalog.data || !breakers.data);
  const rows = catalog.data && breakers.data ? rowsOf(catalog.data, breakers.data.circuit_breakers) : [];
  const tripped = rows.filter(r => r.breaker?.tripped && (!r.breaker.reset_at || Date.parse(r.breaker.reset_at) > Date.now())).length;

  return (
    <section aria-labelledby="tools-title" data-system-card="tools" tabIndex={-1} className="space-y-3 rounded-sm focus:outline-none focus-visible:ring-2 focus-visible:ring-focus">
      <div className="flex flex-wrap items-baseline justify-between gap-2">
        <h2 id="tools-title" className="font-display text-base font-semibold text-fg">Tools and circuit breakers</h2>
        {/* Hidden while a refresh fails: "0 circuit breakers tripped" from before an outage must not read as current.
            Counts tripped breakers only, not tools blocked for having no allowed resources (marked per row). */}
        {catalog.data && !error && (
          <p className="min-w-0 max-w-full text-xs text-fg-muted">
            {/* A version can be a 64-character hash with no break points: let it break anywhere. */}
            Catalog version <code data-catalog-version className="font-mono text-fg [overflow-wrap:anywhere]">{catalog.data.catalog_version ?? 'not set'}</code>
            {' · '}{catalog.data.tools.length} tool{catalog.data.tools.length === 1 ? '' : 's'}
            {breakers.data && <>{' · '}<span data-breakers-tripped>{trippedText(tripped)}</span></>}
          </p>
        )}
      </div>

      {error ? (
        <Card><LoadError title="Couldn’t load the tools and circuit breakers." error={error} onRetry={retry} lastOkAt={lastOkAt}
          focusTarget={() => document.querySelector<HTMLElement>('[data-system-card="tools"]')} /></Card>
      ) : loading ? (
        <Card className="space-y-3 p-5" aria-hidden="true">
          {[0, 1, 2, 3].map(i => <Shimmer key={i} className="h-8 w-full" />)}
        </Card>
      ) : rows.length === 0 ? (
        <Card className="p-8 text-center">
          <p className="text-sm font-medium text-fg">The catalog has no tools.</p>
          <p className="mt-1 text-xs text-fg-muted">Nothing can be proposed until tools are added to the gateway’s catalog.</p>
        </Card>
      ) : (
        <Table stack className="md:table-fixed">
          <THead>
            <tr>
              <TH className="w-[30%] px-4">Tool</TH>
              <TH className="w-[14%] px-4">Action</TH>
              <TH className="w-[12%] px-4">Risk</TH>
              <TH className="px-4">Circuit breaker</TH>
            </tr>
          </THead>
          <TBody>
            {rows.map(r => (
              <TR key={r.name} data-tool-row={r.name}>
                <TD className="px-4 align-top">
                  <span className="break-all font-mono text-sm text-fg"><SafeText text={r.name} /></span>
                  {!r.inCatalog && <span className="mt-1 block text-xs text-fg-muted">Not in the current catalog</span>}
                  {r.blocked && (
                    <span data-tool-blocked className="mt-1 block space-y-1">
                      <Badge tone="danger" dot>{BLOCKED_TOOL_LABEL}</Badge>
                      <span className="block text-xs text-fg-muted">{BLOCKED_TOOL_NOTE}</span>
                    </span>
                  )}
                </TD>
                <TD label="Action" className="px-4 align-top">
                  {isActionClass(r.actionClass) ? <Badge tone={ACTION_CLASS_TONE[r.actionClass]}>{r.actionClass}</Badge> : <span className="text-fg-muted" aria-label="Not available">—</span>}
                </TD>
                <TD label="Risk" className="px-4 align-top">
                  {r.riskTier === 1 || r.riskTier === 2 || r.riskTier === 3
                    ? <Badge tone={RISK_TONE[r.riskTier]}>{RISK_SHORT[r.riskTier]}</Badge>
                    : <span className="text-fg-muted" aria-label="Not available">—</span>}
                </TD>
                <TD label="Circuit breaker" className="px-4 align-top"><BreakerCell b={r.breaker} /></TD>
              </TR>
            ))}
          </TBody>
        </Table>
      )}
    </section>
  );
}
