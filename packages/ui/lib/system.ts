import type { BadgeTone } from '@/components/ui/Badge';

export interface CircuitBreaker {
  tool_name: string;
  error_count: number;
  last_error_at: string | null;
  /** The gateway's rule (blocking calls now), not the row's flag. Older gateways send the flag. */
  tripped: boolean;
  tripped_at: string | null;
  reset_at: string | null;
  /**
   * Marked tripped, but the gateway ignores the trip (no reset time, or one
   * further ahead than its CIRCUIT_BREAKER_RESET_SECONDS): it didn't write it,
   * and calls are let through. Absent from older gateways.
   */
  trip_ignored?: boolean;
}

export interface CatalogTool {
  name: string;
  action_class?: string;
  risk_tier?: number;
  /** True when every call is blocked (no allowed resources). Absent from older gateways. */
  blocked_no_allowlist?: boolean;
}

/** Approver catalog (GET /catalog): no resource allowlists, only whether a tool's is missing. */
export interface CatalogResponse {
  catalog_version?: string | null;
  tools: CatalogTool[];
}

export interface GatewayPart { status: number; body: unknown }
export interface SystemStatus { health: GatewayPart; ready: GatewayPart }

export interface ReceiptKey { id: string; public_key_pem: string; active: boolean }

export interface Verdict { label: string; tone: BadgeTone; detail: string }

/** The usual answers, also used to size the loading placeholders. */
export const LIVENESS_OK_DETAIL = 'The gateway process answered /health. That route checks nothing else.';
export const READY_OK_DETAIL = 'The database answered and the tool catalog is loaded.';

/** GET /health: the process answered. Nothing else is checked by it. */
export function livenessVerdict(p: GatewayPart): Verdict {
  if (p.status === 200 && (p.body as { ok?: unknown } | null)?.ok === true) {
    return { label: 'Responding', tone: 'success', detail: LIVENESS_OK_DETAIL };
  }
  return { label: 'Not responding', tone: 'danger', detail: `/health answered HTTP ${p.status}.` };
}

const NOT_READY: Record<string, string> = {
  db_unavailable: 'The database is unreachable.',
  catalog_not_loaded: 'The tool catalog isn’t loaded.',
};

/** GET /ready: database reachable and catalog loaded (503 with a reason otherwise). */
export function readinessVerdict(p: GatewayPart): Verdict {
  const body = p.body as { ok?: unknown; reason?: unknown } | null;
  if (p.status === 200 && body?.ok === true) {
    return { label: 'Ready', tone: 'success', detail: READY_OK_DETAIL };
  }
  const reason = typeof body?.reason === 'string' ? body.reason : null;
  return {
    label: 'Not ready',
    tone: 'danger',
    detail: reason ? `${NOT_READY[reason] ?? 'The gateway reported a problem.'} (${reason})` : `/ready answered HTTP ${p.status}.`,
  };
}

/**
 * The gateway's run index (docs/operations.md, "The run index"), from /ready.
 * null when the gateway doesn't report one (older gateways, or /ready failed).
 * /ready stays 200 whatever the index does: it is a hint, and until it is
 * built the gateway also walks its database as before.
 */
export function runIndexVerdict(p: GatewayPart): Verdict | null {
  const body = p.body as { run_index?: unknown; run_index_problem?: unknown } | null;
  const state = body?.run_index;
  if (typeof state !== 'string') return null;
  const problem = typeof body?.run_index_problem === 'string' ? body.run_index_problem : null;
  if (state === 'building') {
    return { label: 'Building', tone: 'warning', detail: 'The gateway is indexing runs after starting. Until it finishes, it also walks its database as before, and the queue may be incomplete.' };
  }
  if (state === 'rebuilding') {
    return { label: 'Rebuilding', tone: 'warning', detail: 'The audit log went back to an earlier point (database restored?), so the gateway is re-indexing runs. The runs already indexed are still used meanwhile.' };
  }
  if (state !== 'ready') {
    return { label: 'Unknown state', tone: 'warning', detail: `The gateway reported a run index state this page doesn’t know (${state.slice(0, 40)}).` };
  }
  if (problem === 'refresh_failing') {
    return { label: 'Refresh failing', tone: 'warning', detail: 'Re-reading the indexed runs failed; the last values are kept and the gateway retries. Changes made by other gateway instances may show late.' };
  }
  if (problem === 'over_limit') {
    return { label: 'Over limit', tone: 'warning', detail: 'More runs are waiting in working states than RUN_INDEX_WARN_ENTRIES; none is dropped. Check why runs are piling up.' };
  }
  if (problem !== null) {
    return { label: 'Problem', tone: 'warning', detail: `The gateway reported a run index problem this page doesn’t know (${problem.slice(0, 40)}).` };
  }
  return { label: 'Ready', tone: 'success', detail: 'Runs waiting for approval or execution are indexed, so the queue, executor and sweeper find them however many rows the database holds.' };
}

/**
 * One tool's circuit breaker, worded from the gateway's rule
 * (connectors/breakerRule.ts): the gateway reports `tripped` only while the
 * trip blocks calls, and `trip_ignored` for a row marked tripped that it
 * ignores. An older gateway sends the row's flag; then calls are blocked while
 * it is set AND reset_at is unset or still in the future. No row means no
 * errors were ever recorded for the tool, which is not the same as a verified
 * healthy tool.
 */
export function breakerVerdict(b: CircuitBreaker | undefined, now: number = Date.now()): Verdict {
  if (!b) {
    return { label: 'No errors recorded', tone: 'neutral', detail: 'No breaker row for this tool. That isn’t a health check: it may never have been called.' };
  }
  const errors = `${b.error_count} error${b.error_count === 1 ? '' : 's'} recorded`;
  if (b.trip_ignored === true && !b.tripped) {
    return {
      label: 'Trip ignored', tone: 'warning',
      detail: `Marked tripped, but not as the gateway trips a breaker (no reset time, or one too far ahead), so the gateway ignores it and lets calls through. Check the gateway's security log. ${errors}.`,
    };
  }
  if (b.tripped) {
    const resetAt = b.reset_at ? Date.parse(b.reset_at) : null;
    if (resetAt === null) return { label: 'Tripped', tone: 'danger', detail: `Blocking new calls. No reset time is set. ${errors}.` };
    if (resetAt > now) return { label: 'Tripped', tone: 'danger', detail: `Blocking new calls until its reset time. ${errors}.` };
    return { label: 'Reset time passed', tone: 'warning', detail: `Still marked tripped, but its reset time has passed, so calls are let through. ${errors}.` };
  }
  if (b.error_count > 0) return { label: errors, tone: 'neutral', detail: 'Not tripped.' };
  return { label: 'No errors recorded', tone: 'neutral', detail: 'Not tripped.' };
}

export interface BreakerSummary { short: [string, string]; label: string; tone: BadgeTone }

/**
 * Counts for the collapsed sidebar rail, from the same verdicts as breakerVerdict.
 * Never says "ok" or "healthy": breakers only record errors.
 */
export function breakerSummary(breakers: CircuitBreaker[], now: number = Date.now()): BreakerSummary {
  const labels = breakers.map(b => breakerVerdict(b, now).label);
  const tripped = labels.filter(l => l === 'Tripped').length;
  const ignored = labels.filter(l => l === 'Trip ignored').length;
  const resetPassed = labels.filter(l => l === 'Reset time passed').length;
  const plural = (n: number) => `${n} circuit breaker${n === 1 ? '' : 's'}`;
  if (tripped > 0) return { short: [String(tripped), 'tripped'], label: `${plural(tripped)} tripped`, tone: 'danger' };
  if (ignored > 0) return { short: [String(ignored), 'ignored'], label: `${plural(ignored)} marked tripped, ignored by the gateway`, tone: 'warning' };
  if (resetPassed > 0) return { short: [String(resetPassed), 'reset'], label: `${plural(resetPassed)} still marked tripped, reset time passed`, tone: 'warning' };
  return { short: ['0', 'tripped'], label: 'No circuit breakers tripped', tone: 'neutral' };
}
