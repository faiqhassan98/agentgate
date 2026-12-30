/**
 * repair-receipts: operator-run receipt repair, for decisions the automatic
 * repair leaves alone (older than its look-back window, or made while receipt
 * signing was off: no receipt marker in the decision's audit event).
 *
 * Every decision must pass the same proof as the automatic repair
 * (proveDecision in src/receipt/repair.ts). Receipts signed here carry
 * repaired_at, and backfilled (unmarked) ones list the fields that could not
 * be proven in `unverified`.
 *
 * Always run --dry-run first: it lists what would be signed and what would be
 * refused, with the check that failed, and writes nothing. Signing needs
 * --confirm.
 *
 * Run with the gateway's own environment (DATABASE_URL, AUDIT_HMAC_KEYS,
 * RECEIPT_SIGNING_KEYS, PAYLOAD_KEYS, identity settings, ...).
 *
 *   repair-receipts --dry-run --since <ISO time> [--until <ISO time>] [--include-unmarked] [--include-legacy] [--limit N]
 *   repair-receipts --confirm --since <ISO time> [--until <ISO time>] [--include-unmarked] [--include-legacy] [--limit N]
 *
 * --include-legacy: also decisions made before correlation binding (migration
 * 026). Their audit events don't name the run's correlation_id, so the
 * receipt lists 'correlation_id' in `unverified` (taken from the run's row).
 * A legacy decision without a receipt marker also needs --include-unmarked.
 *
 * A decision counts as having a receipt only if a stored one verifies with
 * the gateway's receipt keys: junk rows (migration 027) are listed in
 * `junk_receipt_rows_for` and don't stop signing.
 *
 * Exit codes:
 *   0 — done; nothing refused
 *   1 — done, but at least one decision was refused or could not be processed
 *   2 — usage or configuration error (nothing written)
 *   3 — the database was unavailable
 */
import { Pool } from 'pg';
import { loadConfig } from '../config';
import { CLI_POOL_OPTIONS, isUnavailableError } from '../db/pool';
import { pinnedConnection } from '../db/session';
import { ringProblem } from '../audit/keyRegistry';
import {
  findCandidates, hasValidReceipt, insertReceipt, proveDecision, repairContext, repairKeys, type RepairContext, type RefusalCheck,
} from '../receipt/repair';
import { signReceipt } from '../receipt/signer';

export const USAGE =
  'Usage: repair-receipts (--dry-run | --confirm) --since <ISO time> [--until <ISO time>] [--include-unmarked] [--include-legacy] [--limit N]\n' +
  'Run --dry-run first; --confirm signs.';

const MAX_LIMIT = 10_000;
const PAGE = 100;

export interface RepairReceiptsArgs {
  mode: 'dry-run' | 'confirm';
  since: Date;
  until: Date | null;
  includeUnmarked: boolean;
  /** Default false. */
  includeLegacy?: boolean;
  limit: number;
}

/** Parses argv (without node and script). Returns an error message for anything unexpected. */
export function parseRepairArgs(args: string[]): RepairReceiptsArgs | { error: string } {
  let dry = false;
  let confirm = false;
  let since: Date | null = null;
  let until: Date | null = null;
  let includeUnmarked = false;
  let includeLegacy = false;
  let limit = 1000;
  const time = (v: string | undefined): Date | null => {
    if (v === undefined || v === '') return null;
    const d = new Date(v);
    return Number.isNaN(d.getTime()) ? null : d;
  };
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a === '--dry-run') dry = true;
    else if (a === '--confirm') confirm = true;
    else if (a === '--include-unmarked') includeUnmarked = true;
    else if (a === '--include-legacy') includeLegacy = true;
    else if (a === '--since') { since = time(args[++i]); if (!since) return { error: '--since needs an ISO 8601 time' }; }
    else if (a === '--until') { until = time(args[++i]); if (!until) return { error: '--until needs an ISO 8601 time' }; }
    else if (a === '--limit') {
      const n = Number(args[++i]);
      if (!Number.isInteger(n) || n < 1 || n > MAX_LIMIT) return { error: `--limit must be an integer from 1 to ${MAX_LIMIT}` };
      limit = n;
    } else return { error: `unknown argument: ${String(a)}` };
  }
  if (dry === confirm) return { error: 'pass exactly one of --dry-run (report only) and --confirm (sign)' };
  if (!since) return { error: '--since is required' };
  if (until && until <= since) return { error: '--until must be after --since' };
  return { mode: dry ? 'dry-run' : 'confirm', since, until, includeUnmarked, ...(includeLegacy ? { includeLegacy } : {}), limit };
}

interface Listed {
  correlation_id: string;
  decision: 'approved' | 'rejected';
  approver_id: string;
  decided_at: string;
  /** False: no receipt marker (backfill); the receipt lists `unverified`. */
  marked: boolean;
  unverified: string[];
}

export interface RepairReceiptsResult { exitCode: 0 | 1 | 2 | 3; output: string }

/** The testable core: examines (and with --confirm signs) the decisions in the window. */
export async function runRepairReceipts(pool: Pool, ctx: RepairContext, args: RepairReceiptsArgs): Promise<RepairReceiptsResult> {
  // A wrong audit key value for a registered id would refuse genuine decisions (migration 031).
  const ringRefusal = await ringProblem(pool, ctx.auditKeys);
  if (ringRefusal !== null) return { exitCode: 2, output: JSON.stringify({ ok: false, reason: ringRefusal }) };
  const sign: Listed[] = [];
  const already: string[] = [];
  const refused: Array<{ correlation_id: string; check: RefusalCheck; detail: string }> = [];
  const errors: Array<{ correlation_id: string; error: string }> = [];
  const junkFor: string[] = [];
  let after: { decidedAt: Date; id: string } | null = null;
  let seen = 0;
  let more = false;
  try {
    for (;;) {
      const page = await findCandidates(pool, {
        since: args.since, until: args.until, includeUnmarked: args.includeUnmarked, includeLegacy: args.includeLegacy ?? false,
        skip: [], after, limit: Math.min(PAGE, args.limit - seen + 1),
      });
      if (page.length === 0) break;
      for (const c of page) {
        if (seen === args.limit) { more = true; break; }
        seen++;
        after = { decidedAt: c.decision_at, id: c.id };
        try {
          const proof = await proveDecision(pool, ctx, c, { allowUnmarked: args.includeUnmarked, allowLegacy: args.includeLegacy ?? false });
          if (!proof.ok) { refused.push({ correlation_id: c.correlation_id, check: proof.check, detail: proof.detail }); continue; }
          const r = proof.receipt;
          if (await hasValidReceipt(pool, ctx, c, proof.decision)) { already.push(r.correlation_id); continue; }
          if (c.has_receipt_rows) junkFor.push(r.correlation_id);
          const item: Listed = {
            correlation_id: r.correlation_id, decision: r.decision, approver_id: r.approver_id,
            decided_at: r.decided_at, marked: r.unverified === undefined, unverified: r.unverified ?? [],
          };
          if (args.mode === 'dry-run') { sign.push(item); continue; }
          if (await insertReceipt(pool, signReceipt(r, ctx.receiptKeys), repairKeys(ctx), proof.decision)) sign.push(item);
          else already.push(r.correlation_id);
        } catch (err) {
          if (isUnavailableError(err)) throw err;
          const e = err as { code?: unknown; name?: unknown };
          errors.push({ correlation_id: c.correlation_id, error: typeof e.code === 'string' ? e.code : String(e.name ?? 'error') });
        }
      }
      if (more || page.length < PAGE) break;
    }
  } catch (err) {
    if (isUnavailableError(err)) {
      return { exitCode: 3, output: JSON.stringify({ ok: false, reason: 'database unavailable', signed_so_far: args.mode === 'confirm' ? sign.length : 0 }) };
    }
    throw err;
  }

  const body = {
    ok: refused.length === 0 && errors.length === 0,
    mode: args.mode,
    window: { since: args.since.toISOString(), until: args.until?.toISOString() ?? null },
    include_unmarked: args.includeUnmarked,
    include_legacy: args.includeLegacy ?? false,
    ...(args.mode === 'dry-run' ? { would_sign: sign } : { signed: sign }),
    already_had_receipt: already,
    junk_receipt_rows_for: junkFor,
    refused,
    errors,
    more,
  };
  return { exitCode: body.ok ? 0 : 1, output: JSON.stringify(body, null, 2) };
}

async function main(): Promise<void> {
  const parsed = parseRepairArgs(process.argv.slice(2));
  if ('error' in parsed) {
    process.stderr.write(`${parsed.error}\n${USAGE}\n`);
    process.exit(2);
  }
  let ctx: RepairContext | undefined;
  let databaseUrl: string;
  try {
    const config = loadConfig();
    ctx = repairContext(config);
    databaseUrl = config.databaseUrl;
  } catch (err) {
    process.stderr.write(`configuration error: ${(err as Error).message}\n`);
    process.exit(2);
  }
  if (!ctx) {
    process.stderr.write('receipt signing is not configured (RECEIPT_SIGNING_KEYS); nothing to do\n');
    process.exit(2);
  }
  const pool = new Pool({ ...pinnedConnection(databaseUrl), max: 2, ...CLI_POOL_OPTIONS });
  pool.on('error', () => { /* an idle connection died; the next query reports it */ });
  let result: RepairReceiptsResult;
  try {
    result = await runRepairReceipts(pool, ctx, parsed);
  } catch (err) {
    result = { exitCode: 3, output: JSON.stringify({ ok: false, reason: 'failed', error: (err as { code?: unknown }).code ?? (err as Error).name }) };
  } finally {
    await pool.end().catch(() => { /* ignore */ });
  }
  process.stdout.write(result.output + '\n');
  process.exit(result.exitCode);
}

if (require.main === module) {
  void main();
}
