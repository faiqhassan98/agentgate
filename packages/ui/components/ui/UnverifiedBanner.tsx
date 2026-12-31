/**
 * Rows the gateway hid from a run list because the audit log doesn't show the
 * gateway wrote them (GET /runs: unverified_hidden). They were inserted
 * straight into the database, so the banner says so and points at the
 * recovery procedure. "N+" when the gateway hasn't checked every row yet.
 *
 * Rows it has not told apart yet (unverified_unchecked) are said separately and
 * in a neutral tone: some may be genuine runs missing from the list.
 */
export interface UnverifiedCounts {
  unverified_hidden?: number;
  unverified_hidden_exact?: boolean;
  unverified_unchecked?: number;
}

/** "500", or "500+" when that is a lower bound; null when nothing is hidden. */
export function hiddenCountText(c: UnverifiedCounts | undefined): string | null {
  const n = c?.unverified_hidden;
  if (typeof n !== 'number' || !Number.isFinite(n) || n <= 0) return null;
  return c?.unverified_hidden_exact === false ? `${n}+` : String(n);
}

/** Rows not yet checked (0 when there are none, or an older gateway doesn't say). */
export function uncheckedCount(c: UnverifiedCounts | undefined): number {
  const n = c?.unverified_unchecked;
  return typeof n === 'number' && Number.isFinite(n) && n > 0 ? n : 0;
}

export function UnverifiedBanner({ counts, where }: { counts: UnverifiedCounts | undefined; where: 'queue' | 'history' }) {
  const text = hiddenCountText(counts);
  const unchecked = uncheckedCount(counts);
  return (
    <>
      {text !== null && (
        <div role="status" data-unverified-banner className="mb-4 rounded-lg border border-danger/30 bg-danger/10 px-4 py-3 text-sm text-danger">
          <span className="font-semibold">{text} {text === '1' ? 'row' : 'rows'} hidden from {where === 'queue' ? 'the queue' : 'this list'}:</span>{' '}
          the gateway can’t verify them. They weren’t written by the gateway, so someone may have written to its database
          directly. Tell whoever runs the gateway (docs/operations.md, “Recovering from a compromised database login”).
        </div>
      )}
      {unchecked > 0 && (
        <p role="status" data-unchecked-note className="mb-4 text-sm text-fg-muted">
          {unchecked} {unchecked === 1 ? 'row' : 'rows'} not yet checked by the gateway
          {where === 'queue' ? ': the queue may be missing runs. More are checked on each refresh.' : '. More are checked as you load the list.'}
        </p>
      )}
    </>
  );
}
