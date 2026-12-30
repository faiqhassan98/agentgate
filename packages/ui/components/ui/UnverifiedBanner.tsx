/**
 * Rows the gateway hid from a run list because the audit log doesn't show the
 * gateway wrote them (GET /runs: unverified_hidden). They were inserted
 * straight into the database, so the banner says so and points at the
 * recovery procedure. "N+" when the gateway hasn't checked every row yet.
 */
export interface UnverifiedCounts {
  unverified_hidden?: number;
  unverified_hidden_exact?: boolean;
}

/** "500", or "500+" when that is a lower bound; null when nothing is hidden. */
export function hiddenCountText(c: UnverifiedCounts | undefined): string | null {
  const n = c?.unverified_hidden;
  if (typeof n !== 'number' || !Number.isFinite(n) || n <= 0) return null;
  return c?.unverified_hidden_exact === false ? `${n}+` : String(n);
}

export function UnverifiedBanner({ counts, where }: { counts: UnverifiedCounts | undefined; where: 'queue' | 'history' }) {
  const text = hiddenCountText(counts);
  if (text === null) return null;
  const rows = text === '1' ? 'row' : 'rows';
  return (
    <div role="status" data-unverified-banner className="mb-4 rounded-lg border border-danger/30 bg-danger/10 px-4 py-3 text-sm text-danger">
      <span className="font-semibold">{text} {rows} hidden from {where === 'queue' ? 'the queue' : 'this list'}:</span>{' '}
      the gateway can’t verify them. They weren’t written by the gateway, so someone may have written to its database
      directly. Tell whoever runs the gateway (docs/operations.md, “Recovering from a compromised database login”).
    </div>
  );
}
