export const ESCALATION_CAP = 10;
export const ESCALATION_WINDOW_MS = 5 * 60 * 1000;

/** Write/destructive runs only; reads are bounded by READ_RATE_CAP instead. */
export const GRIND_CAP = 50;
export const GRIND_WINDOW_MS = 10 * 60 * 1000;

/** Pre-INSERT flood guard: runs of every class per actor over the window. */
export const PRE_CHECK_CAP = 1000;
export const PRE_CHECK_WINDOW_MS = 10 * 60_000;

export const MISMATCH_CAP = 10;
export const MISMATCH_WINDOW_MS = 5 * 60_000;

/**
 * Read calls per actor/tool/minute before reads escalate to approval. Writes and destructive
 * actions have no rate cap: they always escalate, so ESCALATION_CAP is their real limit.
 */
export const READ_RATE_CAP = 200;
/** rate_cap.action_count's ceiling (the database refuses more, migration 030). */
export const RATE_COUNT_MAX = 1_000_000;

/** Max canonical-JSON bytes of connector output stored for the agent. */
export const RESULT_MAX_BYTES = 256 * 1024;
