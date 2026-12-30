import { FetchError } from './fetchJson';

/** Codes the UI's gateway proxy (lib/gateway.ts) returns when the gateway didn't answer. */
const UNREACHABLE_CODES = new Set(['GATEWAY_UNREACHABLE', 'GATEWAY_TIMEOUT', 'GATEWAY_CONNECTION_LOST']);

export function isGatewayUnreachable(error: unknown): boolean {
  return error instanceof FetchError && error.code !== null && UNREACHABLE_CODES.has(error.code);
}

/**
 * The gateway (or the UI's own gate in front of it) is limiting requests:
 * "try again later", never an outage.
 */
export function isGatewayBusy(error: unknown): boolean {
  return error instanceof FetchError && error.status === 429;
}

/** Approve/reject answers that mean the run isn't pending any more (decided or expired elsewhere). */
const NO_LONGER_PENDING = new Set(['NOT_FOUND', 'STATE_CONFLICT', 'INVALID_TRANSITION']);

export function meansNoLongerPending(code: string | null): boolean {
  return code !== null && NO_LONGER_PENDING.has(code);
}

/**
 * AUDIT_PROOF_FAILED: the gateway can't prove the run from its HMAC-verified
 * audit log (a row written outside the gateway, or one that disagrees with
 * the log). Nothing is decided on it, and it is never shown as genuine.
 */
export const AUDIT_PROOF_TEXT =
  'This run can’t be verified against the audit log, so nothing was decided. Don’t act on it; tell your administrator.';

export function isAuditProofFailed(error: unknown): boolean {
  return error instanceof FetchError && error.code === 'AUDIT_PROOF_FAILED';
}

/** RECEIPT_INVALID: stored receipts exist, but none carries a valid signature from the gateway. */
export const RECEIPT_INVALID_TEXT =
  'The stored receipt for this decision doesn’t carry a valid signature from the gateway, so it isn’t shown. Tell your administrator.';

/** The gateway refused the UI's own credentials (its 401, passed on by the proxy as 502 GATEWAY_AUTH_FAILED). */
export const GATEWAY_AUTH_TEXT = 'The gateway didn’t accept the UI’s credentials, so nothing was decided. Check APPROVER_TOKEN in the UI’s settings.';

const ACTION_ERROR_TEXT: Record<string, string> = {
  APPROVAL_EXPIRED: 'Time ran out before the gateway received this. Nothing was approved.',
  PAYLOAD_HASH_MISMATCH: "The payload didn’t match the one you reviewed, so the gateway rejected the run.",
  PAYLOAD_INTEGRITY_FAILED: 'The stored payload failed its integrity check. Nothing was approved.',
  CATALOG_CHANGED: "The tool catalog changed after this run was proposed, so it can’t be approved.",
  SELF_APPROVAL_FORBIDDEN: "You can’t approve a request made under your own identity.",
  DUPLICATE_VOTE: "You’ve already voted on this run.",
  OUTCOME_UNKNOWN: "This run’s outcome is unknown and needs an operator to resolve it.",
  AUDIT_PROOF_FAILED: AUDIT_PROOF_TEXT,
  NOT_FOUND: 'This run is no longer pending.',
  STATE_CONFLICT: 'This run is no longer pending.',
  INVALID_TRANSITION: 'This run is no longer pending.',
  // Only when no connection was made (lib/gateway.ts): then nothing was sent.
  GATEWAY_UNREACHABLE: "Can’t reach the gateway. Nothing was sent; try again when it’s back.",
  GATEWAY_AUTH_FAILED: GATEWAY_AUTH_TEXT,
  // The gateway's throttle runs before the decision is read; the UI's own gate never sent it.
  RATE_LIMITED: "The gateway is busy, so this wasn’t sent. Try again in a moment.",
  AUTH_RATE_LIMITED: "The gateway is busy, so this wasn’t sent. Try again in a moment.",
};

/**
 * 5xx answers that prove the decision wasn't applied: the UI never connected
 * to the gateway, or the gateway refused the UI's own token before reading
 * the request. Every other 5xx (a timeout, a dropped connection, an answer
 * that isn't JSON, the gateway's own 500/503) may come after the gateway
 * applied it, so the outcome is unknown.
 */
const NOT_APPLIED_5XX = new Set(['GATEWAY_UNREACHABLE', 'GATEWAY_AUTH_FAILED']);

export function decisionUnconfirmed(status: number, code: string | null): boolean {
  return status >= 500 && !(code !== null && NOT_APPLIED_5XX.has(code));
}

/** A plain sentence for a failed approve or reject. */
export function actionErrorText(verb: 'Approve' | 'Reject', code: string | null, status: number): string {
  if (code && ACTION_ERROR_TEXT[code]) return ACTION_ERROR_TEXT[code];
  if (status === 429) return ACTION_ERROR_TEXT.RATE_LIMITED!;
  return `${verb} failed (${code ?? `HTTP ${status}`}).`;
}
