import { FetchError } from './fetchJson';

/** Codes the UI's gateway proxy (lib/gateway.ts) returns when the gateway didn't answer. */
const UNREACHABLE_CODES = new Set(['GATEWAY_UNREACHABLE', 'GATEWAY_TIMEOUT']);

export function isGatewayUnreachable(error: unknown): boolean {
  return error instanceof FetchError && error.code !== null && UNREACHABLE_CODES.has(error.code);
}

/** Approve/reject answers that mean the run isn't pending any more (decided or expired elsewhere). */
const NO_LONGER_PENDING = new Set(['NOT_FOUND', 'STATE_CONFLICT', 'INVALID_TRANSITION']);

export function meansNoLongerPending(code: string | null): boolean {
  return code !== null && NO_LONGER_PENDING.has(code);
}

const ACTION_ERROR_TEXT: Record<string, string> = {
  APPROVAL_EXPIRED: 'Time ran out before the gateway received this. Nothing was approved.',
  PAYLOAD_HASH_MISMATCH: "The payload didn't match the one you reviewed, so the gateway rejected the run.",
  PAYLOAD_INTEGRITY_FAILED: 'The stored payload failed its integrity check. Nothing was approved.',
  CATALOG_CHANGED: "The tool catalog changed after this run was proposed, so it can't be approved.",
  SELF_APPROVAL_FORBIDDEN: "You can't approve a request made under your own identity.",
  DUPLICATE_VOTE: "You've already voted on this run.",
  OUTCOME_UNKNOWN: "This run's outcome is unknown and needs an operator to resolve it.",
  NOT_FOUND: 'This run is no longer pending.',
  STATE_CONFLICT: 'This run is no longer pending.',
  INVALID_TRANSITION: 'This run is no longer pending.',
  GATEWAY_UNREACHABLE: "Can't reach the gateway. Nothing was sent; try again when it's back.",
  GATEWAY_TIMEOUT: "The gateway didn't answer in time. Check the queue before trying again.",
};

/** A plain sentence for a failed approve or reject. */
export function actionErrorText(verb: 'Approve' | 'Reject', code: string | null, status: number): string {
  if (code && ACTION_ERROR_TEXT[code]) return ACTION_ERROR_TEXT[code];
  return `${verb} failed (${code ?? `HTTP ${status}`}).`;
}
