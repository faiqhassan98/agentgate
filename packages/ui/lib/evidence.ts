import { assertOk, FetchError } from './fetchJson';

/** gateway EvidenceService TERMINAL_STATES: the only runs GET /actions/:id/evidence exports (else 409). */
export const EVIDENCE_STATES: ReadonlySet<string> = new Set(['executed', 'failed', 'blocked', 'rejected', 'expired', 'outcome_unknown']);

export function canExportEvidence(state: string): boolean {
  return EVIDENCE_STATES.has(state);
}

export interface EvidenceDownload {
  fileName: string;
  /** false when the gateway has no signing key: the bundle's signature is null. */
  signed: boolean;
  keyId: string | null;
}

/**
 * One export: POSTs to the UI proxy (each call writes an evidence_exported
 * audit event, so this only ever runs on an explicit click), then saves the
 * bytes exactly as received. Unsigned bundles get "-unsigned" in the name.
 */
export async function downloadEvidence(correlationId: string): Promise<EvidenceDownload> {
  const res = await assertOk(await fetch(`/api/actions/${encodeURIComponent(correlationId)}/evidence`, { method: 'POST', cache: 'no-store' }));
  const bytes = await res.arrayBuffer();
  let bundle: { signature?: unknown; key_id?: unknown };
  try {
    bundle = JSON.parse(new TextDecoder().decode(bytes)) as typeof bundle;
  } catch {
    throw new FetchError(502, 'GATEWAY_BAD_RESPONSE');
  }
  const signed = typeof bundle.signature === 'string' && bundle.signature.length > 0;
  const keyId = signed && typeof bundle.key_id === 'string' ? bundle.key_id : null;
  const fileName = `pactra-evidence-${correlationId}${signed ? '' : '-unsigned'}.json`;

  const url = URL.createObjectURL(new Blob([bytes], { type: 'application/json' }));
  const a = document.createElement('a');
  a.href = url;
  a.download = fileName;
  a.hidden = true;
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
  return { fileName, signed, keyId };
}

const EVIDENCE_ERROR_TEXT: Record<string, string> = {
  RUN_NOT_TERMINAL: 'This run hasn’t finished yet, so the gateway won’t export it.',
  AUDIT_PROOF_FAILED: 'This run can’t be verified against the audit log, so the gateway won’t export it. Tell your administrator.',
  EXPORT_TOO_LARGE: 'This export is too large, so the gateway refused it. Nothing was exported. Narrow the time window or export single runs.',
  NOT_FOUND: 'The gateway has no run with this ID.',
  EVIDENCE_SERVICE_UNAVAILABLE: 'Evidence export isn’t available on this gateway right now.',
  GATEWAY_UNREACHABLE: 'Can’t reach the gateway. Nothing was exported.',
  GATEWAY_TIMEOUT: 'The gateway didn’t answer in time. If the export finished there, it shows in the audit log.',
  GATEWAY_BAD_RESPONSE: 'The gateway’s answer wasn’t a valid evidence bundle. Nothing was saved.',
  GATEWAY_CONNECTION_LOST: 'The connection to the gateway dropped. If the export finished there, it shows in the audit log.',
  GATEWAY_AUTH_FAILED: 'The gateway didn’t accept the UI’s credentials. Nothing was exported. Check APPROVER_TOKEN in the UI’s settings.',
  RATE_LIMITED: 'The gateway is busy. Nothing was exported; try again in a moment.',
  UNAUTHENTICATED: 'Your session has ended. Sign in again to export.',
};

export function evidenceErrorText(error: unknown): string {
  if (error instanceof FetchError) {
    return (error.code && EVIDENCE_ERROR_TEXT[error.code]) || `Couldn’t export the evidence bundle (${error.code ?? `HTTP ${error.status}`}).`;
  }
  return 'Couldn’t export the evidence bundle.';
}
