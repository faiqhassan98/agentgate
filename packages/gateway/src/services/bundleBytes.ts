import { canonicalizeTo } from '../audit/canonical';
import type { EvidenceBundle } from './EvidenceService';

/** The bytes the bundle signature covers: the canonical body, without the signature. */
export function bundleBytes(b: Omit<EvidenceBundle, 'signature'>): Buffer {
  const parts: Buffer[] = [];
  let buf = '';
  canonicalizeTo({
    v: b.v, bundle_kind: b.bundle_kind, exported_at: b.exported_at, key_id: b.key_id, runs: b.runs, embedded_keys: b.embedded_keys,
    ...(b.excluded_runs !== undefined ? { excluded_runs: b.excluded_runs } : {}),
  }, piece => {
    buf += piece;
    if (buf.length >= 64 * 1024) { parts.push(Buffer.from(buf)); buf = ''; }
  });
  parts.push(Buffer.from(buf));
  return Buffer.concat(parts);
}
