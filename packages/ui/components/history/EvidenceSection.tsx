'use client';

import { useRef, useState } from 'react';
import { Badge } from '@/components/ui/Badge';
import { Button } from '@/components/ui/Button';
import { canExportEvidence, downloadEvidence, evidenceErrorText, type EvidenceDownload } from '@/lib/evidence';
import { stateLabel } from '@/lib/runDisplay';

type State = { kind: 'idle' } | { kind: 'busy' } | { kind: 'done'; result: EvidenceDownload } | { kind: 'error'; text: string };

interface Props {
  correlationId: string;
  state: string;
  /** Called after a successful export (the gateway wrote an evidence_exported event). */
  onExported: () => void;
  sectionLabel: string;
}

/** Download of the run's evidence bundle: finished runs only, explicit click only. */
export function EvidenceSection({ correlationId, state, onExported, sectionLabel }: Props) {
  const [s, setS] = useState<State>({ kind: 'idle' });

  /** Synchronous guard: one export (one audited download) per press, however fast the presses. */
  const guard = useRef(false);

  async function exportNow() {
    if (guard.current) return;
    guard.current = true;
    setS({ kind: 'busy' });
    try {
      const result = await downloadEvidence(correlationId);
      setS({ kind: 'done', result });
      onExported();
    } catch (err) {
      setS({ kind: 'error', text: evidenceErrorText(err) });
    } finally {
      guard.current = false;
    }
  }

  return (
    <section data-section="evidence" aria-labelledby={`evidence-${correlationId}`}>
      <h3 id={`evidence-${correlationId}`} className={sectionLabel}>Evidence bundle</h3>
      {!canExportEvidence(state) ? (
        <p data-evidence-unavailable className="text-xs text-fg-muted">
          The gateway exports evidence once a run has finished. This run is {stateLabel(state).toLowerCase()}.
        </p>
      ) : (
        <div className="space-y-3">
          <p className="text-xs text-fg-muted">
            A JSON file with this run, its audit events and its receipt. To keep the hash chain unbroken it also includes
            neighbouring audit events from other runs: the event just before this run’s first one, and any that fall between this
            run’s events (their type, actor, tool, metadata and payload hash, but not the payload). The gateway signs it when a receipt key is
            configured. Every download is recorded in the audit log.
          </p>
          <Button size="sm" onClick={() => void exportNow()} loading={s.kind === 'busy'} data-evidence-download>
            {s.kind === 'busy' ? 'Preparing…' : 'Download evidence bundle'}
          </Button>
          <div role="status" aria-live="polite" data-evidence-status>
            {s.kind === 'done' && (
              <div className="space-y-1.5 text-xs text-fg">
                <p>
                  Downloaded <code className="break-all font-mono">{s.result.fileName}</code>.
                </p>
                {s.result.signed ? (
                  <p className="flex flex-wrap items-center gap-2">
                    <Badge tone="success">Signed</Badge>
                    <span className="text-fg-muted">with key <code className="font-mono">{s.result.keyId}</code>. Check it with the gateway’s verify-evidence command; in the
                      --key-file, put a <code className="font-mono">#&nbsp;key_id: &lt;id&gt;</code> line above each public key.</span>
                  </p>
                ) : (
                  <p className="flex flex-wrap items-center gap-2" data-evidence-unsigned>
                    <Badge tone="warning">Unsigned</Badge>
                    <span className="text-fg-muted">This gateway has no receipt signing key, so the bundle has no signature and nothing in it can be checked against one.
                      The gateway’s verify-evidence command rejects it unless you pass <code className="font-mono">--allow-unsigned</code>,
                      which only checks that the file agrees with itself: anyone who can edit it can make that pass.</span>
                  </p>
                )}
              </div>
            )}
            {s.kind === 'error' && <p data-evidence-error className="text-xs text-danger">{s.text}</p>}
          </div>
        </div>
      )}
    </section>
  );
}
