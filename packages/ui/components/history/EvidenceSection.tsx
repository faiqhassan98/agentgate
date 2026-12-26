'use client';

import { useState } from 'react';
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

  async function exportNow() {
    setS({ kind: 'busy' });
    try {
      const result = await downloadEvidence(correlationId);
      setS({ kind: 'done', result });
      onExported();
    } catch (err) {
      setS({ kind: 'error', text: evidenceErrorText(err) });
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
            A JSON file with this run, its audit events and its receipt. The gateway signs it when a receipt key is configured.
            Every download is recorded in the audit log.
          </p>
          <Button size="sm" onClick={() => void exportNow()} loading={s.kind === 'busy'} disabled={s.kind === 'busy'} data-evidence-download>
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
                    <span className="text-fg-muted">with key <code className="font-mono">{s.result.keyId}</code>. Check it with the gateway’s verify-evidence command.</span>
                  </p>
                ) : (
                  <p className="flex flex-wrap items-center gap-2" data-evidence-unsigned>
                    <Badge tone="warning">Unsigned</Badge>
                    <span className="text-fg-muted">This gateway has no receipt signing key, so the bundle has no signature and nothing in it can be checked against one.</span>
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
