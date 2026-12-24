'use client';

import { useEffect, useState } from 'react';
import { SchemaFieldRenderer } from '@/components/detail/SchemaFieldRenderer';
import { DestructiveConfirm } from '@/components/detail/DestructiveConfirm';
import { RawPayloadToggle } from '@/components/detail/RawPayloadToggle';
import { LoadError } from '@/components/ui/LoadError';
import { Badge } from '@/components/ui/Badge';
import { Button } from '@/components/ui/Button';
import { Panel } from '@/components/ui/Panel';
import { Skeleton } from '@/components/ui/Skeleton';
import { useToast } from '@/components/ui/Toast';
import { RISK_LABEL, RISK_TONE } from '@/lib/runDisplay';

interface Run {
  id: string;
  correlation_id: string;
  tool_name: string;
  actor_id: string;
  risk_tier: 1 | 2 | 3;
  ttl_expires_at: string | null;
}

interface DetailResponse {
  payload: Record<string, unknown>;
  binding_hash: string;
  catalog_version: string | null;
  tool_name: string;
  action_class: 'read' | 'write' | 'destructive';
  actor_id: string;
  ttl_expires_at: string | null;
  quorum_threshold?: number;
  votes_so_far?: number;
  voted_approver_ids?: string[];
  has_voted?: boolean;
}

interface CatalogTool {
  name: string;
  action_class: string;
  risk_tier: number;
  schema: {
    type?: string;
    properties?: Record<string, { type?: string; description?: string }>;
  };
}

interface CatalogResponse {
  catalog_version: string | null;
  tools: CatalogTool[];
}

interface Props {
  run: Run;
  isOpen: boolean;
  onClose: () => void;
  /** Where focus goes when the panel closes (see useDialogFocus). */
  returnFocus?: () => HTMLElement | null;
}

export function ActionDetailPanel({ run, isOpen, onClose, returnFocus }: Props) {
  const toast = useToast();
  const [detail, setDetail] = useState<DetailResponse | null>(null);
  const [catalog, setCatalog] = useState<CatalogResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [actionError, setActionError] = useState<string | null>(null);
  const [pendingAction, setPendingAction] = useState<'approve' | 'reject' | null>(null);
  const [done, setDone] = useState<'approved' | 'rejected' | null>(null);
  const [voteState, setVoteState] = useState<{ votesSoFar: number; quorumThreshold: number } | null>(null);
  const [rejectionNote, setRejectionNote] = useState('');

  const [loadError, setLoadError] = useState<string | null>(null);
  const [reloadKey, setReloadKey] = useState(0);

  useEffect(() => {
    setLoading(true);
    setLoadError(null);
    Promise.all([
      fetch(`/api/approval/${encodeURIComponent(run.correlation_id)}/detail`).then(async r => {
        if (!r.ok) throw new Error(`Detail fetch failed: ${r.status}`);
        return r.json() as Promise<DetailResponse>;
      }),
      fetch('/api/catalog').then(async r => {
        if (!r.ok) throw new Error(`Catalog fetch failed: ${r.status}`);
        return r.json() as Promise<CatalogResponse>;
      }),
    ]).then(([d, c]) => {
      setDetail(d);
      setCatalog(c);
    }).catch((err: unknown) => {
      setLoadError(err instanceof Error ? err.message : 'Failed to load detail.');
    }).finally(() => setLoading(false));
  }, [run.correlation_id, reloadKey]);

  const schema = catalog?.tools.find(t => t.name === run.tool_name)?.schema ?? {};

  async function handleApprove(bindingHash: string) {
    setActionError(null);
    setPendingAction('approve');
    try {
      const res = await fetch(`/api/approval/${encodeURIComponent(run.correlation_id)}/approve`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ binding_hash: bindingHash }),
      });
      if (res.status === 202) {
        const body = await res.json() as { votes_so_far: number; quorum_threshold: number };
        setVoteState({ votesSoFar: body.votes_so_far, quorumThreshold: body.quorum_threshold });
      } else if (res.ok) {
        setDone('approved');
        toast.success(`Approved ${run.tool_name}`);
      } else {
        const err = await res.json() as { error?: string };
        setActionError(err.error ?? 'Approve failed.');
      }
    } finally {
      setPendingAction(null);
    }
  }

  async function handleReject(note: string) {
    setActionError(null);
    setPendingAction('reject');
    try {
      const res = await fetch(`/api/approval/${encodeURIComponent(run.correlation_id)}/reject`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(note ? { rejection_note: note } : {}),
      });
      if (res.ok) {
        setDone('rejected');
        toast.success(`Rejected ${run.tool_name}`);
      } else {
        const err = await res.json() as { error?: string };
        setActionError(err.error ?? 'Reject failed.');
      }
    } finally {
      setPendingAction(null);
    }
  }

  const inFlight = pendingAction !== null;
  const voted = detail?.has_voted === true || voteState !== null;

  return (
    <Panel
      open={isOpen}
      onClose={onClose}
      // While approve/reject is in flight the panel can't be dismissed.
      dismissible={!inFlight}
      returnFocus={returnFocus}
      eyebrow={<Badge tone={RISK_TONE[run.risk_tier]}>{RISK_LABEL[run.risk_tier]}</Badge>}
      title={run.tool_name}
      subtitle={run.actor_id}
    >
      <div className="space-y-6 p-6">
        {loading && (
          <div className="space-y-4" aria-busy="true" aria-label="Loading action detail">
            <Skeleton className="h-4 w-40" />
            <Skeleton className="h-3 w-full" />
            <Skeleton className="h-24 w-full" />
            <Skeleton className="h-9 w-48" />
          </div>
        )}

        {done && (
          <div
            role="status"
            className={`rounded-lg p-4 text-sm font-medium ${
              done === 'approved' ? 'bg-success/10 text-success' : 'bg-surface-2 text-fg'
            }`}
          >
            {done === 'approved' ? 'Approved successfully.' : 'Rejected.'}
          </div>
        )}

        {voteState && !done && (
          <div role="status" className="rounded-lg border border-brand-violet/25 bg-brand-violet/10 p-4 text-sm font-medium text-fg">
            Your vote recorded ({voteState.votesSoFar}/{voteState.quorumThreshold}) — waiting on {voteState.quorumThreshold - voteState.votesSoFar} more approver{voteState.quorumThreshold - voteState.votesSoFar === 1 ? '' : 's'}.
          </div>
        )}

        {!loading && !done && loadError && (
          <LoadError
            title="Could not load this action."
            error={new Error(loadError)}
            onRetry={() => setReloadKey(k => k + 1)}
          />
        )}

        {!loading && !done && actionError && (
          <p role="alert" className="text-sm text-danger">{actionError}</p>
        )}

        {detail && !done && (
          <>
            {(detail.quorum_threshold ?? 1) > 1 && (
              <div className="rounded-lg border border-brand-violet/25 bg-brand-violet/10 px-4 py-3 text-sm">
                <div className="mb-1 font-medium text-brand-violet">
                  Multi-approver required ({detail.quorum_threshold} votes)
                </div>
                <div className="text-fg">
                  {detail.votes_so_far ?? 0} of {detail.quorum_threshold} votes received
                  {detail.has_voted && ' · Your vote is recorded'}
                </div>
              </div>
            )}

            <div>
              <div className="mb-1.5 text-[11px] font-medium uppercase tracking-[0.06em] text-fg-subtle">
                Binding hash{' '}
                <span className="font-normal normal-case tracking-normal">
                  (verified server-side on approve)
                </span>
              </div>
              <div className="flex items-center gap-2">
                <code className="break-all font-mono text-xs text-fg">
                  {detail.binding_hash}
                </code>
                <Button size="sm" className="shrink-0" onClick={() => void navigator.clipboard.writeText(detail.binding_hash)}>
                  Copy
                </Button>
              </div>
            </div>

            <div>
              <div className="mb-2 text-[11px] font-medium uppercase tracking-[0.06em] text-fg-subtle">
                Payload fields
              </div>
              <SchemaFieldRenderer schema={schema} payload={detail.payload} />
              <RawPayloadToggle payload={detail.payload} />
            </div>

            {detail.action_class === 'destructive' ? (
              <DestructiveConfirm
                toolName={run.tool_name}
                bindingHash={detail.binding_hash}
                onApprove={handleApprove}
                onReject={handleReject}
                disabled={inFlight}
              />
            ) : (
              <div className="space-y-4">
                <div>
                  <label
                    htmlFor="rejection-note"
                    className="mb-1 block text-xs font-medium text-fg-muted"
                  >
                    Rejection note (optional)
                  </label>
                  <textarea
                    id="rejection-note"
                    value={rejectionNote}
                    onChange={e => setRejectionNote(e.target.value)}
                    maxLength={500}
                    rows={2}
                    aria-describedby="rejection-note-hint"
                    className="w-full rounded-md border border-line-strong bg-surface px-3 py-2 text-sm text-fg focus:outline-none focus-visible:ring-2 focus-visible:ring-focus"
                  />
                  <p id="rejection-note-hint" className="mt-1 text-xs text-fg-muted">
                    Saved permanently in the audit log. Don&apos;t include personal data.
                  </p>
                </div>
                <div className="flex gap-3">
                  <Button
                    variant="primary"
                    onClick={() => void handleApprove(detail.binding_hash)}
                    disabled={inFlight || voted}
                    loading={pendingAction === 'approve'}
                  >
                    {pendingAction === 'approve' ? 'Approving…' : voted ? 'Vote Recorded' : 'Approve'}
                  </Button>
                  <Button
                    onClick={() => void handleReject(rejectionNote.trim())}
                    disabled={inFlight}
                    loading={pendingAction === 'reject'}
                  >
                    {pendingAction === 'reject' ? 'Rejecting…' : 'Reject'}
                  </Button>
                </div>
              </div>
            )}
          </>
        )}
      </div>
    </Panel>
  );
}
