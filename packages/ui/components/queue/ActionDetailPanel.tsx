'use client';

import { useEffect, useState } from 'react';
import { SchemaFieldRenderer } from '@/components/detail/SchemaFieldRenderer';
import { DestructiveConfirm } from '@/components/detail/DestructiveConfirm';
import { RawPayloadToggle } from '@/components/detail/RawPayloadToggle';
import { Spinner } from '@/components/ui/Spinner';
import { LoadError } from '@/components/ui/LoadError';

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
}

const RISK_TIER_BADGE: Record<1 | 2 | 3, string> = {
  1: 'text-[#166534] dark:text-[#4ade80] bg-[#166534]/[0.08] dark:bg-[#4ade80]/[0.08] ring-[#166534]/20 dark:ring-[#4ade80]/20',
  2: 'text-[#92400e] dark:text-[#fbbf24] bg-[#92400e]/[0.08] dark:bg-[#fbbf24]/[0.08] ring-[#92400e]/20 dark:ring-[#fbbf24]/20',
  3: 'text-[#991b1b] dark:text-[#f87171] bg-[#991b1b]/[0.08] dark:bg-[#f87171]/[0.08] ring-[#991b1b]/20 dark:ring-[#f87171]/20',
};

const RISK_TIER_LABEL: Record<1 | 2 | 3, string> = {
  1: 'Low risk',
  2: 'Medium risk',
  3: 'High risk',
};


export function ActionDetailPanel({ run, isOpen, onClose }: Props) {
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
      } else {
        const err = await res.json() as { error?: string };
        setActionError(err.error ?? 'Reject failed.');
      }
    } finally {
      setPendingAction(null);
    }
  }

  return (
    <>
      {/* Backdrop — fades with the panel */}
      <div
        className={`fixed inset-0 bg-black/40 z-40 motion-safe:transition-opacity motion-safe:duration-200 ${isOpen ? 'opacity-100' : 'opacity-0'}`}
        onClick={onClose}
        aria-hidden="true"
      />

      {/* Panel — slides in from right */}
      <div
        className={`fixed right-0 top-0 h-full w-full max-w-xl z-50 bg-white dark:bg-zinc-900 border-l border-zinc-200 dark:border-zinc-800 shadow-md dark:shadow-none overflow-y-auto motion-safe:transition-transform motion-safe:duration-[250ms] motion-safe:ease-out ${isOpen ? 'translate-x-0' : 'translate-x-full'}`}
        role="dialog"
        aria-modal="true"
        aria-label="Action detail"
      >
        {/* Header */}
        <div className="flex items-start justify-between px-6 py-5 border-b border-zinc-200 dark:border-zinc-800">
          <div className="min-w-0 flex-1 pr-4">
            <div className="flex items-center gap-2 mb-1">
              <span className={`inline-flex items-center rounded px-1.5 py-0.5 text-xs font-medium ring-1 ring-inset ${RISK_TIER_BADGE[run.risk_tier]}`}>
                {RISK_TIER_LABEL[run.risk_tier]}
              </span>
            </div>
            <h2 className="font-mono font-semibold text-base text-zinc-900 dark:text-zinc-50 truncate">
              {run.tool_name}
            </h2>
            <p className="mt-0.5 font-mono text-xs text-zinc-500 dark:text-zinc-400 truncate">
              {run.actor_id}
            </p>
          </div>

          {/* Close button — circular, neutral hover, never red */}
          <button
            onClick={onClose}
            className="shrink-0 flex items-center justify-center w-8 h-8 rounded-full text-zinc-500 hover:bg-zinc-100 dark:hover:bg-zinc-800 hover:text-zinc-700 dark:hover:text-zinc-300 focus:outline-none focus-visible:ring-2 focus-visible:ring-brand-500 dark:focus-visible:ring-brand-300 motion-safe:transition-colors motion-safe:duration-150"
            aria-label="Close panel"
          >
            <svg width="14" height="14" viewBox="0 0 14 14" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" aria-hidden="true">
              <path d="M1 1l12 12M13 1L1 13" />
            </svg>
          </button>
        </div>

        <div className="p-6 space-y-6">
          {loading && (
            <div className="flex items-center gap-2 text-sm text-zinc-500 dark:text-zinc-400">
              <Spinner className="w-4 h-4" />
              Loading…
            </div>
          )}

          {done && (
            <div className={`rounded-md p-4 text-sm font-medium ${
              done === 'approved'
                ? 'bg-green-50 dark:bg-green-900/20 text-success dark:text-success-dark'
                : 'bg-zinc-100 dark:bg-zinc-800 text-zinc-700 dark:text-zinc-300'
            }`}>
              {done === 'approved' ? 'Approved successfully.' : 'Rejected.'}
            </div>
          )}

          {voteState && !done && (
            <div className="rounded-md p-4 text-sm font-medium bg-brand-50 dark:bg-brand-800/20 text-brand-700 dark:text-brand-300 border border-brand-500/20 dark:border-brand-300/20">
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
            <p className="text-sm text-danger dark:text-danger-dark">{actionError}</p>
          )}

          {detail && !done && (
            <>
              {(detail.quorum_threshold ?? 1) > 1 && (
                <div className="rounded-md border border-brand-500/20 dark:border-brand-300/20 bg-brand-50 dark:bg-brand-800/20 px-4 py-3 text-sm">
                  <div className="font-medium text-brand-700 dark:text-brand-300 mb-1">
                    Multi-approver required ({detail.quorum_threshold} votes)
                  </div>
                  <div className="text-brand-600 dark:text-brand-400">
                    {detail.votes_so_far ?? 0} of {detail.quorum_threshold} votes received
                    {detail.has_voted && ' · Your vote is recorded'}
                  </div>
                </div>
              )}

              <div>
                <div className="text-xs font-medium text-zinc-500 dark:text-zinc-400 mb-1">
                  Binding hash{' '}
                  <span className="text-zinc-400 dark:text-zinc-500 font-normal">
                    (verified server-side on approve)
                  </span>
                </div>
                <div className="flex items-center gap-2">
                  <code className="font-mono text-xs text-zinc-800 dark:text-zinc-200 break-all">
                    {detail.binding_hash}
                  </code>
                  <button
                    onClick={() => void navigator.clipboard.writeText(detail.binding_hash)}
                    className="shrink-0 text-xs rounded px-2 py-1 border border-zinc-200 dark:border-zinc-700 text-zinc-600 dark:text-zinc-400 hover:bg-zinc-100 dark:hover:bg-zinc-800 focus:outline-none focus-visible:ring-2 focus-visible:ring-brand-500 dark:focus-visible:ring-brand-300 motion-safe:transition-colors motion-safe:duration-150"
                  >
                    Copy
                  </button>
                </div>
              </div>

              <div>
                <div className="text-xs font-medium text-zinc-500 dark:text-zinc-400 mb-2">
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
                  disabled={pendingAction !== null}
                />
              ) : (
                <div className="space-y-4">
                  <div>
                    <label
                      htmlFor="rejection-note"
                      className="block text-xs font-medium text-zinc-500 dark:text-zinc-400 mb-1"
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
                      className="w-full rounded border border-zinc-300 dark:border-zinc-700 bg-white dark:bg-zinc-800 px-3 py-2 text-sm text-zinc-900 dark:text-zinc-50 focus:outline-none focus-visible:ring-2 focus-visible:ring-brand-500 dark:focus-visible:ring-brand-300"
                    />
                    <p id="rejection-note-hint" className="mt-1 text-xs text-zinc-500 dark:text-zinc-400">
                      Saved permanently in the audit log. Don&apos;t include personal data.
                    </p>
                  </div>
                  <div className="flex gap-3">
                    <button
                      onClick={() => void handleApprove(detail.binding_hash)}
                      disabled={pendingAction !== null || detail.has_voted === true || voteState !== null}
                      className="inline-flex items-center gap-2 rounded bg-gradient-to-r from-violet-700 to-brand-700 hover:from-violet-600 hover:to-brand-600 text-white text-sm font-medium py-2 px-4 focus:outline-none focus-visible:ring-2 focus-visible:ring-violet-600 focus-visible:ring-offset-2 disabled:opacity-50 motion-safe:transition-[background,box-shadow] motion-safe:duration-200 motion-safe:hover:shadow-violet-glow"
                    >
                      {pendingAction === 'approve' ? (
                        <>
                          <Spinner className="w-4 h-4" />
                          Approving…
                        </>
                      ) : (detail.has_voted === true || voteState !== null) ? (
                        'Vote Recorded'
                      ) : (
                        'Approve'
                      )}
                    </button>
                    <button
                      onClick={() => void handleReject(rejectionNote.trim())}
                      disabled={pendingAction !== null}
                      className="inline-flex items-center gap-2 rounded border border-zinc-300 dark:border-zinc-700 text-zinc-700 dark:text-zinc-300 text-sm font-medium py-2 px-4 hover:bg-zinc-100 dark:hover:bg-zinc-800 focus:outline-none focus-visible:ring-2 focus-visible:ring-brand-500 dark:focus-visible:ring-brand-300 disabled:opacity-50 motion-safe:transition-colors motion-safe:duration-150"
                    >
                      {pendingAction === 'reject' ? (
                        <>
                          <Spinner className="w-4 h-4" />
                          Rejecting…
                        </>
                      ) : (
                        'Reject'
                      )}
                    </button>
                  </div>
                </div>
              )}
            </>
          )}
        </div>
      </div>
    </>
  );
}
