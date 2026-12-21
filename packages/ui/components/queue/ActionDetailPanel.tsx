'use client';

import { useEffect, useState } from 'react';
import { SchemaFieldRenderer } from '@/components/detail/SchemaFieldRenderer';
import { DestructiveConfirm } from '@/components/detail/DestructiveConfirm';
import { RawPayloadToggle } from '@/components/detail/RawPayloadToggle';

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
  onClose: () => void;
}

export function ActionDetailPanel({ run, onClose }: Props) {
  const [detail, setDetail] = useState<DetailResponse | null>(null);
  const [catalog, setCatalog] = useState<CatalogResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [actionError, setActionError] = useState<string | null>(null);
  const [actionLoading, setActionLoading] = useState(false);
  const [done, setDone] = useState<'approved' | 'rejected' | null>(null);
  const [voteState, setVoteState] = useState<{ votesSoFar: number; quorumThreshold: number } | null>(null);

  useEffect(() => {
    setLoading(true);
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
      setActionError(err instanceof Error ? err.message : 'Failed to load detail.');
    }).finally(() => setLoading(false));
  }, [run.correlation_id]);

  const schema = catalog?.tools.find(t => t.name === run.tool_name)?.schema ?? {};

  async function handleApprove(bindingHash: string) {
    setActionError(null);
    setActionLoading(true);
    try {
      const res = await fetch(`/api/approval/${encodeURIComponent(run.correlation_id)}/approve`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ binding_hash: bindingHash }),
      });
      if (res.status === 202) {
        // Vote recorded but quorum not yet met — distinct from full approval (200).
        // Treating 202 as 'approved' was a bug: the run is still pending_approval.
        const body = await res.json() as { votes_so_far: number; quorum_threshold: number };
        setVoteState({ votesSoFar: body.votes_so_far, quorumThreshold: body.quorum_threshold });
      } else if (res.ok) {
        setDone('approved');
      } else {
        const err = await res.json() as { error?: string };
        setActionError(err.error ?? 'Approve failed.');
      }
    } finally {
      setActionLoading(false);
    }
  }

  async function handleReject(reason: string) {
    setActionError(null);
    setActionLoading(true);
    try {
      const res = await fetch(`/api/approval/${encodeURIComponent(run.correlation_id)}/reject`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ reason }),
      });
      if (res.ok) {
        setDone('rejected');
      } else {
        const err = await res.json() as { error?: string };
        setActionError(err.error ?? 'Reject failed.');
      }
    } finally {
      setActionLoading(false);
    }
  }

  return (
    <>
      <div
        className="fixed inset-0 bg-black/40 z-40"
        onClick={onClose}
        aria-hidden="true"
      />
      <div
        className="fixed right-0 top-0 h-full w-full max-w-xl z-50 bg-white dark:bg-zinc-900 border-l border-zinc-200 dark:border-zinc-800 shadow-md dark:shadow-none overflow-y-auto motion-safe:transition-transform motion-safe:duration-200"
        role="dialog"
        aria-modal="true"
        aria-label="Action detail"
      >
        <div className="flex items-center justify-between p-6 border-b border-zinc-200 dark:border-zinc-800">
          <h2 className="text-lg font-semibold text-zinc-900 dark:text-zinc-50 font-mono">
            {run.tool_name}
          </h2>
          <button
            onClick={onClose}
            className="rounded-md p-2 text-zinc-500 hover:bg-zinc-100 dark:hover:bg-zinc-800 focus:outline-none focus:ring-2 focus:ring-indigo-500 motion-safe:transition-colors motion-safe:duration-150"
            aria-label="Close panel"
          >
            ✕
          </button>
        </div>

        <div className="p-6 space-y-6">
          {loading && (
            <p className="text-sm text-zinc-500 dark:text-zinc-400">Loading…</p>
          )}

          {done && (
            <div className={`rounded-md p-4 text-sm font-medium ${
              done === 'approved'
                ? 'bg-green-50 dark:bg-green-900/20 text-[#166534] dark:text-[#4ade80]'
                : 'bg-zinc-100 dark:bg-zinc-800 text-zinc-700 dark:text-zinc-300'
            }`}>
              {done === 'approved' ? 'Approved successfully.' : 'Rejected.'}
            </div>
          )}

          {voteState && !done && (
            <div className="rounded-md p-4 text-sm font-medium bg-indigo-50 dark:bg-indigo-950/40 text-indigo-800 dark:text-indigo-200 border border-indigo-200 dark:border-indigo-800">
              Your vote recorded ({voteState.votesSoFar}/{voteState.quorumThreshold}) — waiting on {voteState.quorumThreshold - voteState.votesSoFar} more approver{voteState.quorumThreshold - voteState.votesSoFar === 1 ? '' : 's'}.
            </div>
          )}

          {!loading && !done && actionError && (
            <p className="text-sm text-[#991b1b] dark:text-[#f87171]">{actionError}</p>
          )}

          {detail && !done && (
            <>
              {(detail.quorum_threshold ?? 1) > 1 && (
                <div className="rounded-md border border-indigo-200 dark:border-indigo-800 bg-indigo-50 dark:bg-indigo-950/40 px-4 py-3 text-sm">
                  <div className="font-medium text-indigo-800 dark:text-indigo-200 mb-1">
                    Multi-approver required ({detail.quorum_threshold} votes)
                  </div>
                  <div className="text-indigo-700 dark:text-indigo-300">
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
                    className="shrink-0 text-xs rounded px-2 py-1 border border-zinc-200 dark:border-zinc-700 text-zinc-600 dark:text-zinc-400 hover:bg-zinc-100 dark:hover:bg-zinc-800 motion-safe:transition-colors motion-safe:duration-150"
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
                  disabled={actionLoading}
                />
              ) : (
                <div className="flex gap-3">
                  <button
                    onClick={() => void handleApprove(detail.binding_hash)}
                    disabled={actionLoading || detail.has_voted === true || voteState !== null}
                    className="rounded bg-indigo-600 hover:bg-indigo-700 text-white text-sm font-medium py-2 px-4 focus:outline-none focus:ring-2 focus:ring-indigo-500 disabled:opacity-50 motion-safe:transition-colors motion-safe:duration-150"
                  >
                    {(detail.has_voted === true || voteState !== null) ? 'Vote Recorded' : 'Approve'}
                  </button>
                  <button
                    onClick={() => void handleReject('rejected by approver')}
                    disabled={actionLoading}
                    className="rounded border border-zinc-300 dark:border-zinc-700 text-zinc-700 dark:text-zinc-300 text-sm font-medium py-2 px-4 hover:bg-zinc-100 dark:hover:bg-zinc-800 focus:outline-none focus:ring-2 focus:ring-indigo-500 disabled:opacity-50 motion-safe:transition-colors motion-safe:duration-150"
                  >
                    Reject
                  </button>
                </div>
              )}
            </>
          )}
        </div>
      </div>
    </>
  );
}
