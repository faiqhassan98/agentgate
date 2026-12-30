'use client';

import { forwardRef, useEffect, useLayoutEffect, useMemo, useRef, useState, type ReactNode } from 'react';
import useSWR from 'swr';
import { SchemaFieldRenderer } from '@/components/detail/SchemaFieldRenderer';
import { DangerApproveButton, DestructiveConfirm, WarningIcon, isDestructiveConfirmed } from '@/components/detail/DestructiveConfirm';
import { RawPayloadToggle } from '@/components/detail/RawPayloadToggle';
import { LoadError } from '@/components/ui/LoadError';
import { Badge, type BadgeTone } from '@/components/ui/Badge';
import { Button } from '@/components/ui/Button';
import { Panel } from '@/components/ui/Panel';
import { CopyButton } from '@/components/ui/CopyButton';
import { SafeText } from '@/components/ui/SafeText';
import { PolicyVerdicts } from '@/components/ui/PolicyVerdicts';
import { Shimmer } from '@/components/ui/Shimmer';
import { Skeleton } from '@/components/ui/Skeleton';
import { useToast } from '@/components/ui/Toast';
import { TTLRing } from './TTLRing';
import { ttlWindowMs, type QueueRun } from './RunRow';
import { FetchError, fetchJson } from '@/lib/fetchJson';
import { formatDateTime } from '@/lib/datetime';
import { AUDIT_PROOF_TEXT, actionErrorText, decisionUnconfirmed, isAuditProofFailed, meansNoLongerPending } from '@/lib/gatewayErrors';
import { isSessionEndAnswer, markSessionEnded, requestSignIn, setUnsentNote } from '@/lib/sessionEnd';
import { useSessionEnd } from '@/lib/useSessionEnd';
import { escalationText, readEscalation, readOutcome, type RunOutcome } from '@/lib/escalation';
import { fetchRunAudit } from '@/lib/runAudit';
import { useTTL } from '@/lib/useTTL';
import { hiddenCount, hiddenCountInValue } from '@/lib/unsafeText';
import { focusEl, focusIsLost } from '@/lib/focus';
import { cn } from '@/lib/cn';
import { ACTION_CLASS_TONE, RISK_LABEL, RISK_TONE, isActionClass } from '@/lib/runDisplay';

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

export interface PageTiming {
  serverDate: string | null;
  fetchStart: number;
  clientReceiveTime: number;
}

/** The queue fields the panel uses; the rest of QueueRun is optional. */
type PanelRun = Pick<QueueRun, 'id' | 'correlation_id' | 'tool_name' | 'actor_id' | 'risk_tier' | 'ttl_expires_at'>
  & Partial<Pick<QueueRun, 'created_at' | 'quorum_threshold' | 'votes_so_far' | 'target'>>;

interface Props {
  /** Latest copy of the run from the queue (the last one seen if it has left). */
  run: PanelRun;
  /** Timing of the queue page the run came from, for the TTL countdown. */
  timing?: PageTiming | null;
  /**
   * false once a successful queue refresh no longer lists this run: it was
   * decided or expired elsewhere. The panel stays open and says so.
   */
  stillQueued?: boolean;
  isOpen: boolean;
  onClose: () => void;
  /** Where focus goes when the panel closes (see useDialogFocus). */
  returnFocus?: () => HTMLElement | null;
  /**
   * Refresh the queue: the run has left it (our own final approve/reject
   * succeeded, or the gateway answered that it isn't pending), or an
   * approve/reject couldn't be confirmed. Not called for a 202 quorum vote.
   */
  onQueueChanged?: () => void;
  /**
   * The latest queue refresh failed, so this run's status (decided elsewhere,
   * votes) can't be checked right now. Approve and Reject still ask the gateway.
   */
  refreshFailed?: boolean;
}

export const REFRESH_FAILED_TEXT = "Couldn’t refresh this action’s status, so it may have changed. Approve and Reject still check with the gateway.";

const sectionLabel = 'mb-2 text-[11px] font-medium uppercase tracking-[0.06em] text-fg-subtle';

function Section({ label, children, id }: { label: string; children: ReactNode; id: string }) {
  return (
    <section data-section={id} aria-label={label} tabIndex={-1} className="rounded-sm focus:outline-none focus-visible:ring-2 focus-visible:ring-focus">
      <h3 className={sectionLabel}>{label}</h3>
      {children}
    </section>
  );
}


function outcomeText(o: RunOutcome): string {
  const at = formatDateTime(o.at);
  switch (o.kind) {
    case 'approved': return `Approved by ${o.by ?? 'another approver'} at ${at}.`;
    case 'rejected': return `Rejected by ${o.by ?? 'another approver'} at ${at}.`;
    case 'expired': return `Expired at ${at}.`;
    case 'failed': return `Failed at ${at}${o.reason ? ` (${o.reason})` : ''}.`;
    default: return `No longer pending since ${at}.`;
  }
}

const approvals = (n: number) => `${n} ${n === 1 ? 'approval' : 'approvals'}`;

/**
 * Where the vote stands, from the current count (votes so far, mine included
 * once I've voted). The UI can only add one vote: it never says yours alone
 * would finish a quorum that needs others.
 */
export function quorumText(quorum: number, votes: number, voted: boolean): string {
  if (voted) {
    const left = quorum - Math.max(votes, 1);
    return left > 0
      ? `You’ve approved. It needs ${left} more ${left === 1 ? 'approval' : 'approvals'}, from ${left === 1 ? 'another approver' : 'other approvers'}.`
      : `You’ve approved. It has the ${approvals(quorum)} it needs.`;
  }
  if (votes <= 0) return `It needs ${approvals(quorum)} from different approvers. Yours would be the first.`;
  if (votes >= quorum) return `It already has ${votes} of ${approvals(quorum)}.`;
  return votes + 1 === quorum
    ? `It has ${votes} of ${approvals(quorum)}. Yours would complete it.`
    : `It has ${votes} of ${approvals(quorum)}. Yours would be approval ${votes + 1} of ${quorum}.`;
}

/** One plain sentence built only from fields the gateway returned. */
function ApproveSentence({ detail, target, votes, voted }: {
  detail: DetailResponse; target: string | null | undefined; votes: number; voted: boolean;
}) {
  const quorum = detail.quorum_threshold ?? 1;
  return (
    <p className="text-sm leading-relaxed text-fg" data-approve-sentence>
      Approving lets <strong className="font-mono font-semibold"><SafeText text={detail.actor_id} /></strong> run{' '}
      <strong className="font-mono font-semibold"><SafeText text={detail.tool_name} breakAfter="_" /></strong>, a{' '}
      <strong className="font-semibold"><SafeText text={detail.action_class} /></strong> action
      {/* inline-block: a target that fits on a line moves down whole instead of splitting at a hyphen ("qa-" / "org/…"). */}
      {target ? <> on <strong data-approve-target className="inline-block max-w-full font-mono font-semibold [overflow-wrap:anywhere]"><SafeText text={target} breakAfter="/" /></strong></> : null}
      , with exactly the payload below.
      {quorum > 1 && ` ${quorumText(quorum, votes, voted)}`}
    </p>
  );
}

/** Where hidden characters were found, as the warning names them. */
export interface HiddenChars { total: number; places: string[] }

export function findHiddenChars(detail: Pick<DetailResponse, 'payload' | 'tool_name' | 'actor_id'>, target: string | null | undefined): HiddenChars {
  const counts: Array<[string, number]> = [
    ['tool name', hiddenCount(detail.tool_name)],
    ['agent ID', hiddenCount(detail.actor_id)],
    ['target', target ? hiddenCount(target) : 0],
    ['payload', hiddenCountInValue(detail.payload)],
  ];
  const found = counts.filter(([, n]) => n > 0);
  return { total: found.reduce((sum, [, n]) => sum + n, 0), places: found.map(([p]) => p) };
}

function listWords(words: string[]): string {
  return words.length <= 1 ? (words[0] ?? '') : `${words.slice(0, -1).join(', ')} and ${words[words.length - 1]}`;
}

/**
 * Shown above everything else when the request has characters that are
 * invisible or change text direction. Icon, heading and border, not colour alone.
 */
export function HiddenCharsWarning({ found }: { found: HiddenChars }) {
  // The verb agrees with the places ("The payload contains", "The target and payload contain");
  // the rest with the number of characters.
  const onePlace = found.places.length === 1;
  const one = found.total === 1;
  return (
    <div role="alert" data-hidden-chars-warning className="flex items-start gap-3 rounded-lg border-2 border-warning bg-warning/10 p-4 text-sm text-fg">
      <span className="mt-0.5 text-warning"><WarningIcon /></span>
      <div className="min-w-0 space-y-1">
        <p className="font-semibold">Hidden characters in this request</p>
        <p>
          The {listWords(found.places)} {onePlace ? 'contains' : 'contain'} {found.total} character{one ? '' : 's'} that {one ? 'is' : 'are'} normally
          invisible or {one ? 'changes' : 'change'} the direction of text. Each one is shown where it occurs as a boxed code, such as{' '}
          <span className="whitespace-nowrap rounded-sm border border-dashed border-warning bg-warning/15 px-0.5 text-[0.8em] font-semibold">⟨U+202E⟩</span>.
          The text may not mean what it first appears to: read the marked parts before you approve.
        </p>
      </div>
    </div>
  );
}

/** How long the success state stays up before the panel closes itself. */
export const AUTO_CLOSE_MS = 1200;


/** Placeholder shaped like the panel sections, shown while the detail loads. */
function PanelSkeleton() {
  const block = (id: string, label: string, body: ReactNode) => (
    <div data-skeleton-section={id} className="space-y-2">
      <Shimmer className={cn('h-2.5', label)} />
      {body}
    </div>
  );
  return (
    <div data-panel-skeleton role="status" aria-busy="true" aria-label="Loading action detail" className="space-y-6">
      {block('approve', 'w-36', <><Shimmer className="h-3.5 w-full" /><Shimmer className="h-3.5 w-4/5" /></>)}
      {block('why', 'w-32', <Shimmer className="h-3.5 w-3/4" />)}
      {block('payload', 'w-20', <Shimmer className="h-24 w-full rounded-lg" />)}
      {block('hash', 'w-24', <Shimmer className="h-3.5 w-full" />)}
      {block('note', 'w-28', <Shimmer className="h-14 w-full rounded-md" />)}
    </div>
  );
}

/** Focus lands here after a decision (the buttons are gone), until the panel closes itself. */
const SuccessState = forwardRef<HTMLDivElement, { kind: 'approved' | 'rejected' }>(function SuccessState({ kind }, ref) {
  const approved = kind === 'approved';
  return (
    <div ref={ref} tabIndex={-1} role="status" data-success={kind} className="fade-in flex flex-col items-center gap-3 py-12 text-center focus:outline-none">
      <span className={cn('flex h-12 w-12 items-center justify-center rounded-full', approved ? 'bg-success/15 text-success' : 'bg-surface-2 text-fg')}>
        <svg data-icon={kind} width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
          {approved ? <path d="M5 12.5l4.5 4.5L19 7.5" /> : <path d="M7 7l10 10M17 7L7 17" />}
        </svg>
      </span>
      <p className="text-lg font-semibold text-fg">{approved ? 'Approved' : 'Rejected'}</p>
    </div>
  );
});

export const UNCONFIRMED_TEXT = "Couldn’t confirm the request. Check the queue before trying again.";

/**
 * The browser's sign-in ended while the panel was open. Only says what this
 * panel did (nothing was sent from here); the run may have been decided
 * elsewhere meanwhile, and the queue can't be checked until sign-in.
 */
export const SESSION_ENDED_TEXT = 'Your session ended, so nothing was sent from here. Sign in again to check this action.';

/**
 * Session ended after an earlier approve or reject from this panel couldn't be
 * confirmed: that one may have gone through, so "nothing was sent" would be wrong.
 */
export function sessionEndedAfterUnconfirmedText(verb: 'Approve' | 'Reject'): string {
  return `Your session ended. Your earlier ${verb === 'Approve' ? 'approve' : 'reject'} from this panel couldn’t be confirmed, so it may have gone through. Sign in again and check this action.`;
}

/** For the request that itself got the UI's 401: the UI refused it before sending it to the gateway. */
export function sessionEndedRequestText(verb: 'Approve' | 'Reject'): string {
  return `Your session ended before this was sent. Nothing was ${verb === 'Approve' ? 'approved' : 'rejected'}.`;
}

const STOPPING_CODES = new Set(['APPROVAL_EXPIRED', 'PAYLOAD_HASH_MISMATCH', 'CATALOG_CHANGED', 'PAYLOAD_INTEGRITY_FAILED', 'OUTCOME_UNKNOWN', 'AUDIT_PROOF_FAILED']);

export function ActionDetailPanel({ run, timing = null, stillQueued = true, isOpen, onClose, returnFocus, onQueueChanged, refreshFailed = false }: Props) {
  const toast = useToast();
  const { ended: sessionEnded } = useSessionEnd();
  const [detail, setDetail] = useState<DetailResponse | null>(null);
  const [catalog, setCatalog] = useState<CatalogResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState<unknown>(null);
  /** The gateway can't prove this run from its audit log (AUDIT_PROOF_FAILED): never shown as genuine, never decided. */
  const [unverified, setUnverified] = useState(false);
  const [reloadKey, setReloadKey] = useState(0);

  const [actionError, setActionError] = useState<{ text: string; code: string | null } | null>(null);
  const [pendingAction, setPendingAction] = useState<'approve' | 'reject' | null>(null);
  const [done, setDone] = useState<'approved' | 'rejected' | null>(null);
  const [voteState, setVoteState] = useState<{ votesSoFar: number; quorumThreshold: number } | null>(null);
  /** The gateway answered that this run isn't pending (404, state conflict). */
  const [goneByServer, setGoneByServer] = useState(false);
  /** Our own request was refused in a way that ends acting on this run here. */
  const [stopped, setStopped] = useState(false);
  const [rejectionNote, setRejectionNote] = useState('');
  /** The last approve/reject from this panel whose outcome couldn't be confirmed (it may have been applied). */
  const [unconfirmedVerb, setUnconfirmedVerb] = useState<'Approve' | 'Reject' | null>(null);
  /**
   * Synchronous guard: one approve or reject at a time. State alone can't stop
   * a double click or a repeated Enter that lands before the next render.
   */
  const decisionRef = useRef(false);
  const bodyRef = useRef<HTMLDivElement>(null);
  const successRef = useRef<HTMLDivElement>(null);
  const voteRef = useRef<HTMLDivElement>(null);
  const errorRef = useRef<HTMLParagraphElement>(null);
  /** Retry on a failed detail load: focus the content once it arrives. */
  const focusAfterReload = useRef(false);
  const [confirmText, setConfirmText] = useState('');

  // After our own final approve or reject: show the success state, then close.
  // Not on errors, a 202 quorum vote or "decided elsewhere". Closing by hand
  // (close() below, or isOpen going false) and unmounting (opening another run
  // remounts the panel) cancel it.
  const onCloseRef = useRef(onClose);
  const onQueueChangedRef = useRef(onQueueChanged);
  useEffect(() => { onCloseRef.current = onClose; onQueueChangedRef.current = onQueueChanged; });
  const autoCloseRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  useEffect(() => {
    if (done === null || !isOpen) return;
    const t = setTimeout(() => { autoCloseRef.current = null; onCloseRef.current(); }, AUTO_CLOSE_MS);
    autoCloseRef.current = t;
    return () => { clearTimeout(t); autoCloseRef.current = null; };
  }, [done, isOpen]);
  function close() {
    if (autoCloseRef.current !== null) { clearTimeout(autoCloseRef.current); autoCloseRef.current = null; }
    onClose();
  }

  // One detail fetch per open: each one writes a detail_viewed audit event, so
  // it is never polled. Live changes come from the queue refresh instead.
  useEffect(() => {
    setLoading(true);
    setLoadError(null);
    setUnverified(false);
    Promise.all([
      fetchJson<DetailResponse>(`/api/approval/${encodeURIComponent(run.correlation_id)}/detail`),
      fetchJson<CatalogResponse>('/api/catalog'),
    ]).then(([d, c]) => {
      setDetail(d);
      setCatalog(c);
    }).catch((err: unknown) => {
      // Detail answers 404 for any run that isn't pending any more.
      if (err instanceof FetchError && err.status === 404) { setGoneByServer(true); onQueueChangedRef.current?.(); }
      else if (isAuditProofFailed(err)) setUnverified(true);
      else setLoadError(err);
    }).finally(() => setLoading(false));
  }, [run.correlation_id, reloadKey]);

  // The run's audit trail: why it was escalated and, if it leaves the queue
  // without us, what happened to it. Read-only; writes nothing.
  const { data: events, error: auditError, isLoading: auditLoading, mutate: refetchAudit } = useSWR(
    ['queue-run-audit', run.correlation_id],
    ([, id]: [string, string]) => fetchRunAudit(id),
    { revalidateOnFocus: false },
  );
  const escalation = events ? readEscalation(events) : undefined;

  const snapshot = useMemo(
    () => run.ttl_expires_at
      ? {
          ttlExpiresAt: run.ttl_expires_at,
          serverDateHeader: timing?.serverDate ?? null,
          fetchStart: timing?.fetchStart ?? 0,
          clientReceiveTime: timing?.clientReceiveTime ?? 0,
        }
      : null,
    [run.ttl_expires_at, timing?.serverDate, timing?.fetchStart, timing?.clientReceiveTime],
  );
  const { remainingMs } = useTTL(snapshot);
  const timeUp = snapshot !== null && remainingMs <= 0;

  const inFlight = pendingAction !== null;
  // Decided or expired elsewhere. Never for our own approve or reject here:
  // not while our request is in flight, and never once it has succeeded.
  const decidedElsewhere = (!stillQueued || goneByServer) && !inFlight && done === null;

  useEffect(() => {
    if (decidedElsewhere) void refetchAudit();
  }, [decidedElsewhere, refetchAudit]);
  const outcome = decidedElsewhere && events ? readOutcome(events) : null;

  const schema = catalog?.tools.find(t => t.name === run.tool_name)?.schema ?? {};
  const destructive = detail?.action_class === 'destructive';
  const quorum = detail?.quorum_threshold ?? run.quorum_threshold ?? 1;
  const votes = Math.max(voteState?.votesSoFar ?? 0, run.votes_so_far ?? 0, detail?.votes_so_far ?? 0);

  // Another approver's vote arriving with a queue refresh changes the count in
  // the Approvals section; say so in the live region (our own vote has its message).
  const [voteNews, setVoteNews] = useState('');
  const seenVotes = useRef<number | null>(null);
  useEffect(() => {
    if (detail === null) return;
    const before = seenVotes.current;
    seenVotes.current = votes;
    if (before !== null && votes > before && voteState?.votesSoFar !== votes) {
      setVoteNews(`Votes now ${votes} of ${quorum}.`);
    }
  }, [votes, quorum, detail, voteState]);
  const voted = detail?.has_voted === true || voteState !== null || actionError?.code === 'DUPLICATE_VOTE';
  const confirmed = !destructive || isDestructiveConfirmed(run.tool_name, confirmText);
  const hiddenChars = useMemo(
    () => detail ? findHiddenChars(detail, run.target) : { total: 0, places: [] },
    [detail, run.target],
  );

  async function readErrorCode(res: Response): Promise<string | null> {
    try {
      const body = await res.json() as { error?: unknown };
      return typeof body.error === 'string' ? body.error : null;
    } catch { return null; }
  }

  function handleFailure(verb: 'Approve' | 'Reject', code: string | null, status: number) {
    // The UI's own 401: its route refused the request before calling the gateway.
    if (isSessionEndAnswer(status, code)) {
      markSessionEnded();
      setActionError({ text: sessionEndedRequestText(verb), code: null });
      return;
    }
    // Timed out, connection dropped after sending, unreadable answer, gateway 5xx: it may have been applied.
    if (decisionUnconfirmed(status, code)) { handleUnconfirmed(verb, code); return; }
    // A retry after an unconfirmed attempt, answered "no longer pending": most
    // likely the first attempt was applied. Not an error: show what the run's
    // history says happened instead (the "No longer pending" box).
    if (unconfirmedVerb !== null && meansNoLongerPending(code)) {
      setGoneByServer(true);
      onQueueChanged?.();
      return;
    }
    setActionError({ text: actionErrorText(verb, code, status), code });
    if (meansNoLongerPending(code)) { setGoneByServer(true); onQueueChanged?.(); }
    else if (code !== null && STOPPING_CODES.has(code)) setStopped(true);
  }

  /**
   * The request failed before we could read the gateway's answer (network
   * error, a proxy page instead of JSON): it may or may not have been applied.
   * Say so, and refresh the queue so the row shows what really happened.
   */
  function handleUnconfirmed(verb: 'Approve' | 'Reject', code: string | null = null) {
    setActionError({ text: UNCONFIRMED_TEXT, code });
    setUnconfirmedVerb(verb);
    onQueueChanged?.();
  }

  async function handleApprove(bindingHash: string) {
    if (decisionRef.current) return;
    decisionRef.current = true;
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
        toast.success(<>Approved <SafeText text={run.tool_name} /></>);
        onQueueChanged?.();
      } else {
        handleFailure('Approve', await readErrorCode(res), res.status);
      }
    } catch {
      handleUnconfirmed('Approve');
    } finally {
      decisionRef.current = false;
      setPendingAction(null);
    }
  }

  async function handleReject(note: string) {
    if (decisionRef.current) return;
    decisionRef.current = true;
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
        toast.success(<>Rejected <SafeText text={run.tool_name} /></>);
        onQueueChanged?.();
      } else {
        handleFailure('Reject', await readErrorCode(res), res.status);
      }
    } catch {
      handleUnconfirmed('Reject');
    } finally {
      decisionRef.current = false;
      setPendingAction(null);
    }
  }

  // Where focus goes when a request ends. The in-flight button kept focus
  // (aria-disabled); now it may be gone (success) or natively disabled.
  const prevPending = useRef(pendingAction);
  useLayoutEffect(() => {
    const was = prevPending.current;
    prevPending.current = pendingAction;
    if (was === null || pendingAction !== null) return;
    if (done !== null) { focusEl(successRef.current); return; }
    if (was === 'approve' && voteState !== null && !actionError) { focusEl(voteRef.current); return; }
    if (focusIsLost()) {
      if (!focusEl(errorRef.current)) focusEl(bodyRef.current?.closest<HTMLElement>('[role="dialog"]'));
    }
  }, [pendingAction, done, voteState, actionError]);

  // Retry after a failed detail load: once the detail arrives, focus its
  // content; if it failed again, the new Retry. Only if focus is idle (on the
  // dialog itself, where LoadError left it, or lost).
  useLayoutEffect(() => {
    if (!focusAfterReload.current || loading) return;
    focusAfterReload.current = false;
    const dialog = bodyRef.current?.closest<HTMLElement>('[role="dialog"]') ?? null;
    if (!focusIsLost() && document.activeElement !== dialog) return;
    focusEl(bodyRef.current?.querySelector<HTMLElement>('[data-panel-content]'))
      || focusEl(bodyRef.current?.querySelector<HTMLElement>('[data-error-kind] button'));
  }, [loading, detail, loadError]);

  // Why the buttons can't be used right now, in words.
  const blockedReason =
    decidedElsewhere ? "This action is no longer pending, so it can’t be approved or rejected here."
    : sessionEnded ? (unconfirmedVerb ? sessionEndedAfterUnconfirmedText(unconfirmedVerb) : SESSION_ENDED_TEXT)
    : timeUp ? `Time ran out at ${formatDateTime(run.ttl_expires_at!)}. This action can’t be approved or rejected now.`
    : stopped ? 'This action can no longer be approved or rejected here.'
    : null;
  // Unavailable: native disabled. In flight: `busy` (aria-disabled, keeps focus, ignores presses).
  const actionsOff = done !== null || blockedReason !== null || detail === null;

  // A typed note that can't be sent now: "Sign in" asks before leaving it behind.
  const noteKey = `rejection-note:${run.correlation_id}`;
  const noteUnsent = sessionEnded && done === null && rejectionNote.trim() !== '';
  useEffect(() => {
    setUnsentNote(noteKey, noteUnsent);
    return () => setUnsentNote(noteKey, false);
  }, [noteKey, noteUnsent]);

  // The buttons can also become unavailable with no request of ours (decided
  // elsewhere, time ran out). If one had focus, keep focus in the panel, on
  // the reason.
  useLayoutEffect(() => {
    if (blockedReason === null || !focusIsLost()) return;
    const dialog = bodyRef.current?.closest<HTMLElement>('[role="dialog"]');
    focusEl(dialog?.querySelector<HTMLElement>('[data-blocked-reason]')) || focusEl(dialog);
  }, [blockedReason]);

  // Shown from the first frame; the buttons stay disabled until the payload is on screen.
  const footer = done === null && (loading || detail !== null || decidedElsewhere) ? (
    <div className="space-y-3">
      {blockedReason ? (
        <div className="flex flex-wrap items-start justify-between gap-x-4 gap-y-2">
          <p data-blocked-reason tabIndex={-1} className="flex min-w-0 flex-1 items-start gap-2 text-sm text-fg focus:outline-none">
            <svg width="16" height="16" viewBox="0 0 20 20" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" aria-hidden="true" className="mt-0.5 shrink-0 text-warning">
              <circle cx="10" cy="10" r="7.5" /><path d="M10 6v4.5l2.5 1.5" />
            </svg>
            {blockedReason}
          </p>
          {sessionEnded && !decidedElsewhere && (
            <Button size="sm" onClick={requestSignIn} data-panel-sign-in>Sign in</Button>
          )}
        </div>
      ) : destructive ? (
        <DestructiveConfirm toolName={run.tool_name} value={confirmText} onChange={setConfirmText} disabled={inFlight} />
      ) : null}
      <div className="flex flex-wrap justify-end gap-3">
        <Button
          onClick={() => void handleReject(rejectionNote.trim())}
          disabled={actionsOff}
          busy={inFlight}
          loading={pendingAction === 'reject'}
        >
          {pendingAction === 'reject' ? 'Rejecting…' : 'Reject'}
        </Button>
        {destructive ? (
          <DangerApproveButton
            onClick={() => void handleApprove(detail!.binding_hash)}
            disabled={actionsOff || voted || !confirmed}
            busy={inFlight}
            loading={pendingAction === 'approve'}
          >
            {pendingAction === 'approve' ? 'Approving…' : voted ? 'Vote recorded' : 'Approve'}
          </DangerApproveButton>
        ) : (
          <Button
            variant="primary"
            onClick={() => detail && void handleApprove(detail.binding_hash)}
            disabled={actionsOff || voted}
            busy={inFlight}
            loading={pendingAction === 'approve'}
          >
            {pendingAction === 'approve' ? 'Approving…' : voted ? 'Vote recorded' : 'Approve'}
          </Button>
        )}
      </div>
    </div>
  ) : undefined;

  const actionClass = detail?.action_class ?? null;

  return (
    <Panel
      open={isOpen}
      onClose={close}
      // While approve/reject is in flight the panel can't be dismissed.
      dismissible={!inFlight}
      returnFocus={returnFocus}
      tone={destructive ? 'danger' : 'default'}
      eyebrow={
        <>
          <Badge tone={RISK_TONE[run.risk_tier]}>{RISK_LABEL[run.risk_tier]}</Badge>
          {isActionClass(actionClass) && (
            destructive
              ? <Badge tone="danger"><WarningIcon />Destructive</Badge>
              : <Badge tone={ACTION_CLASS_TONE[actionClass]}>{actionClass}</Badge>
          )}
          {snapshot && (
            <span data-panel-ttl className="inline-flex items-center">
              <span className="sr-only">Time left: </span>
              <TTLRing remainingMs={remainingMs} totalMs={ttlWindowMs(run)} />
            </span>
          )}
        </>
      }
      title={<SafeText text={run.tool_name} />}
      subtitle={<SafeText text={run.actor_id} />}
      footer={footer}
    >
      {/* An empty live region takes no space: the element after it keeps its old spacing. */}
      <div ref={bodyRef} className="space-y-6 p-6 [&>[data-panel-live]:empty+*]:!mt-0">

        {loading && <PanelSkeleton />}

        {done && <SuccessState ref={successRef} kind={done} />}

        {/* Always present, so screen readers announce the messages that appear in it
            (a region added together with its text often isn't read). */}
        <div role="status" data-panel-live className="space-y-6">
        {refreshFailed && !decidedElsewhere && !done && (
          <p data-refresh-failed className="flex items-start gap-2 rounded-lg border border-warning/40 bg-warning/10 p-3 text-sm text-fg">
            <svg width="16" height="16" viewBox="0 0 20 20" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" aria-hidden="true" className="mt-0.5 shrink-0 text-warning">
              <path d="M10 2 2 17h16L10 2Z" /><path d="M10 8v4M10 15h.01" />
            </svg>
            {REFRESH_FAILED_TEXT}
          </p>
        )}
        {voteNews && !done && <p data-vote-news className="sr-only">{voteNews}</p>}
        {decidedElsewhere && (
          <div data-decided-elsewhere className="rounded-lg border border-warning/40 bg-warning/10 p-4 text-sm text-fg">
            <p className="font-medium">No longer pending</p>
            <p className="mt-1">
              {outcome ? <SafeText text={outcomeText(outcome)} />
                : auditLoading ? 'Checking what happened…'
                : 'It was decided or expired elsewhere.'}
            </p>
          </div>
        )}

        {voteState && !done && (
          <div ref={voteRef} tabIndex={-1} data-vote-recorded className="rounded-lg border border-brand-violet/25 bg-brand-violet/10 p-4 text-sm font-medium text-fg focus:outline-none focus-visible:ring-2 focus-visible:ring-focus">
            Your vote recorded ({voteState.votesSoFar}/{voteState.quorumThreshold}) — waiting on {voteState.quorumThreshold - voteState.votesSoFar} more approver{voteState.quorumThreshold - voteState.votesSoFar === 1 ? '' : 's'}.
          </div>
        )}
        </div>

        {!loading && !done && unverified && (
          <div data-unverified-detail role="alert" className="rounded-lg border border-danger/25 bg-danger/10 p-4 text-sm font-medium text-fg">
            {AUDIT_PROOF_TEXT}
          </div>
        )}

        {!loading && !done && loadError !== null && (
          <LoadError
            title="Couldn’t load this action."
            error={loadError}
            onRetry={() => { focusAfterReload.current = true; setReloadKey(k => k + 1); }}
          />
        )}

        {!done && actionError && (
          <p ref={errorRef} tabIndex={-1} role="alert" className="text-sm text-danger focus:outline-none">
            <SafeText text={actionError.text} />
            {actionError.code && <span className="ml-2 font-mono text-xs text-fg-muted"><SafeText text={actionError.code} /></span>}
          </p>
        )}

        {detail && !done && (
          <div data-panel-content tabIndex={-1} className="fade-in space-y-6 focus:outline-none">
            {hiddenChars.total > 0 && <HiddenCharsWarning found={hiddenChars} />}

            {/* 1. What approving will do */}
            <Section label="What approving will do" id="approve">
              <ApproveSentence detail={detail} target={run.target} votes={votes} voted={voted} />
            </Section>

            {/* 2. Why it was escalated, then the per-rule verdicts (collapsed) */}
            <Section label="Why it was escalated" id="why">
              {auditError ? (
                <LoadError compact title="Couldn’t load the escalation reason." error={auditError} onRetry={() => void refetchAudit()}
                  focusTarget={() => bodyRef.current?.querySelector<HTMLElement>('[data-section="why"]') ?? null} />
              ) : escalation === undefined ? (
                <Skeleton className="h-4 w-3/4" />
              ) : escalation === null || escalation.reason === null ? (
                <p className="text-sm text-fg-muted">No escalation reason was recorded for this action.</p>
              ) : (
                <p className="text-sm text-fg">
                  <SafeText text={escalationText(escalation.reason)} />{' '}
                  <code className="font-mono text-xs text-fg-muted"><SafeText text={escalation.reason} /></code>
                </p>
              )}
              {escalation && <PolicyVerdicts verdicts={escalation.verdicts} className="mt-3" />}
            </Section>

            {/* 3. Payload */}
            <Section label="Payload" id="payload">
              <SchemaFieldRenderer schema={schema} payload={detail.payload} />
              <RawPayloadToggle payload={detail.payload} />
            </Section>

            {/* 4. Binding hash */}
            <Section label="Binding hash" id="hash">
              <p className="mb-2 text-xs text-fg-muted">Verified by the gateway when you approve.</p>
              <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
                <code className="min-w-0 break-all font-mono text-xs text-fg">{detail.binding_hash}</code>
                <CopyButton text={detail.binding_hash} label="Copy binding hash" />
              </div>
            </Section>

            {/* 5. Quorum */}
            {quorum > 1 && (
              <Section label="Approvals" id="quorum">
                <div className="flex items-center justify-between text-sm text-fg">
                  <span>{votes} of {quorum} votes</span>
                  <span className={voted ? 'font-medium text-fg' : 'text-fg-muted'}>
                    {voted ? 'You’ve voted' : 'You haven’t voted'}
                  </span>
                </div>
                <div
                  role="progressbar"
                  aria-label="Approval votes"
                  aria-valuemin={0}
                  aria-valuemax={quorum}
                  aria-valuenow={votes}
                  className="mt-2 h-1.5 overflow-hidden rounded-full bg-surface-2"
                >
                  <div className="h-full rounded-full bg-brand-violet" style={{ width: `${Math.min(100, (votes / quorum) * 100)}%` }} />
                </div>
              </Section>
            )}

            {/* 6. Rejection note */}
            <Section label="Rejection note" id="note">
              <label htmlFor="rejection-note" className="mb-1 block text-xs font-medium text-fg-muted">
                Rejection note (optional)
              </label>
              <textarea
                id="rejection-note"
                value={rejectionNote}
                onChange={e => setRejectionNote(e.target.value)}
                // Session ended: still readable and copyable, but it can't be sent from here.
                readOnly={sessionEnded}
                maxLength={500}
                rows={2}
                aria-describedby="rejection-note-hint"
                className="w-full rounded-md border border-field bg-surface px-3 py-2 text-sm text-fg focus:outline-none focus-visible:ring-2 focus-visible:ring-focus"
              />
              <p id="rejection-note-hint" className="mt-1 text-xs text-fg-muted">
                {noteUnsent
                  ? 'Not sent: your session ended. Copy the note if you need it; it isn’t kept after you sign in.'
                  : <>Saved permanently in the audit log. Don’t include personal data.</>}
              </p>
            </Section>

          </div>
        )}
      </div>
    </Panel>
  );
}
