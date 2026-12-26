'use client';

import { useEffect, useId, useMemo, useRef, useState, type KeyboardEvent, type ReactNode } from 'react';
import { usePathname, useRouter } from 'next/navigation';
import { useTheme } from 'next-themes';
import { Modal } from '@/components/ui/Modal';
import { SafeText } from '@/components/ui/SafeText';
import { useBrandLoader } from '@/components/brand/BrandLoaderProvider';
import { cn } from '@/lib/cn';
import { formatDateTime } from '@/lib/datetime';
import { isGatewayUnreachable } from '@/lib/gatewayErrors';
import { FetchError } from '@/lib/fetchJson';
import { findLoadedRun, requestOpenRun, searchLoadedRuns, type LoadedRun } from '@/lib/loadedRuns';
import { lookupRun, UUID_RE, type LookupResult } from '@/lib/runLookup';
import { stateLabel } from '@/lib/runDisplay';

/**
 * Ctrl/Cmd+K. Navigates, switches theme and finds runs. It has no command
 * that approves, rejects or otherwise changes a run, and it sends no POSTs:
 * finding a run reads loaded rows or GET /api/audit only.
 */

interface Command {
  id: string;
  group: 'Go to' | 'Theme' | 'Runs loaded in this tab' | 'Look up by run ID';
  label: ReactNode;
  hint?: ReactNode;
  run: () => void;
}

const PAGES = [
  { href: '/', label: 'Queue' },
  { href: '/history', label: 'History' },
  { href: '/audit', label: 'Audit log' },
  { href: '/system', label: 'System health' },
] as const;

type Lookup = { status: 'idle' } | { status: 'loading' } | { status: 'done'; result: LookupResult } | { status: 'error'; error: unknown };

const LOOKUP_DEBOUNCE_MS = 250;

export function CommandPalette({ open, onClose }: { open: boolean; onClose: () => void }) {
  const [query, setQuery] = useState('');
  const [active, setActive] = useState(0);
  const [lookup, setLookup] = useState<Lookup>({ status: 'idle' });
  const router = useRouter();
  const pathname = usePathname();
  const { show: showLoader } = useBrandLoader();
  const { resolvedTheme, setTheme } = useTheme();
  const inputRef = useRef<HTMLInputElement>(null);
  const listId = useId();
  const optionId = (i: number) => `${listId}-opt-${i}`;

  // Fresh each time it opens.
  useEffect(() => {
    if (!open) return;
    setQuery('');
    setActive(0);
    setLookup({ status: 'idle' });
    requestAnimationFrame(() => inputRef.current?.focus());
  }, [open]);

  const trimmed = query.trim();
  const isId = UUID_RE.test(trimmed);

  // Look a pasted run ID up (read-only GET /api/audit), debounced and cancellable.
  useEffect(() => {
    if (!open || !isId) { setLookup({ status: 'idle' }); return; }
    const ctrl = new AbortController();
    setLookup({ status: 'loading' });
    const t = setTimeout(() => {
      lookupRun(trimmed.toLowerCase(), ctrl.signal)
        .then(result => setLookup({ status: 'done', result }))
        .catch((error: unknown) => { if (!ctrl.signal.aborted) setLookup({ status: 'error', error }); });
    }, LOOKUP_DEBOUNCE_MS);
    return () => { clearTimeout(t); ctrl.abort(); };
  }, [open, isId, trimmed]);

  function go(href: string) {
    onClose();
    if (href.split('?')[0] !== pathname) showLoader();
    router.push(href);
  }

  function openRun(run: Pick<LoadedRun, 'source' | 'correlation_id'>) {
    const page = run.source === 'queue' ? '/' : '/history';
    onClose();
    requestOpenRun(run.source, run.correlation_id);
    if (pathname !== page) { showLoader(); router.push(page); }
  }

  const commands = useMemo<Command[]>(() => {
    const q = trimmed.toLowerCase();
    const matches = (label: string) => q === '' || label.toLowerCase().includes(q);
    const list: Command[] = [];
    for (const p of PAGES) {
      if (matches(p.label) || matches(`go to ${p.label}`)) {
        list.push({ id: `nav-${p.href}`, group: 'Go to', label: p.label, hint: pathname === p.href ? 'Current page' : undefined, run: () => go(p.href) });
      }
    }
    for (const t of ['light', 'dark'] as const) {
      const label = t === 'light' ? 'Light theme' : 'Dark theme';
      if (matches(label) || matches('theme')) {
        list.push({ id: `theme-${t}`, group: 'Theme', label, hint: resolvedTheme === t ? 'In use' : undefined, run: () => { setTheme(t); onClose(); } });
      }
    }
    for (const r of searchLoadedRuns(trimmed)) {
      list.push({
        id: `run-${r.correlation_id}`, group: 'Runs loaded in this tab', label: <><SafeText text={r.tool_name} /> · <SafeText text={r.actor_id} /></>,
        hint: <>{stateLabel(r.current_state)}{r.target ? <> · <span className="font-mono"><SafeText text={r.target} /></span></> : null} · {r.source === 'queue' ? 'Queue' : 'History'}</>,
        run: () => openRun(r),
      });
    }
    if (isId && lookup.status === 'done' && lookup.result.kind === 'found') {
      const found = lookup.result;
      const loaded = findLoadedRun(found.correlationId);
      if (loaded && !list.some(c => c.id === `run-${loaded.correlation_id}`)) {
        list.push({ id: 'lookup-open', group: 'Look up by run ID', label: <>Open <SafeText text={found.toolName} /></>, hint: loaded.source === 'queue' ? 'Queue' : 'History', run: () => openRun(loaded) });
      }
      list.push({
        id: 'lookup-audit', group: 'Look up by run ID', label: <><SafeText text={found.toolName} />: open in audit log</>,
        hint: <>Latest state: {stateLabel(found.state)} · {formatDateTime(found.at)}</>,
        run: () => go(`/audit?correlation_id=${encodeURIComponent(found.correlationId)}`),
      });
    }
    return list;
    // go/openRun close over router state that is stable for an open palette.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [trimmed, isId, lookup, pathname, resolvedTheme]);

  useEffect(() => { setActive(a => Math.min(a, Math.max(0, commands.length - 1))); }, [commands.length]);

  function onKeyDown(e: KeyboardEvent<HTMLInputElement>) {
    if (e.key === 'ArrowDown') { e.preventDefault(); setActive(a => (commands.length ? (a + 1) % commands.length : 0)); }
    else if (e.key === 'ArrowUp') { e.preventDefault(); setActive(a => (commands.length ? (a - 1 + commands.length) % commands.length : 0)); }
    else if (e.key === 'Enter') { e.preventDefault(); commands[active]?.run(); }
  }

  const groups = [...new Set(commands.map(c => c.group))];
  let index = -1;

  return (
    <Modal open={open} onClose={onClose} title="Command palette" hideTitle dataAttr="command-palette">
      <div className="border-b border-line px-4 py-3">
        <input
          ref={inputRef}
          type="text"
          role="combobox"
          aria-expanded="true"
          aria-controls={listId}
          aria-autocomplete="list"
          aria-activedescendant={commands[active] ? optionId(active) : undefined}
          aria-label="Search pages, runs, or paste a run ID"
          placeholder="Go to a page, find a run, or paste a run ID…"
          autoComplete="off"
          spellCheck={false}
          value={query}
          onChange={e => { setQuery(e.target.value); setActive(0); }}
          onKeyDown={onKeyDown}
          className="w-full bg-transparent text-sm text-fg placeholder:text-fg-muted focus:outline-none"
        />
      </div>

      <div className="max-h-[50vh] overflow-y-auto py-2">
        <div id={listId} role="listbox" aria-label="Results">
          {groups.map(g => (
            <div key={g} role="group" aria-label={g}>
              <div aria-hidden="true" className="px-4 pb-1 pt-2 text-[11px] font-medium uppercase tracking-[0.06em] text-fg-muted">{g}</div>
              {commands.filter(c => c.group === g).map(c => {
                index += 1;
                const i = index;
                return (
                  <div
                    key={c.id}
                    id={optionId(i)}
                    role="option"
                    aria-selected={i === active}
                    data-command={c.id}
                    onMouseMove={() => setActive(i)}
                    onClick={() => c.run()}
                    className={cn(
                      'mx-2 flex cursor-pointer flex-wrap items-baseline justify-between gap-x-3 rounded-md px-3 py-2 text-sm',
                      i === active ? 'bg-brand-violet/10 text-fg' : 'text-fg',
                    )}
                  >
                    <span className="min-w-0 break-words font-medium">{c.label}</span>
                    {c.hint && <span className="min-w-0 break-words text-xs text-fg-muted">{c.hint}</span>}
                  </div>
                );
              })}
            </div>
          ))}
        </div>
        <LookupStatus isId={isId} lookup={lookup} query={trimmed} hasResults={commands.length > 0} />
      </div>

      <p className="border-t border-line px-4 py-2 text-xs text-fg-muted">
        ↑ ↓ to move · Enter to choose · Esc to close. Search covers runs loaded in this tab; paste a run ID to look up any run.
      </p>
    </Modal>
  );
}

function LookupStatus({ isId, lookup, query, hasResults }: { isId: boolean; lookup: Lookup; query: string; hasResults: boolean }) {
  let text: string | null = null;
  if (isId) {
    if (lookup.status === 'loading') text = 'Looking up this run ID…';
    else if (lookup.status === 'done' && lookup.result.kind === 'not_found') text = 'No run with this ID.';
    else if (lookup.status === 'error') {
      text = isGatewayUnreachable(lookup.error)
        ? 'Can’t reach the gateway, so this run ID can’t be looked up.'
        : `Couldn’t look up this run ID (${lookup.error instanceof FetchError ? lookup.error.code ?? `HTTP ${lookup.error.status}` : 'error'}).`;
    }
  } else if (!hasResults && query.length > 0) {
    text = query.length < 2
      ? 'Keep typing to search loaded runs.'
      : 'Nothing matches. Only runs loaded in Queue or History in this tab can be searched by name; paste a full run ID to look up any run.';
  }
  return (
    <p role="status" aria-live="polite" data-palette-status className={cn('px-4 text-xs text-fg-muted', text ? 'py-2' : 'sr-only')}>
      {text ?? ''}
    </p>
  );
}
