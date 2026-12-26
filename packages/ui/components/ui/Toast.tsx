'use client';

import { cn } from '@/lib/cn';
import { createContext, useCallback, useContext, useEffect, useRef, useState, type ReactNode } from 'react';

type Tone = 'success' | 'error';
interface ToastItem { id: number; message: ReactNode; tone: Tone }

interface ToastApi {
  /** Text we didn't write goes in as <SafeText>. */
  success: (message: ReactNode) => void;
  /**
   * For failures with nowhere inline to show them (e.g. sign-out, whose button
   * sits in the sidebar). Errors next to a form or table stay inline.
   */
  error: (message: ReactNode) => void;
}

const ToastCtx = createContext<ToastApi>({ success: () => {}, error: () => {} });

export function useToast(): ToastApi {
  return useContext(ToastCtx);
}

export const TOAST_DURATION_MS = 5000;

function Toast({ item, onDismiss }: { item: ToastItem; onDismiss: (id: number) => void }) {
  const [paused, setPaused] = useState(false);
  const remaining = useRef(TOAST_DURATION_MS);
  const startedAt = useRef(0);

  useEffect(() => {
    if (paused) return;
    startedAt.current = Date.now();
    const t = setTimeout(() => onDismiss(item.id), remaining.current);
    return () => {
      clearTimeout(t);
      remaining.current -= Date.now() - startedAt.current;
    };
  }, [paused, item.id, onDismiss]);

  return (
    <div
      onMouseEnter={() => setPaused(true)}
      onMouseLeave={() => setPaused(false)}
      onFocus={() => setPaused(true)}
      onBlur={() => setPaused(false)}
      data-toast={item.tone}
      role={item.tone === 'error' ? 'alert' : undefined}
      className={cn(
        'pointer-events-auto flex items-start gap-3 rounded-lg border bg-surface px-4 py-3 text-sm text-fg shadow-panel',
        item.tone === 'error' ? 'border-danger/40' : 'border-success/30',
      )}
    >
      {item.tone === 'error' ? (
        <svg width="16" height="16" viewBox="0 0 20 20" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true" className="mt-0.5 shrink-0 text-danger">
          <path d="M10 2 2 17h16L10 2Z" /><path d="M10 8v4M10 15h.01" />
        </svg>
      ) : (
        <svg width="16" height="16" viewBox="0 0 20 20" fill="none" stroke="currentColor" strokeWidth="2.2" aria-hidden="true" className="mt-0.5 shrink-0 text-success">
          <path d="M4 10.5 8 14.5 16 5.5" />
        </svg>
      )}
      <p className="flex-1">{item.message}</p>
      <button
        type="button"
        onClick={() => onDismiss(item.id)}
        aria-label="Dismiss notification"
        className="-m-1 rounded p-1 text-fg-muted hover:text-fg focus:outline-none focus-visible:ring-2 focus-visible:ring-focus"
      >
        <svg width="12" height="12" viewBox="0 0 14 14" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" aria-hidden="true">
          <path d="M1 1l12 12M13 1L1 13" />
        </svg>
      </button>
    </div>
  );
}

export function ToastProvider({ children }: { children: ReactNode }) {
  const [items, setItems] = useState<ToastItem[]>([]);
  const nextId = useRef(1);

  const dismiss = useCallback((id: number) => setItems(prev => prev.filter(t => t.id !== id)), []);
  const push = useCallback((tone: Tone, message: ReactNode) => {
    const id = nextId.current++;
    setItems(prev => [...prev, { id, message, tone }]);
  }, []);
  const success = useCallback((message: ReactNode) => push('success', message), [push]);
  const error = useCallback((message: ReactNode) => push('error', message), [push]);

  return (
    <ToastCtx.Provider value={{ success, error }}>
      {children}
      <div className="pointer-events-none fixed bottom-4 right-4 z-[60] flex w-[min(24rem,calc(100vw-2rem))] flex-col gap-2">
        {/* Each error toast is its own role=alert, announced when it appears;
            successes go through the polite status region. */}
        <div className="flex flex-col gap-2">
          {items.filter(i => i.tone === 'error').map(item => <Toast key={item.id} item={item} onDismiss={dismiss} />)}
        </div>
        <div role="status" aria-live="polite" className="flex flex-col gap-2">
          {items.filter(i => i.tone === 'success').map(item => <Toast key={item.id} item={item} onDismiss={dismiss} />)}
        </div>
      </div>
    </ToastCtx.Provider>
  );
}
