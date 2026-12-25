'use client';

import { useRef, type KeyboardEvent } from 'react';
import { cn } from '@/lib/cn';

interface Option<T extends string> { id: T; label: string }

interface Props<T extends string> {
  label: string;
  options: readonly Option<T>[];
  value: T;
  onChange: (id: T) => void;
}

/**
 * Single-choice chips (radio semantics): one tab stop, arrow keys / Home / End
 * move and select. They wrap on narrow screens rather than scroll sideways.
 */
export function ChipGroup<T extends string>({ label, options, value, onChange }: Props<T>) {
  const refs = useRef<Array<HTMLButtonElement | null>>([]);

  function onKeyDown(e: KeyboardEvent<HTMLButtonElement>, i: number) {
    const last = options.length - 1;
    const next =
      e.key === 'ArrowRight' || e.key === 'ArrowDown' ? (i === last ? 0 : i + 1)
      : e.key === 'ArrowLeft' || e.key === 'ArrowUp' ? (i === 0 ? last : i - 1)
      : e.key === 'Home' ? 0
      : e.key === 'End' ? last
      : null;
    if (next === null) return;
    e.preventDefault();
    onChange(options[next]!.id);
    refs.current[next]?.focus();
  }

  return (
    <div role="radiogroup" aria-label={label} className="flex flex-wrap gap-2">
      {options.map((o, i) => {
        const checked = o.id === value;
        return (
          <button
            key={o.id}
            ref={el => { refs.current[i] = el; }}
            type="button"
            role="radio"
            aria-checked={checked}
            tabIndex={checked ? 0 : -1}
            data-chip={o.id}
            onClick={() => onChange(o.id)}
            onKeyDown={e => onKeyDown(e, i)}
            data-label={o.label}
            className={cn(
              // The hidden bold ::after copy reserves the selected width, so chips don't shift when the weight changes.
              'inline-flex flex-col items-center rounded-full border px-3 py-1 text-xs focus:outline-none focus-visible:ring-2 focus-visible:ring-focus focus-visible:ring-offset-2 focus-visible:ring-offset-canvas',
              'after:invisible after:h-0 after:overflow-hidden after:font-semibold after:content-[attr(data-label)_/_""]',
              'motion-safe:transition-colors motion-safe:duration-150',
              // Selected: solid fill plus heavier text, so it doesn't rely on colour alone.
              checked
                ? 'border-brand-violet bg-brand-violet font-semibold text-on-brand'
                : 'border-line-strong bg-surface font-medium text-fg-muted hover:border-brand-violet/60 hover:bg-brand-violet/10 hover:text-fg',
            )}
          >
            {o.label}
          </button>
        );
      })}
    </div>
  );
}
