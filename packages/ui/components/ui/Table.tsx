'use client';

import { createContext, useContext, type ComponentPropsWithoutRef } from 'react';
import { cn } from '@/lib/cn';

/**
 * `stack`: below the md breakpoint each row becomes a card and each cell shows
 * its own label (TD `label`), so narrow screens never scroll sideways. The
 * markup is the same at every width: one row, one open button, one focus target.
 */
const StackCtx = createContext(false);

interface TableProps extends ComponentPropsWithoutRef<'table'> {
  stack?: boolean;
}

/** Styling wrappers only: rows keep their own behaviour. */
export function Table({ className, children, stack = false, ...rest }: TableProps) {
  return (
    <StackCtx.Provider value={stack}>
      <div
        data-stack={stack || undefined}
        className={cn(
          'rounded-lg border border-line bg-surface overflow-x-auto',
          stack && 'max-md:overflow-visible max-md:rounded-none max-md:border-0 max-md:bg-transparent',
        )}
      >
        <table className={cn('w-full text-sm', stack && 'max-md:block', className)} {...rest}>{children}</table>
      </div>
    </StackCtx.Provider>
  );
}

export function THead({ className, ...rest }: ComponentPropsWithoutRef<'thead'>) {
  const stack = useContext(StackCtx);
  // Cards label each cell themselves; the header row isn't needed there.
  return <thead className={cn('border-b border-line', stack && 'max-md:hidden', className)} {...rest} />;
}

export function TH({ className, ...rest }: ComponentPropsWithoutRef<'th'>) {
  return (
    <th
      scope="col"
      className={cn('px-4 py-3 text-left text-[11px] font-medium uppercase tracking-[0.04em] text-fg-subtle', className)}
      {...rest}
    />
  );
}

export function TBody({ className, ...rest }: ComponentPropsWithoutRef<'tbody'>) {
  const stack = useContext(StackCtx);
  return (
    <tbody
      // Dividers colour only the top edge, so a row's own left accent (e.g. the
      // queue's risk stripe) keeps its colour.
      className={cn(
        '[&>tr+tr]:border-t [&>tr+tr]:border-t-line',
        stack && 'max-md:flex max-md:flex-col max-md:gap-3',
        className,
      )}
      {...rest}
    />
  );
}

export function TR({ className, ...rest }: ComponentPropsWithoutRef<'tr'>) {
  const stack = useContext(StackCtx);
  return (
    <tr
      className={cn(
        'motion-safe:transition-colors motion-safe:duration-150',
        stack && 'max-md:block max-md:rounded-lg max-md:border max-md:border-line max-md:bg-surface max-md:px-4 max-md:py-2',
        className,
      )}
      {...rest}
    />
  );
}

interface TDProps extends ComponentPropsWithoutRef<'td'> {
  /** Shown before the value when the table is stacked into cards. */
  label?: string;
}

export function TD({ className, label, ...rest }: TDProps) {
  const stack = useContext(StackCtx);
  return (
    <td
      data-label={label}
      className={cn(
        'px-4 py-3',
        stack && 'max-md:block max-md:px-0 max-md:py-1.5',
        stack && label && 'max-md:flex max-md:items-center max-md:justify-between max-md:gap-4 max-md:before:shrink-0 max-md:before:text-xs max-md:before:text-fg-subtle max-md:before:content-[attr(data-label)]',
        className,
      )}
      {...rest}
    />
  );
}
