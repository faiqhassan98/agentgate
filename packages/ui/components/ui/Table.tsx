import type { ComponentPropsWithoutRef } from 'react';
import { cn } from '@/lib/cn';

/** Styling wrappers only: rows keep their own behaviour. */
export function Table({ className, children, ...rest }: ComponentPropsWithoutRef<'table'>) {
  return (
    <div className="rounded-lg border border-line bg-surface overflow-x-auto">
      <table className={cn('w-full text-sm', className)} {...rest}>{children}</table>
    </div>
  );
}

export function THead({ className, ...rest }: ComponentPropsWithoutRef<'thead'>) {
  return <thead className={cn('border-b border-line', className)} {...rest} />;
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
  return <tbody className={cn('divide-y divide-line', className)} {...rest} />;
}

export function TR({ className, ...rest }: ComponentPropsWithoutRef<'tr'>) {
  return <tr className={cn('motion-safe:transition-colors motion-safe:duration-150', className)} {...rest} />;
}

export function TD({ className, ...rest }: ComponentPropsWithoutRef<'td'>) {
  return <td className={cn('px-4 py-3', className)} {...rest} />;
}
