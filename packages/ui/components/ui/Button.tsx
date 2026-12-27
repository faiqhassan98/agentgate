import type { ComponentPropsWithRef, MouseEvent } from 'react';
import { cn } from '@/lib/cn';
import { Spinner } from './Spinner';

type Variant = 'primary' | 'secondary' | 'ghost' | 'danger';
type Size = 'sm' | 'md' | 'lg';

const VARIANT: Record<Variant, string> = {
  // Gradient and glow are reserved for primary actions (BRIEF: "Glow and gradient only on brand and primary actions").
  // White text in both themes; the gradient stops are chosen so white passes AA on them.
  primary: 'bg-gradient-to-r from-primary-from to-primary-to text-white font-semibold live:hover:shadow-glow live:hover:brightness-110 focus-visible:shadow-glow',
  secondary: 'border border-line-strong bg-surface text-fg live:hover:bg-surface-2',
  ghost: 'text-fg-muted live:hover:bg-surface-2 live:hover:text-fg',
  // Solid, no glow: for approving destructive actions. Pair it with an icon so
  // the meaning doesn't rest on colour alone.
  danger: 'bg-danger text-on-danger font-semibold live:hover:brightness-110',
};

const SIZE: Record<Size, string> = {
  sm: 'text-xs px-2.5 py-1.5',
  md: 'text-sm px-4 py-2',
  lg: 'text-sm px-4 py-3',
};

export const buttonBase =
  'inline-flex items-center justify-center gap-2 rounded-md font-medium focus:outline-none ' +
  'focus-visible:ring-2 focus-visible:ring-focus focus-visible:ring-offset-2 focus-visible:ring-offset-canvas ' +
  'disabled:opacity-50 disabled:cursor-not-allowed aria-disabled:opacity-50 aria-disabled:cursor-not-allowed ' +
  'motion-safe:transition-[background-color,box-shadow,filter,color] motion-safe:duration-150';

interface Props extends ComponentPropsWithRef<'button'> {
  variant?: Variant;
  size?: Size;
  /** This button's own request is in flight: spinner, aria-busy, and everything `busy` does. */
  loading?: boolean;
  /**
   * A request is in flight, so this button can't be used yet. Unlike `disabled`
   * it keeps keyboard focus (aria-disabled), still looks disabled, and ignores
   * clicks and Enter/Space. Callers' handlers keep their own synchronous guard
   * too. Use native `disabled` for buttons that are unavailable, not just busy.
   */
  busy?: boolean;
}

export function Button({ variant = 'secondary', size = 'md', loading = false, busy = false, className, children, type = 'button', onClick, ...rest }: Props) {
  const blocked = loading || busy;
  return (
    <button
      type={type}
      {...rest}
      aria-busy={loading || undefined}
      aria-disabled={blocked || rest['aria-disabled'] || undefined}
      data-busy={blocked || undefined}
      data-variant={variant}
      // preventDefault also stops a blocked submit button from submitting its form.
      onClick={blocked ? (e: MouseEvent<HTMLButtonElement>) => e.preventDefault() : onClick}
      className={cn(buttonBase, VARIANT[variant], SIZE[size], className)}
    >
      {loading && <Spinner className="w-4 h-4" />}
      {children}
    </button>
  );
}
