import { cn } from '@/lib/cn';

/** Loading placeholder; the shimmer only moves without prefers-reduced-motion (globals.css). */
export function Shimmer({ className }: { className?: string }) {
  return <div aria-hidden="true" className={cn('skeleton-shimmer', className)} />;
}

/**
 * A placeholder shaped like the text it stands in for: same font and wrapping,
 * so the loaded content takes the same space and nothing below it moves.
 */
export function GhostText({ children, className }: { children: string; className?: string }) {
  return (
    <span aria-hidden="true" className={cn('skeleton-shimmer select-none text-transparent [-webkit-box-decoration-break:clone] [box-decoration-break:clone]', className)}>
      {children}
    </span>
  );
}
