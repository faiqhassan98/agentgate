import { cn } from '@/lib/cn';

/** Loading placeholder; the shimmer only moves without prefers-reduced-motion (globals.css). */
export function Shimmer({ className }: { className?: string }) {
  return <div aria-hidden="true" className={cn('skeleton-shimmer', className)} />;
}
