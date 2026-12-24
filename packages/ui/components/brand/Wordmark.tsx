import { cn } from '@/lib/cn';

/** Text-only "PACTRA" in the brand gradient (BRIEF: no logo beside it). */
export function Wordmark({ className, short = false }: { className?: string; short?: boolean }) {
  return (
    <span
      className={cn(
        'select-none font-display font-bold tracking-[0.14em] bg-gradient-to-r from-brand-violet to-brand-magenta bg-clip-text text-transparent',
        className,
      )}
    >
      {short ? 'P' : 'PACTRA'}
      {short && <span className="sr-only">ACTRA</span>}
    </span>
  );
}
