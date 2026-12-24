'use client';

interface Props {
  title: string;
  error: unknown;
  onRetry: () => void;
  compact?: boolean;
}

export function LoadError({ title, error, onRetry, compact = false }: Props) {
  const detail = error instanceof Error ? error.message : null;
  return (
    <div
      role="alert"
      className={compact
        ? 'mb-4 flex items-center justify-between gap-4 rounded-md border-l-4 border-danger dark:border-danger-dark bg-red-50 dark:bg-red-950/30 px-4 py-3 text-sm'
        : 'flex flex-col items-center justify-center py-16 px-4 text-center'}
    >
      <div>
        <p className="font-medium text-danger dark:text-danger-dark">{title}</p>
        {detail && <p className="mt-1 text-xs text-zinc-500 dark:text-zinc-400 font-mono">{detail}</p>}
      </div>
      <button
        type="button"
        onClick={onRetry}
        className={`${compact ? '' : 'mt-4 '}shrink-0 rounded-md border border-zinc-300 dark:border-zinc-700 px-3 py-1.5 text-sm text-zinc-700 dark:text-zinc-300 hover:bg-zinc-100 dark:hover:bg-zinc-800 focus:outline-none focus-visible:ring-2 focus-visible:ring-brand-500 dark:focus-visible:ring-brand-300 motion-safe:transition-colors motion-safe:duration-150`}
      >
        Retry
      </button>
    </div>
  );
}
