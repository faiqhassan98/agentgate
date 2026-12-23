import { RunsTable } from '@/components/queue/RunsTable';
import { ThemeToggle } from '@/components/theme/ThemeToggle';
import { HideOnMount } from '@/components/brand/HideOnMount';

export default function QueuePage() {
  return (
    <div className="max-w-6xl mx-auto px-4 py-8">
      <HideOnMount />
      <div className="flex items-start justify-between mb-6 gap-4">
        <div>
          <h1 className="text-2xl font-semibold text-zinc-900 dark:text-zinc-50 leading-tight">
            Pending approvals
          </h1>
          <p className="mt-1 text-sm text-zinc-500 dark:text-zinc-400">
            Review and act on queued agent actions
          </p>
        </div>
        <div className="shrink-0 mt-0.5">
          <ThemeToggle />
        </div>
      </div>
      <RunsTable />
    </div>
  );
}
