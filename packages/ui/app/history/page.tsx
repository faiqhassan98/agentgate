import { HistoryTable } from '@/components/history/HistoryTable';
import { ThemeToggle } from '@/components/theme/ThemeToggle';

export default function HistoryPage() {
  return (
    <div className="max-w-6xl mx-auto px-4 py-8">
      <div className="flex items-start justify-between mb-6 gap-4">
        <div>
          <h1 className="text-2xl font-semibold text-zinc-900 dark:text-zinc-50 leading-tight">
            Decision history
          </h1>
          <p className="mt-1 text-sm text-zinc-500 dark:text-zinc-400">
            Completed and terminal agent actions
          </p>
        </div>
        <div className="shrink-0 mt-0.5">
          <ThemeToggle />
        </div>
      </div>
      <HistoryTable />
    </div>
  );
}
