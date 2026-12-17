import { RunsTable } from '@/components/queue/RunsTable';

export default function QueuePage() {
  return (
    <div className="max-w-6xl mx-auto px-4 py-8">
      <div className="flex items-center justify-between mb-6">
        <h1 className="text-2xl font-semibold text-zinc-900 dark:text-zinc-50">
          Pending approvals
        </h1>
      </div>
      <RunsTable />
    </div>
  );
}
