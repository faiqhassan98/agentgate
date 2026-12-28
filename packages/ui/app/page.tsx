import { RunsTable } from '@/components/queue/RunsTable';
import { HideOnMount } from '@/components/brand/HideOnMount';
import { PageHeader } from '@/components/layout/PageHeader';

export default function QueuePage() {
  return (
    <div className="mx-auto w-full max-w-[1600px] px-4 py-6 lg:px-8 lg:py-8">
      <HideOnMount />
      <PageHeader title="Pending approvals" description="Review and act on queued agent actions." times />
      <RunsTable />
    </div>
  );
}
