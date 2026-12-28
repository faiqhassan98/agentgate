import { HistoryTable } from '@/components/history/HistoryTable';
import { PageHeader } from '@/components/layout/PageHeader';

export default function HistoryPage() {
  return (
    <div className="mx-auto w-full max-w-[1600px] px-4 py-6 lg:px-8 lg:py-8">
      <PageHeader title="Decision history" description="Approved, rejected, blocked, expired and executed actions." times />
      <HistoryTable />
    </div>
  );
}
