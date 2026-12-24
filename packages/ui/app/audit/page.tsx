import { AuditFilters } from '@/components/audit/AuditFilters';
import { ChainStatusBanner } from '@/components/audit/ChainStatusBanner';
import { PageHeader } from '@/components/layout/PageHeader';

export default function AuditPage() {
  return (
    <div className="mx-auto w-full max-w-[1600px] px-4 py-6 lg:px-8 lg:py-8">
      <PageHeader title="Audit log" description="Every policy, approval and execution event, hash-chained" />
      <div className="mb-6"><ChainStatusBanner /></div>
      <AuditFilters />
    </div>
  );
}
