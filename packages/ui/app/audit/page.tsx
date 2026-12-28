import { Suspense } from 'react';
import { AuditFilters } from '@/components/audit/AuditFilters';
import { ChainStatusBanner } from '@/components/audit/ChainStatusBanner';
import { PageHeader } from '@/components/layout/PageHeader';
import { Shimmer } from '@/components/ui/Shimmer';

export default function AuditPage() {
  return (
    <div className="mx-auto w-full max-w-[1600px] px-4 py-6 lg:px-8 lg:py-8">
      <PageHeader title="Audit log" description="Every policy, approval and execution event, hash-chained." times />
      <div className="mb-6"><ChainStatusBanner /></div>
      {/* The filters read ?correlation_id= from the URL. */}
      <Suspense fallback={<Shimmer className="h-40 w-full rounded-lg" />}>
        <AuditFilters />
      </Suspense>
    </div>
  );
}
