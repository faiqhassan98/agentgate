import { AuditFilters } from '@/components/audit/AuditFilters';
import { ChainStatusBanner } from '@/components/audit/ChainStatusBanner';

export default function AuditPage() {
  return (
    <div className="max-w-6xl mx-auto px-4 py-8">
      <ChainStatusBanner />
      <div className="mt-6 flex items-center justify-between mb-4">
        <h1 className="text-2xl font-semibold text-zinc-900 dark:text-zinc-50">
          Audit log
        </h1>
      </div>
      <AuditFilters />
    </div>
  );
}
