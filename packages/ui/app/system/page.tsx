import { PageHeader } from '@/components/layout/PageHeader';
import { GatewayStatusCard } from '@/components/system/GatewayStatusCard';
import { ReceiptKeysCard } from '@/components/system/ReceiptKeysCard';
import { ToolsTable } from '@/components/system/ToolsTable';

export default function SystemPage() {
  return (
    <div className="mx-auto w-full max-w-[1600px] px-4 py-6 lg:px-8 lg:py-8">
      <PageHeader title="System health" description="Gateway probes, tools, circuit breakers and receipt keys. Read-only." />
      <div className="grid gap-6 xl:grid-cols-2">
        <GatewayStatusCard />
        <ReceiptKeysCard />
      </div>
      <div className="mt-6"><ToolsTable /></div>
    </div>
  );
}
