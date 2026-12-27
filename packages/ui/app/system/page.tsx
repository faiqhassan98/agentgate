import { GatewayStatusCard } from '@/components/system/GatewayStatusCard';
import { ReceiptKeysCard } from '@/components/system/ReceiptKeysCard';
import { SystemHeader, SystemRefreshProvider } from '@/components/system/SystemRefresh';
import { ToolsTable } from '@/components/system/ToolsTable';

export default function SystemPage() {
  return (
    <div className="mx-auto w-full max-w-[1600px] px-4 py-6 lg:px-8 lg:py-8">
      <SystemRefreshProvider>
        <SystemHeader />
        <div className="grid gap-6 xl:grid-cols-2">
          <GatewayStatusCard />
          <ReceiptKeysCard />
        </div>
        <div className="mt-6"><ToolsTable /></div>
      </SystemRefreshProvider>
    </div>
  );
}
