'use client';

import { useEffect, useState } from 'react';
import { Badge } from '@/components/ui/Badge';
import { Card } from '@/components/ui/Card';
import { CopyButton } from '@/components/ui/CopyButton';
import { LoadError } from '@/components/ui/LoadError';
import { GhostText, Shimmer } from '@/components/ui/Shimmer';
import { fetchJson } from '@/lib/fetchJson';
import { keyFingerprint } from '@/lib/keyFingerprint';
import type { ReceiptKey } from '@/lib/system';
import { useSystemCard } from './SystemRefresh';

function Fingerprint({ pem }: { pem: string }) {
  const [fp, setFp] = useState<string | null | undefined>(undefined);
  useEffect(() => {
    let live = true;
    keyFingerprint(pem).then(v => { if (live) setFp(v); }, () => { if (live) setFp(null); });
    return () => { live = false; };
  }, [pem]);
  if (fp === undefined) return <Shimmer className="h-4 w-64 max-w-full" />;
  if (fp === null) return <span className="text-xs text-fg-muted">Can’t compute here (this page isn’t in a secure context).</span>;
  return (
    <span className="flex flex-wrap items-center gap-x-2 gap-y-1">
      <code data-key-fingerprint className="break-words font-mono text-xs text-fg">SHA-256 {fp}</code>
      <CopyButton text={fp} label="Copy key fingerprint" />
    </span>
  );
}

/** The gateway's receipt signing public keys, with fingerprints to compare out of band. */
export function ReceiptKeysCard() {
  const { data, error, isLoading, mutate, lastOkAt } = useSystemCard<{ keys: ReceiptKey[] }>('receiptKeys', (url: string) => fetchJson<{ keys: ReceiptKey[] }>(url));

  return (
    <Card role="region" aria-labelledby="receipt-keys-title" data-system-card="receipt-keys" tabIndex={-1} className="p-5 focus:outline-none focus-visible:ring-2 focus-visible:ring-focus">
      <h2 id="receipt-keys-title" className="font-display text-base font-semibold text-fg">Receipt signing keys</h2>
      <p className="mt-0.5 text-xs text-fg-muted">
        Public keys this gateway publishes for approval receipts and evidence bundles. They come from the same gateway,
        so to trust a receipt independently, compare a fingerprint with one you got another way.
      </p>
      {error ? (
        <div className="mt-3"><LoadError compact title="Couldn’t load the receipt signing keys." error={error} onRetry={() => void mutate()} lastOkAt={lastOkAt}
          focusTarget={() => document.querySelector<HTMLElement>('[data-system-card="receipt-keys"]')} /></div>
      ) : isLoading || !data ? (
        // Shaped like one key row, the usual case, so nothing below moves when it loads.
        <ul className="mt-3 divide-y divide-line" aria-hidden="true" data-receipt-keys-skeleton>
          <li className="space-y-1 py-3">
            <div className="flex flex-wrap items-center gap-2">
              <code className="font-mono text-sm"><GhostText>receipt-key-01</GhostText></code>
              <Shimmer className="h-[22px] w-44 rounded-full" />
            </div>
            <span className="flex flex-wrap items-center gap-x-2 gap-y-1">
              <code className="break-words font-mono text-xs"><GhostText>{`SHA-256 ${Array(16).fill('0000').join(' ')}`}</GhostText></code>
              <Shimmer className="h-7 w-[7.5rem]" />
            </span>
          </li>
        </ul>
      ) : data.keys.length === 0 ? (
        <p data-no-receipt-keys className="mt-4 rounded-md bg-surface-2 px-3 py-2 text-sm text-fg">
          Receipt signing isn’t configured. This gateway doesn’t sign approval receipts or evidence bundles.
        </p>
      ) : (
        <ul className="mt-3 divide-y divide-line">
          {data.keys.map(k => (
            <li key={k.id} data-receipt-key={k.id} className="space-y-1 py-3">
              <div className="flex flex-wrap items-center gap-2">
                <code className="break-all font-mono text-sm text-fg">{k.id}</code>
                {k.active ? <Badge tone="success">Active: signs new receipts</Badge> : <Badge>Older key: verifies past receipts</Badge>}
              </div>
              <Fingerprint pem={k.public_key_pem} />
            </li>
          ))}
        </ul>
      )}
    </Card>
  );
}
