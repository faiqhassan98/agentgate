'use client';

import { usePathname } from 'next/navigation';
import { SystemStatusStrip } from './SystemStatusStrip';
import { AppNav } from './AppNav';

export function AppChrome() {
  const pathname = usePathname();
  if (pathname === '/login') return null;
  return (
    <>
      <SystemStatusStrip />
      <AppNav />
    </>
  );
}
