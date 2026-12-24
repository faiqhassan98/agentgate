'use client';

import { usePathname } from 'next/navigation';
import { Sidebar } from './Sidebar';

export function AppChrome() {
  const pathname = usePathname();
  if (pathname === '/login') return null;
  return <Sidebar />;
}
