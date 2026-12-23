'use client';

import { useEffect } from 'react';
import { useBrandLoader } from './BrandLoaderProvider';

export function HideOnMount() {
  const { hide } = useBrandLoader();
  useEffect(() => { hide(); }, [hide]);
  return null;
}
