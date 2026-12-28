'use client';

import { useEffect } from 'react';
import { installInputModality } from '@/lib/inputModality';

/** Tracks pointer vs keyboard use for the focus-ring styles; renders nothing. */
export function InputModality() {
  useEffect(() => installInputModality(), []);
  return null;
}
