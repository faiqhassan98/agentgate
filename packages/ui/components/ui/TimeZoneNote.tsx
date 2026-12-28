'use client';

import { useEffect, useState } from 'react';
import { timeZoneNote } from '@/lib/datetime';

/**
 * Says once per page which clock its times are on. The zone is the
 * browser's, so the text is filled in after hydration; the line keeps its
 * height meanwhile (two lines on phones, where the daylight-saving wording wraps;
 * one line from sm up), so nothing below it moves.
 */
export function TimeZoneNote() {
  const [text, setText] = useState('');
  useEffect(() => { setText(timeZoneNote()); }, []);
  return <p data-time-zone-note className="mt-1 min-h-4 text-xs leading-4 text-fg-muted max-sm:min-h-8">{text}</p>;
}
