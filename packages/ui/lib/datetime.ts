/**
 * The one date format used on Queue, History and Audit (and the sidebar):
 * "Dec 25, 02:11:20 PM", with the year added when it isn't the current year.
 * Seconds stay in so audit events a few seconds apart can be told apart.
 * Always pair it with <time dateTime={iso}> so the exact instant stays in the DOM.
 */
export function formatDateTime(value: string | Date, now: Date = new Date()): string {
  const d = new Date(value);
  return d.toLocaleString(undefined, {
    ...(d.getFullYear() !== now.getFullYear() ? { year: 'numeric' as const } : {}),
    month: 'short', day: 'numeric',
    hour: '2-digit', minute: '2-digit', second: '2-digit',
  });
}

/** "GMT+1", "GMT-5", "GMT+5:30" for this instant in this zone ("GMT" alone is shown as "GMT+0"). */
export function offsetLabel(at: Date, timeZone?: string): string {
  const part = new Intl.DateTimeFormat('en-US', { timeZone, timeZoneName: 'shortOffset' })
    .formatToParts(at).find(p => p.type === 'timeZoneName')?.value ?? 'GMT';
  return part === 'GMT' ? 'GMT+0' : part;
}

function offsetMinutes(label: string): number {
  const m = /^GMT([+-])(\d{1,2})(?::(\d{2}))?$/.exec(label);
  if (!m) return 0;
  return (m[1] === '-' ? -1 : 1) * (Number(m[2]) * 60 + Number(m[3] ?? 0));
}

/**
 * The one line, per page, saying which clock formatDateTime's times are on.
 * Each time is shown in the offset that applied at that instant, so where
 * the zone has daylight saving both offsets are named.
 */
export function timeZoneNote(now: Date = new Date(), timeZone?: string): string {
  const year = now.getUTCFullYear();
  const jan = offsetLabel(new Date(Date.UTC(year, 0, 15)), timeZone);
  const jul = offsetLabel(new Date(Date.UTC(year, 6, 15)), timeZone);
  if (jan === jul) return `Times in your local time, ${jan}.`;
  const [standard, summer] = offsetMinutes(jan) < offsetMinutes(jul) ? [jan, jul] : [jul, jan];
  return `Times in your local time: ${standard}, or ${summer} in daylight saving.`;
}
