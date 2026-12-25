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
