import { render, screen } from '@testing-library/react';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { offsetLabel, timeZoneNote } from '@/lib/datetime';
import { PageHeader } from '@/components/layout/PageHeader';

// M12: one line per page says which clock the times are on, with the right
// offset on both sides of daylight saving.

const NOW = new Date('2026-12-28T10:00:00Z');

describe('timeZoneNote', () => {
  it.each([
    ['UTC', 'Times in your local time, GMT+0.'],
    ['Asia/Karachi', 'Times in your local time, GMT+5.'],
    ['Asia/Kolkata', 'Times in your local time, GMT+5:30.'],
    ['Europe/London', 'Times in your local time: GMT+0, or GMT+1 in daylight saving.'],
    ['Europe/Berlin', 'Times in your local time: GMT+1, or GMT+2 in daylight saving.'],
    ['America/New_York', 'Times in your local time: GMT-5, or GMT-4 in daylight saving.'],
    // Southern hemisphere: daylight saving is in January.
    ['Australia/Sydney', 'Times in your local time: GMT+10, or GMT+11 in daylight saving.'],
  ])('%s: "%s"', (zone, text) => {
    expect(timeZoneNote(NOW, zone)).toBe(text);
  });

  it('each instant gets the offset that applied then', () => {
    expect(offsetLabel(new Date('2026-01-15T12:00:00Z'), 'Europe/London')).toBe('GMT+0');
    expect(offsetLabel(new Date('2026-07-15T12:00:00Z'), 'Europe/London')).toBe('GMT+1');
  });
});

describe('PageHeader', () => {
  it('with times: shows the note once, filled in after mount, in a line of fixed height', async () => {
    render(<PageHeader title="Audit log" description="Every event." times />);
    const note = document.querySelector('[data-time-zone-note]')!;
    expect(note.className).toContain('min-h-4');
    expect(note.className).toContain('max-sm:min-h-8');
    expect(await screen.findByText(/^Times in your local time/)).toBe(note);
    expect(document.querySelectorAll('[data-time-zone-note]')).toHaveLength(1);
  });

  it('without times: no note', () => {
    render(<PageHeader title="Login" />);
    expect(document.querySelector('[data-time-zone-note]')).toBeNull();
  });

  it.each(['app/page.tsx', 'app/history/page.tsx', 'app/audit/page.tsx', 'components/system/SystemRefresh.tsx'])('%s asks for it', (file) => {
    expect(readFileSync(join(__dirname, '..', file), 'utf8')).toMatch(/<PageHeader[^>]* times[ />]/);
  });
});
