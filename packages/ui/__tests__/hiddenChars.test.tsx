import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { renderToStaticMarkup } from 'react-dom/server';
import { vi, beforeEach, afterEach } from 'vitest';
import { SWRConfig } from 'swr';
import type { ReactNode } from 'react';

vi.mock('next/navigation', () => ({ usePathname: () => '/', useRouter: () => ({ push: vi.fn(), replace: vi.fn() }), useSearchParams: () => new URLSearchParams() }));
vi.mock('next/link', () => ({
  default: ({ href, children, ...rest }: { href: string; children: ReactNode }) => <a href={href} {...rest}>{children}</a>,
}));

import { hiddenCount, hiddenCountInValue, jsonForClipboard, safeString, scanText } from '@/lib/unsafeText';
import { JsonText, SafeText } from '@/components/ui/SafeText';
import { ActionDetailPanel, HiddenCharsWarning, findHiddenChars } from '@/components/queue/ActionDetailPanel';
import { HistoryDetailPanel } from '@/components/history/HistoryDetailPanel';
import { AuditTable } from '@/components/audit/AuditTable';
import { RunRow } from '@/components/queue/RunRow';
import { ToastProvider } from '@/components/ui/Toast';
import { PAGE_HEADING_ID } from '@/lib/useDialogFocus';

// Round 1 (B1, m5): strings we didn't write are shown with invisible,
// direction-changing and control characters as visible markers. Display only.

const RLO = '\u202E'; // RIGHT-TO-LEFT OVERRIDE
const ZWSP = '\u200B'; // ZERO WIDTH SPACE
const LRI = '\u2066'; // LEFT-TO-RIGHT ISOLATE
const BEL = '\u0007'; // a control character
const ZWJ = '\u200D';
const ZWNJ = '\u200C';
const RAW_HIDDEN = [RLO, ZWSP, LRI, BEL];

// Ordinary text that must stay exactly as it is: no markers, no warning.
const READABLE = {
  arabic: 'مرحبا بالعالم',
  urdu: 'اردو میں خوش آمدید',
  persianZwnj: `می${ZWNJ}خواهم`, // ZWNJ between two Arabic-script letters
  hindiZwj: `क्${ZWJ}ष`, // ZWJ after a virama
  emojiFamily: `👩${ZWJ}👩${ZWJ}👧`,
  emojiVs16: '❤\uFE0F',
  emojiSkinZwj: `🧑🏽${ZWJ}💻`,
  rainbowFlag: `🏳\uFE0F${ZWJ}🌈`,
  englandFlag: '\u{1F3F4}\u{E0067}\u{E0062}\u{E0065}\u{E006E}\u{E0067}\u{E007F}',
  mixed: 'Fix «ترجمه» for 日本語 users 🎉',
};

const hiddenCps = (text: string, multiline = false) =>
  scanText(text, { multiline }).flatMap(s => (s.hidden ? [s.cp] : []));

describe('scanText: what is hidden', () => {
  it.each([
    ['U+202E', `Update docs ${RLO}gnp.tpircs-daolnwod safe`, 0x202e],
    ['U+200B', `adm${ZWSP}in`, 0x200b],
    ['U+2066', `a${LRI}b`, 0x2066],
    ['a control character (BEL)', `ding${BEL}`, 0x07],
    ['NUL', 'a\u0000b', 0x00],
    ['DEL', 'a\u007Fb', 0x7f],
    ['C1 NEL', 'a\u0085b', 0x85],
    ['LRM', 'a\u200Eb', 0x200e],
    ['ALM', 'a\u061Cb', 0x061c],
    ['word joiner', 'a\u2060b', 0x2060],
    ['BOM', '\uFEFFab', 0xfeff],
    ['soft hyphen', 'a\u00ADb', 0x00ad],
    ['line separator', 'a\u2028b', 0x2028],
    ['Hangul filler', 'a\u3164b', 0x3164],
    ['braille blank', 'a\u2800b', 0x2800],
    ['a tag character (ASCII smuggling)', 'hi\u{E0041}', 0xe0041],
    ['a supplementary variation selector', 'a\u{E0100}', 0xe0100],
    ['a lone surrogate', 'a\uD800b', 0xd800],
  ])('%s', (_name, text, cp) => {
    expect(hiddenCps(text)).toEqual([cp]);
    expect(safeString(text)).toContain(`⟨U+${cp.toString(16).toUpperCase().padStart(4, '0')}⟩`);
  });

  it('keeps newline, tab and CRLF in multi-line text, and marks them in single-line text', () => {
    expect(hiddenCps('one\ntwo\tthree\r\nfour', true)).toEqual([]);
    expect(hiddenCps('one\rtwo', true)).toEqual([0x0d]); // a lone CR is not a line break
    expect(hiddenCps('one\ntwo\tx')).toEqual([0x0a, 0x09]);
  });

  it.each(Object.entries(READABLE))('leaves ordinary text alone: %s', (_name, text) => {
    expect(hiddenCount(text, { multiline: true })).toBe(0);
    expect(scanText(text)).toEqual([{ hidden: false, text }]);
  });

  it('marks ZWJ and ZWNJ outside the scripts and emoji sequences that need them', () => {
    expect(hiddenCps(`ad${ZWJ}min`)).toEqual([0x200d]); // between Latin letters
    expect(hiddenCps(`ad${ZWNJ}min`)).toEqual([0x200c]);
    expect(hiddenCps(`${ZWNJ}می`)).toEqual([0x200c]); // at the start
    expect(hiddenCps(`می${ZWNJ}`)).toEqual([0x200c]); // at the end
    expect(hiddenCps(`می ${ZWNJ}خ`)).toEqual([0x200c]); // next to a space
    expect(hiddenCps(`می${ZWNJ}${ZWNJ}خ`)).toEqual([0x200c, 0x200c]); // doubled
    expect(hiddenCps(`👩${ZWJ}a`)).toEqual([0x200d]); // emoji then ASCII
    expect(hiddenCps(`Ж${ZWJ}Ж`)).toEqual([0x200d]); // Cyrillic
  });

  it('allows one variation selector after a visible character only', () => {
    expect(hiddenCps('\uFE0Fa')).toEqual([0xfe0f]);
    expect(hiddenCps('❤\uFE0F\uFE0F')).toEqual([0xfe0f]);
    expect(hiddenCps(`a${RLO}\uFE0F`)).toEqual([0x202e, 0xfe0f]);
  });

  it('allows only a well-formed subdivision flag tag run', () => {
    expect(hiddenCps('\u{1F3F4}\u{E0067}\u{E0062}')).toEqual([0xe0067, 0xe0062]); // no cancel tag
    expect(hiddenCps('\u{1F3F4}\u{E0041}\u{E0042}\u{E007F}')).toEqual([0xe0041, 0xe0042, 0xe007f]); // capitals
    expect(hiddenCps('\u{1F3F4}\u{E007F}')).toEqual([0xe007f]); // empty
  });

  it("doesn't count the literal text of a marker", () => {
    expect(hiddenCount('⟨U+202E⟩ looks like a marker')).toBe(0);
  });
});

describe('hiddenCountInValue: keys and nested values', () => {
  it('counts keys (single-line) and string values (multi-line) at any depth', () => {
    const payload = {
      [`ti${RLO}tle`]: 'x',
      body: 'Line one\nLine two',
      nested: { deep: ['ok', `a${ZWSP}b`], [`k${LRI}`]: { n: 1, bell: `x${BEL}` } },
    };
    expect(hiddenCountInValue(payload)).toBe(4);
    expect(hiddenCountInValue(READABLE)).toBe(0);
    expect(hiddenCountInValue(null)).toBe(0);
  });
});

describe('jsonForClipboard', () => {
  it('writes hidden characters as \\uXXXX escapes; the value is unchanged', () => {
    const payload = { [`k${RLO}y`]: `v${ZWSP}w${LRI}`, bell: `x${BEL}`, tag: 'a\u{E0041}', ar: READABLE.arabic, emoji: READABLE.emojiFamily, n: [1, null, true] };
    const text = jsonForClipboard(payload);
    expect(text).toContain('k\\u202ey');
    expect(text).toContain('v\\u200bw\\u2066');
    expect(text).toContain('a\\udb40\\udc41'); // supplementary: a surrogate pair of escapes
    expect(text).toContain(READABLE.arabic);
    expect(text).toContain(READABLE.emojiFamily);
    expect(hiddenCount(text, { multiline: true })).toBe(0);
    expect(JSON.parse(text)).toEqual(payload);
  });

  // Seeded property check (no new dependency): random strings mixing ASCII,
  // RTL letters, emoji, joiners and hidden characters.
  it('round-trips and leaves nothing hidden, for random strings', () => {
    const pool = [
      0x41, 0x7a, 0x20, 0x2f, 0x22, 0x5c, 0x0a, 0x09, 0x0d, 0x00, 0x07, 0x7f, 0x85,
      0x627, 0x644, 0x6cc, 0x5d0, 0x915, 0x94d, 0x200b, 0x200c, 0x200d, 0x200e, 0x202e, 0x2066, 0x2069,
      0xfe0f, 0xfeff, 0x2028, 0x3164, 0x1f469, 0x1f3fd, 0x1f3f4, 0xe0067, 0xe007f, 0xe0100, 0xd800,
    ];
    let seed = 20261227;
    const rand = (n: number) => { seed = (seed * 1103515245 + 12345) % 2147483648; return seed % n; };
    for (let i = 0; i < 500; i++) {
      const len = rand(12);
      let s = '';
      for (let j = 0; j < len; j++) s += String.fromCodePoint(pool[rand(pool.length)]!);
      const segments = scanText(s, { multiline: true });
      // The segments put back together are exactly the input.
      expect(segments.map(x => (x.hidden ? String.fromCodePoint(x.cp) : x.text)).join('')).toBe(s);
      const value = { [s]: s, list: [s] };
      const json = jsonForClipboard(value);
      expect(JSON.parse(json)).toEqual(value);
      expect(hiddenCount(json, { multiline: true })).toBe(0);
    }
  });
});

describe('SafeText and JsonText', () => {
  it('draws a boxed marker, never the raw character, and isolates the text', () => {
    render(<p data-testid="p">Title: <SafeText text={`Update docs ${RLO}gnp.tpircs-daolnwod${'\u202C'} safe`} /></p>);
    const p = screen.getByTestId('p');
    const markers = [...p.querySelectorAll('[data-hidden-char]')].map(m => m.getAttribute('data-hidden-char'));
    expect(markers).toEqual(['U+202E', 'U+202C']);
    expect(p.textContent).not.toContain(RLO);
    expect(p.querySelector('bdi[data-untrusted]')).not.toBeNull();
    expect(p.querySelector('[data-hidden-char="U+202E"]')).toHaveAttribute('title', 'Hidden character U+202E (RIGHT-TO-LEFT OVERRIDE)');
    expect(p).toHaveTextContent('hidden character U+202E right-to-left override'); // screen-reader text
  });

  it('renders the literal text of a marker as plain text, not as a marker', () => {
    render(<p data-testid="p"><SafeText text="⟨U+202E⟩ admin" /></p>);
    expect(screen.getByTestId('p').querySelector('[data-hidden-char]')).toBeNull();
    expect(screen.getByTestId('p')).toHaveTextContent('⟨U+202E⟩ admin');
  });

  it('isolates readable non-ASCII text without changing it', () => {
    for (const text of Object.values(READABLE)) {
      const html = renderToStaticMarkup(<SafeText text={text} multiline />);
      expect(html).toBe(`<bdi data-untrusted="" class="whitespace-pre-wrap">${text}</bdi>`);
    }
  });

  it('lays JSON out like JSON.stringify(v, null, 2), with keys and strings marked', () => {
    const value = { a: [1, 'two', { b: null }], [`k${RLO}`]: `x${ZWSP}`, e: {}, f: [] };
    render(<pre data-testid="pre"><JsonText value={value} /></pre>);
    const pre = screen.getByTestId('pre');
    const plain = { a: [1, 'two', { b: null }], 'k⟨U+202E⟩': 'x⟨U+200B⟩', e: {}, f: [] };
    expect(pre.textContent!.replace(/\[hidden character [^\]]{1,80}\]/g, '')).toBe(JSON.stringify(plain, null, 2));
    expect(pre.querySelectorAll('[data-hidden-char]')).toHaveLength(2);
  });
});

// ---------------------------------------------------------------------------
// Where it renders

const SWR_TEST_CONFIG = { provider: () => new Map(), dedupingInterval: 0, refreshInterval: 0, shouldRetryOnError: false };
function json(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json', date: new Date().toUTCString() } });
}
function Wrap({ children }: { children: ReactNode }) {
  return (
    <SWRConfig value={SWR_TEST_CONFIG}>
      <ToastProvider>
        <h1 id={PAGE_HEADING_ID} tabIndex={-1}>Page</h1>
        {children}
      </ToastProvider>
    </SWRConfig>
  );
}

const SPOOF_TOOL = `create${RLO}_pull_request`;
const SPOOF_TARGET = `acme/wid${LRI}gets`;
const SPOOF_PAYLOAD = {
  [`ti${RLO}tle`]: 'x',
  body: 'Line one\nLine two',
  nested: { deep: ['ok', `a${ZWSP}b`] },
  bell: `ding${BEL}`,
};
const panelRun = (over: Record<string, unknown> = {}) => ({
  id: '00000000-0000-4000-8000-000000000001',
  correlation_id: 'c-1',
  tool_name: SPOOF_TOOL,
  actor_id: 'agent-01',
  current_state: 'pending_approval',
  risk_tier: 2 as const,
  ttl_expires_at: new Date(Date.now() + 5 * 60_000).toISOString(),
  created_at: new Date(Date.now() - 60_000).toISOString(),
  target: SPOOF_TARGET,
  ...over,
});

let detailPayload: Record<string, unknown>;
let auditEvents: unknown[];
const fetchMock = vi.fn(async (input: RequestInfo | URL, _init?: RequestInit) => {
  const url = new URL(String(input), 'http://localhost');
  if (url.pathname === '/api/catalog') return json(200, { catalog_version: 'v1', tools: [] });
  if (url.pathname === '/api/audit') return json(200, { events: auditEvents, next_cursor: null });
  if (url.pathname === '/api/approval/c-1/detail') {
    return json(200, {
      payload: detailPayload, binding_hash: 'a'.repeat(64), catalog_version: 'v1',
      tool_name: SPOOF_TOOL, action_class: 'write', actor_id: 'agent-01', ttl_expires_at: null,
    });
  }
  if (url.pathname === '/api/approval/c-1/approve') return json(200, { ok: true });
  throw new Error(`unexpected ${url.toString()}`);
});
const writeText = vi.fn(async (_: string) => {});

beforeEach(() => {
  detailPayload = SPOOF_PAYLOAD;
  auditEvents = [];
  fetchMock.mockClear();
  writeText.mockClear();
  vi.stubGlobal('fetch', fetchMock);
  Object.defineProperty(navigator, 'clipboard', { value: { writeText }, configurable: true });
});
afterEach(() => { vi.unstubAllGlobals(); });

/** Visible text and every aria-label/title in the element: none may hold a raw hidden character. */
function shownText(el: Element): string {
  const attrs = [...el.querySelectorAll('[aria-label],[title]')].flatMap(e => [e.getAttribute('aria-label') ?? '', e.getAttribute('title') ?? '']);
  return [el.textContent ?? '', ...attrs].join('\n');
}
function expectNoRawHidden(el: Element) {
  const text = shownText(el);
  for (const c of RAW_HIDDEN) expect(text).not.toContain(c);
}

describe('approval panel', () => {
  it('marks hidden characters in the tool name, target, a key and a nested value, and warns in words', async () => {
    render(<Wrap><ActionDetailPanel run={panelRun()} isOpen onClose={() => {}} /></Wrap>);
    const dialog = await screen.findByRole('dialog');
    const warning = await within(dialog).findByRole('alert');
    expect(warning).toHaveAttribute('data-hidden-chars-warning');
    expect(warning).toHaveTextContent('Hidden characters in this request');
    expect(warning).toHaveTextContent('The tool name, target and payload contain 5 characters that are normally invisible or change the direction of text.');
    expect(warning.querySelector('svg[data-icon="warning"]')).not.toBeNull(); // not colour alone

    // The title, the approve sentence and the payload all show markers.
    expect(dialog.querySelector('h2 [data-hidden-char="U+202E"]')).not.toBeNull();
    const sentence = dialog.querySelector('[data-approve-sentence]')!;
    expect(sentence.querySelector('[data-hidden-char="U+202E"]')).not.toBeNull(); // tool name
    expect(sentence.querySelector('[data-hidden-char="U+2066"]')).not.toBeNull(); // target
    const fields = dialog.querySelector<HTMLElement>('[data-payload-fields]')!;
    expect(fields.querySelector('dt [data-hidden-char="U+202E"]')).not.toBeNull(); // key
    expect(fields.querySelector('[data-field="bell"] [data-hidden-char="U+0007"]')).not.toBeNull(); // control
    await userEvent.click(within(fields).getByText('{...}'));
    expect(fields.querySelector('[data-field="nested"] [data-hidden-char="U+200B"]')).not.toBeNull(); // nested value

    await userEvent.click(within(dialog).getByRole('button', { name: 'Show raw payload' }));
    const raw = dialog.querySelector('pre.overflow-x-auto')!;
    // JSON already escapes control characters ("ding\u0007"); what it leaves raw is marked.
    expect([...raw.querySelectorAll('[data-hidden-char]')].map(m => m.getAttribute('data-hidden-char')).sort())
      .toEqual(['U+200B', 'U+202E']);
    expect(raw.textContent).toContain('"ding\\u0007"');
    expectNoRawHidden(dialog);
  });

  it('keeps line breaks in string values (m5)', async () => {
    render(<Wrap><ActionDetailPanel run={panelRun()} isOpen onClose={() => {}} /></Wrap>);
    const dialog = await screen.findByRole('dialog');
    const value = await waitFor(() => {
      const v = dialog.querySelector('[data-field="body"] dd .whitespace-pre-wrap');
      expect(v).not.toBeNull();
      return v!;
    });
    expect(value.textContent).toBe('Line one\nLine two');
  });

  it('display only: approving sends the same binding hash, and the toast is marked too', async () => {
    render(<Wrap><ActionDetailPanel run={panelRun()} isOpen onClose={() => {}} /></Wrap>);
    const dialog = await screen.findByRole('dialog');
    await within(dialog).findByRole('alert');
    await userEvent.click(within(dialog).getByRole('button', { name: 'Approve' }));
    const call = fetchMock.mock.calls.find(([u]) => String(u).endsWith('/approve'))!;
    expect(call[0]).toBe('/api/approval/c-1/approve');
    expect(JSON.parse(String(call[1]!.body))).toEqual({ binding_hash: 'a'.repeat(64) });
    const toast = await waitFor(() => {
      const t = document.querySelector('[data-toast="success"]');
      expect(t).not.toBeNull();
      return t!;
    });
    expect(toast.querySelector('[data-hidden-char="U+202E"]')).not.toBeNull();
    expectNoRawHidden(toast);
  });

  it('shows no warning and no markers for ordinary Arabic, Urdu, emoji and joiner text', async () => {
    detailPayload = { ...READABLE };
    render(<Wrap><ActionDetailPanel run={panelRun({ tool_name: 'create_pull_request', target: 'acme/widgets' })} isOpen onClose={() => {}} /></Wrap>);
    const dialog = await screen.findByRole('dialog');
    const fields = await waitFor(() => {
      const f = dialog.querySelector('[data-payload-fields]');
      expect(f).not.toBeNull();
      return f!;
    });
    // The panel title still comes from the run; only the detail's tool name has a marker.
    expect(findHiddenChars({ payload: detailPayload, tool_name: 'create_pull_request', actor_id: 'agent-01' }, 'acme/widgets').total).toBe(0);
    expect(fields.querySelector('[data-hidden-char]')).toBeNull();
    for (const [key, text] of Object.entries(READABLE)) {
      expect(fields.querySelector(`[data-field="${key}"] bdi`)!.textContent).toBe(text);
    }
  });
});

describe('hidden-characters warning: grammar', () => {
  const sentence = (payload: Record<string, unknown>, tool = 'create_pull_request', target: string | null = 'acme/widgets') => {
    const found = findHiddenChars({ payload, tool_name: tool, actor_id: 'agent-01' }, target);
    const { container, unmount } = render(<HiddenCharsWarning found={found} />);
    const text = container.querySelector('[data-hidden-chars-warning] p:nth-of-type(2)')!.textContent!.replace(/\s{1,10}/g, ' ');
    unmount();
    return text;
  };
  it('one place: the verb is singular, whatever the count', () => {
    expect(sentence({ a: `x${RLO}`, b: `y${ZWSP}`, c: `z${BEL}` })).toMatch(
      /^The payload contains 3 characters that are normally invisible or change the direction of text\./);
    expect(sentence({ a: `x${RLO}` })).toMatch(
      /^The payload contains 1 character that is normally invisible or changes the direction of text\./);
    expect(sentence({}, SPOOF_TOOL)).toMatch(/^The tool name contains 1 character that is /);
  });
  it('several places: the verb is plural', () => {
    expect(sentence({ a: `x${RLO}` }, 'create_pull_request', SPOOF_TARGET)).toMatch(
      /^The target and payload contain 2 characters that are normally invisible or change the direction of text\./);
    expect(sentence({ a: `x${RLO}` }, SPOOF_TOOL, SPOOF_TARGET)).toMatch(/^The tool name, target and payload contain 3 characters that are /);
  });
});

describe('history panel: Copy payload JSON', () => {
  it('copies hidden characters as \\uXXXX escapes, leaving the value unchanged', async () => {
    const payload = { [`k${RLO}y`]: `v${ZWSP}w`, nested: { t: `x${LRI}` }, ar: READABLE.arabic };
    auditEvents = [{
      seq_no: 1, action_run_id: 'r', event_type: 'proposed', actor_id: 'agent-01', tool_name: SPOOF_TOOL,
      payload_redacted: payload, metadata: {}, created_at: new Date().toISOString(),
    }];
    const hrun = {
      ...panelRun({ current_state: 'blocked' }), updated_at: new Date().toISOString(), approved_by: null, decided_by: null,
    };
    render(<Wrap><HistoryDetailPanel run={hrun} isOpen onClose={() => {}} /></Wrap>);
    const dialog = await screen.findByRole('dialog');
    await waitFor(() => expect(dialog.querySelector('[data-payload-fields] [data-hidden-char="U+202E"]')).not.toBeNull());
    expect(dialog.querySelector('[data-step-title] [data-hidden-char]')).toBeNull();
    await userEvent.click(within(dialog).getByRole('button', { name: 'Copy payload JSON' }));
    const copied = writeText.mock.calls[0]![0];
    expect(copied).toContain('k\\u202ey');
    expect(copied).toContain('v\\u200bw');
    expect(copied).toContain('x\\u2066');
    for (const c of RAW_HIDDEN) expect(copied).not.toContain(c);
    expect(JSON.parse(copied)).toEqual(payload);
    expectNoRawHidden(dialog);
  });
});

describe('audit log and queue rows', () => {
  it('marks an unknown tool name from a blocked call, and its payload and metadata', async () => {
    auditEvents = [{
      seq_no: 7, action_run_id: 'r', event_type: 'blocked', actor_id: `agent${ZWSP}-01`, tool_name: `deploy${RLO}txt.exe`,
      payload_redacted: { [`a${LRI}`]: `b${BEL}` }, metadata: { reason: 'BLOCKED_UNKNOWN_TOOL', note: `n${RLO}` },
      created_at: new Date().toISOString(),
    }];
    render(<Wrap><AuditTable filters={{}} /></Wrap>);
    const row = await waitFor(() => {
      const r = document.querySelector('tr[data-seq="7"]');
      expect(r).not.toBeNull();
      return r!;
    });
    expect(row.querySelector('[data-hidden-char="U+202E"]')).not.toBeNull();
    expect(row.querySelector('[data-hidden-char="U+200B"]')).not.toBeNull();
    await userEvent.click(within(row as HTMLElement).getByRole('button', { name: 'Event 7 details' }));
    const detail = document.querySelector('[data-detail-for="7"]')!;
    expect([...detail.querySelectorAll('[data-hidden-char]')].map(m => m.getAttribute('data-hidden-char')).sort())
      .toEqual(['U+202E', 'U+2066']);
    expect(detail.textContent).toContain('"b\\u0007"');
    expectNoRawHidden(document.body);
  });

  it('marks the queue row and its accessible name', () => {
    render(
      <table><tbody>
        <RunRow run={panelRun()} serverDate={null} fetchStart={0} clientReceiveTime={0} isSelected={false} onClick={() => {}} />
      </tbody></table>,
    );
    const open = screen.getByRole('button', { name: 'Open create⟨U+202E⟩_pull_request requested by agent-01' });
    expect(open.querySelector('[data-hidden-char="U+202E"]')).not.toBeNull();
    expect(document.querySelector('[data-target] [data-hidden-char="U+2066"]')).not.toBeNull();
    expectNoRawHidden(document.body);
  });
});
