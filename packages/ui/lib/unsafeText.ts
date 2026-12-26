/**
 * Finding characters in text we didn't write (agent payloads, tool names,
 * targets, IDs, notes) that would otherwise be invisible or change how the
 * text around them is displayed. Pure; display code turns the result into
 * visible markers (components/ui/SafeText.tsx).
 *
 * Hidden (shown as a marker):
 * - control characters (Cc), except tab and newline in multi-line text
 *   (a CR is kept only as part of CRLF there);
 * - format characters (Cf): bidi embeddings, overrides and isolates
 *   (U+202A–202E, U+2066–2069), marks (U+200E/200F/061C), zero-width space,
 *   word joiner, BOM, soft hyphen, tag characters, and the rest of Cf;
 * - line and paragraph separators (U+2028, U+2029);
 * - characters that draw nothing: Hangul fillers, braille blank, combining
 *   grapheme joiner, Mongolian variation selectors, Khmer inherent vowels;
 * - variation selectors, except a single U+FE00–FE0F right after a visible
 *   character (emoji presentation, "❤️"); U+E0100–E01EF always;
 * - lone surrogates and noncharacters.
 *
 * Kept as text, because ordinary writing needs them:
 * - ZWJ (U+200D) inside an emoji sequence (a pictograph, skin tone or VS16
 *   before it and a pictograph after it: "👩‍💻");
 * - ZWJ and ZWNJ (U+200C) between two letters or marks of a script that uses
 *   them for shaping (Arabic, Persian and Urdu, Indic scripts, …): both
 *   neighbours must be non-ASCII letters or marks outside Latin, Greek and
 *   Cyrillic. Anywhere else ("ad‍min", at either end, next to a space or a
 *   digit, doubled) they are hidden;
 * - the tag characters of an emoji subdivision flag (U+1F3F4, 2–6 tag letters
 *   or digits, then U+E007F), e.g. the flag of England.
 *
 * Every test here is on a single character; no regex runs over the text.
 */

export type HiddenSegment = { hidden: true; cp: number };
export type TextSegment = { hidden: false; text: string };
export type Segment = TextSegment | HiddenSegment;

export interface ScanOptions {
  /** Keep newline, tab and CRLF as text (payload string values). Default false. */
  multiline?: boolean;
}

const FORMAT = /\p{Cf}/u;
const CONTROL = /\p{Cc}/u;
const PICTOGRAPH = /\p{Extended_Pictographic}/u;
const LETTER_OR_MARK = /[\p{L}\p{M}]/u;
const NON_JOINING_SCRIPT = /[\p{Script=Latin}\p{Script=Greek}\p{Script=Cyrillic}]/u;

const ZWNJ = 0x200c;
const ZWJ = 0x200d;
const VS16 = 0xfe0f;
const BLACK_FLAG = 0x1f3f4;
const CANCEL_TAG = 0xe007f;

/** Characters that aren't Cc or Cf but draw nothing. */
const BLANK = new Set([
  0x034f, // combining grapheme joiner
  0x115f, 0x1160, 0x3164, 0xffa0, // Hangul fillers
  0x17b4, 0x17b5, // Khmer inherent vowels
  0x180b, 0x180c, 0x180d, 0x180f, // Mongolian free variation selectors
  0x2028, 0x2029, // line / paragraph separator
  0x2800, // braille pattern blank
]);

/** Short names for the markers' tooltips and the screen-reader text. */
const NAMES: Record<number, string> = {
  0x0000: 'NULL',
  0x0008: 'BACKSPACE',
  0x0009: 'TAB',
  0x000a: 'LINE FEED',
  0x000d: 'CARRIAGE RETURN',
  0x001b: 'ESCAPE',
  0x007f: 'DELETE',
  0x00ad: 'SOFT HYPHEN',
  0x061c: 'ARABIC LETTER MARK',
  0x200b: 'ZERO WIDTH SPACE',
  0x200c: 'ZERO WIDTH NON-JOINER',
  0x200d: 'ZERO WIDTH JOINER',
  0x200e: 'LEFT-TO-RIGHT MARK',
  0x200f: 'RIGHT-TO-LEFT MARK',
  0x2028: 'LINE SEPARATOR',
  0x2029: 'PARAGRAPH SEPARATOR',
  0x202a: 'LEFT-TO-RIGHT EMBEDDING',
  0x202b: 'RIGHT-TO-LEFT EMBEDDING',
  0x202c: 'POP DIRECTIONAL FORMATTING',
  0x202d: 'LEFT-TO-RIGHT OVERRIDE',
  0x202e: 'RIGHT-TO-LEFT OVERRIDE',
  0x2060: 'WORD JOINER',
  0x2066: 'LEFT-TO-RIGHT ISOLATE',
  0x2067: 'RIGHT-TO-LEFT ISOLATE',
  0x2068: 'FIRST STRONG ISOLATE',
  0x2069: 'POP DIRECTIONAL ISOLATE',
  0x2800: 'BRAILLE PATTERN BLANK',
  0x3164: 'HANGUL FILLER',
  0xfeff: 'ZERO WIDTH NO-BREAK SPACE',
};

export function charName(cp: number): string | null {
  return NAMES[cp] ?? null;
}

/** "U+202E", at least four hex digits. */
export function codeLabel(cp: number): string {
  return `U+${cp.toString(16).toUpperCase().padStart(4, '0')}`;
}

function ch(cp: number): string {
  return String.fromCodePoint(cp);
}

function isVariationSelector(cp: number): boolean {
  return cp >= 0xfe00 && cp <= 0xfe0f;
}

/** Hidden whatever surrounds it (before the ZWJ/ZWNJ, VS and tag exceptions). */
function alwaysHidden(cp: number): boolean {
  if (cp >= 0xd800 && cp <= 0xdfff) return true; // lone surrogate
  if ((cp & 0xfffe) === 0xfffe || (cp >= 0xfdd0 && cp <= 0xfdef)) return true; // noncharacter
  if (cp >= 0xe0100 && cp <= 0xe01ef) return true; // variation selectors supplement
  if (BLANK.has(cp)) return true;
  const c = ch(cp);
  return CONTROL.test(c) || FORMAT.test(c);
}

/** A letter or mark of a script that uses ZWJ/ZWNJ for shaping. */
function joinsInScript(cp: number | undefined): boolean {
  if (cp === undefined || cp <= 0x2ff) return false;
  const c = ch(cp);
  return LETTER_OR_MARK.test(c) && !NON_JOINING_SCRIPT.test(c) && !alwaysHidden(cp);
}

function emojiBefore(cp: number | undefined): boolean {
  if (cp === undefined) return false;
  return cp === VS16 || (cp >= 0x1f3fb && cp <= 0x1f3ff) || (cp > 0xff && PICTOGRAPH.test(ch(cp)));
}

function emojiAfter(cp: number | undefined): boolean {
  return cp !== undefined && cp > 0xff && PICTOGRAPH.test(ch(cp));
}

function joinerAllowed(cp: number, prev: number | undefined, next: number | undefined): boolean {
  if (cp === ZWJ && emojiBefore(prev) && emojiAfter(next)) return true;
  return joinsInScript(prev) && joinsInScript(next);
}

/** Length of a valid subdivision-flag tag run starting at cps[i] (just after U+1F3F4), or 0. */
function flagTagRun(cps: readonly number[], i: number): number {
  let n = 0;
  while (n < 7 && i + n < cps.length) {
    const cp = cps[i + n]!;
    if (cp === CANCEL_TAG) return n >= 2 ? n + 1 : 0;
    const lower = cp >= 0xe0061 && cp <= 0xe007a;
    const digit = cp >= 0xe0030 && cp <= 0xe0039;
    if (!lower && !digit) return 0;
    n++;
  }
  return 0;
}

/** Splits text into plain runs and hidden characters, in order. */
export function scanText(text: string, opts: ScanOptions = {}): Segment[] {
  const cps = Array.from(text, c => c.codePointAt(0)!);
  const out: Segment[] = [];
  let buf = '';
  const flush = () => { if (buf) { out.push({ hidden: false, text: buf }); buf = ''; } };
  const hide = (cp: number) => { flush(); out.push({ hidden: true, cp }); };
  // Whether the previous character was shown as itself and can carry a variation selector.
  let prevVisibleBase = false;

  for (let i = 0; i < cps.length; i++) {
    const cp = cps[i]!;
    const prev = i > 0 ? cps[i - 1] : undefined;
    const next = i + 1 < cps.length ? cps[i + 1] : undefined;

    if (opts.multiline && (cp === 0x0a || cp === 0x09 || (cp === 0x0d && next === 0x0a))) {
      buf += ch(cp);
      prevVisibleBase = false;
      continue;
    }
    if (cp === BLACK_FLAG) {
      const run = flagTagRun(cps, i + 1);
      if (run > 0) {
        buf += String.fromCodePoint(...cps.slice(i, i + 1 + run));
        i += run;
        prevVisibleBase = true;
        continue;
      }
    }
    if (isVariationSelector(cp)) {
      if (prevVisibleBase) { buf += ch(cp); prevVisibleBase = false; } else hide(cp);
      continue;
    }
    if (cp === ZWJ || cp === ZWNJ) {
      if (joinerAllowed(cp, prev, next)) buf += ch(cp); else hide(cp);
      prevVisibleBase = false;
      continue;
    }
    if (alwaysHidden(cp)) { hide(cp); prevVisibleBase = false; continue; }
    buf += ch(cp);
    prevVisibleBase = true;
  }
  flush();
  return out;
}

export function hiddenCount(text: string, opts: ScanOptions = {}): number {
  let n = 0;
  for (const s of scanText(text, opts)) if (s.hidden) n++;
  return n;
}

/**
 * Hidden characters in a JSON-like value: object keys (single-line) and string
 * values (multi-line, as the payload view shows them), at any depth.
 */
export function hiddenCountInValue(value: unknown, depth = 0): number {
  if (typeof value === 'string') return hiddenCount(value, { multiline: true });
  if (value === null || typeof value !== 'object' || depth > 64) return 0;
  let n = 0;
  if (Array.isArray(value)) {
    for (const v of value) n += hiddenCountInValue(v, depth + 1);
  } else {
    for (const [k, v] of Object.entries(value)) n += hiddenCount(k) + hiddenCountInValue(v, depth + 1);
  }
  return n;
}

/**
 * For places that take a plain string (aria-label, title, toasts' screen-reader
 * text): hidden characters become "⟨U+202E⟩". With isolate, the result is
 * wrapped in FIRST STRONG ISOLATE … POP DIRECTIONAL ISOLATE so its direction
 * can't leak into surrounding text (only when it has non-ASCII characters, so
 * plain identifiers stay byte-for-byte the same).
 */
export function safeString(text: string, opts: ScanOptions & { isolate?: boolean } = {}): string {
  let out = '';
  let ascii = true;
  for (const s of scanText(text, opts)) {
    if (s.hidden) { out += `⟨${codeLabel(s.cp)}⟩`; continue; }
    out += s.text;
    if (ascii) for (let i = 0; i < s.text.length; i++) if (s.text.charCodeAt(i) > 0x7e) { ascii = false; break; }
  }
  return opts.isolate && !ascii ? `\u2068${out}\u2069` : out;
}

/**
 * JSON for the clipboard: the same value, with every character the display
 * would mark written as a \uXXXX escape (surrogate pairs for U+10000 and up),
 * so nothing invisible is pasted. Such characters only occur inside JSON
 * strings, where the escape stands for the same character.
 */
export function jsonForClipboard(value: unknown): string {
  const json = JSON.stringify(value, null, 2) ?? '';
  let out = '';
  // multiline: the pretty-print newlines are structure; inside strings
  // JSON.stringify has already escaped newline, tab and CR.
  for (const s of scanText(json, { multiline: true })) {
    if (!s.hidden) { out += s.text; continue; }
    const units = String.fromCodePoint(s.cp);
    for (let i = 0; i < units.length; i++) out += `\\u${units.charCodeAt(i).toString(16).padStart(4, '0')}`;
  }
  return out;
}
