import { Fragment, type ReactNode } from 'react';
import { charName, codeLabel, scanText } from '@/lib/unsafeText';
import { cn } from '@/lib/cn';

interface Props {
  /** Text we didn't write: payload keys and values, tool names, targets, IDs, notes. */
  text: string;
  /** Keep line breaks and tabs (payload string values). Otherwise they are marked too. */
  multiline?: boolean;
  /** Characters after which the text may wrap ("/" for owner/repo, "_" for tool names). */
  breakAfter?: string;
  className?: string;
}

/**
 * One hidden character, drawn as a boxed "⟨U+202E⟩" in the UI font. The box,
 * fill and font are what make it a marker: the same characters typed into a
 * payload render as ordinary text with none of them, and don't count towards
 * the approval panel's warning. Its own isolate, so it reads left to right in
 * any surrounding text.
 */
export function HiddenCharMarker({ cp }: { cp: number }) {
  const code = codeLabel(cp);
  const name = charName(cp);
  return (
    <span
      data-hidden-char={code}
      dir="ltr"
      title={`Hidden character ${code}${name ? ` (${name})` : ''}`}
      className="mx-px inline-block whitespace-nowrap rounded-sm border border-dashed border-warning bg-warning/15 px-0.5 align-baseline font-sans text-[0.8em] font-semibold not-italic leading-tight text-fg [unicode-bidi:isolate]"
    >
      <span aria-hidden="true">⟨{code}⟩</span>
      <span className="sr-only">[hidden character {code}{name ? ` ${name.toLowerCase()}` : ''}]</span>
    </span>
  );
}

function withBreaks(text: string, after: string | undefined, keyBase: number): ReactNode {
  if (!after) return text;
  const parts: ReactNode[] = [];
  let start = 0;
  for (let i = 0; i < text.length; i++) {
    if (after.includes(text[i]!)) {
      parts.push(<Fragment key={`${keyBase}-${i}`}>{text.slice(start, i + 1)}<wbr /></Fragment>);
      start = i + 1;
    }
  }
  if (start < text.length) parts.push(<Fragment key={`${keyBase}-end`}>{text.slice(start)}</Fragment>);
  return parts;
}

function hasNonAscii(text: string): boolean {
  for (let i = 0; i < text.length; i++) if (text.charCodeAt(i) > 0x7e) return true;
  return false;
}

/**
 * The one way to show a string that isn't ours. Invisible, direction-changing
 * and control characters (see lib/unsafeText) become visible markers. Text with
 * any non-ASCII character is a direction isolate (<bdi>, dir=auto), so
 * right-to-left text in it reads correctly but can't reorder anything outside
 * it. Plain ASCII text has no right-to-left letters and renders exactly as
 * before (in a <span> only when it needs a class). Display only: callers keep
 * using the original string for everything else.
 */
export function SafeText({ text, multiline = false, breakAfter, className }: Props) {
  const segments = scanText(text, { multiline });
  const content = segments.map((s, i) => s.hidden
    ? <HiddenCharMarker key={i} cp={s.cp} />
    : <Fragment key={i}>{withBreaks(s.text, breakAfter, i)}</Fragment>);
  const classes = cn(multiline && 'whitespace-pre-wrap', className) || undefined;
  if (segments.some(s => s.hidden) || hasNonAscii(text)) {
    return <bdi data-untrusted="" className={classes}>{content}</bdi>;
  }
  return classes ? <span className={classes}>{content}</span> : <>{content}</>;
}

const INDENT = '  ';
const MAX_DEPTH = 64;

function jsonNodes(value: unknown, indent: string, depth: number): ReactNode {
  if (typeof value === 'string') {
    // The JSON-escaped form, as the raw view always showed it; what JSON leaves
    // unescaped (bidi, zero-width, …) is marked by SafeText.
    return <>&quot;<SafeText text={JSON.stringify(value).slice(1, -1)} />&quot;</>;
  }
  if (value === null || typeof value !== 'object') return JSON.stringify(value) ?? 'null';
  if (depth >= MAX_DEPTH) return <SafeText text={JSON.stringify(value) ?? 'null'} />;
  const inner = indent + INDENT;
  if (Array.isArray(value)) {
    if (value.length === 0) return '[]';
    return (
      <>
        {'[\n'}
        {value.map((v, i) => (
          <Fragment key={i}>{inner}{jsonNodes(v, inner, depth + 1)}{i < value.length - 1 ? ',\n' : '\n'}</Fragment>
        ))}
        {indent}]
      </>
    );
  }
  const entries = Object.entries(value);
  if (entries.length === 0) return '{}';
  return (
    <>
      {'{\n'}
      {entries.map(([k, v], i) => (
        <Fragment key={i}>
          {inner}&quot;<SafeText text={JSON.stringify(k).slice(1, -1)} />&quot;: {jsonNodes(v, inner, depth + 1)}
          {i < entries.length - 1 ? ',\n' : '\n'}
        </Fragment>
      ))}
      {indent}{'}'}
    </>
  );
}

/**
 * A JSON value laid out like JSON.stringify(value, null, 2), with every key and
 * string as its own SafeText. Put it in a whitespace-preserving element.
 */
export function JsonText({ value }: { value: unknown }) {
  return <>{jsonNodes(value, '', 0)}</>;
}
