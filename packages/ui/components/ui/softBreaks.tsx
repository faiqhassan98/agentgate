import { Fragment, type ReactNode } from 'react';

/**
 * Lets an identifier wrap at its natural joints instead of truncating:
 * a <wbr> after each of the given characters ("owner/repo", "create_pull_request").
 * Pair with [overflow-wrap:anywhere] so one long segment can still break.
 * A plain character loop, no regex: the text comes from agents.
 */
export function softBreaks(text: string, after: string = '/'): ReactNode {
  const parts: ReactNode[] = [];
  let start = 0;
  for (let i = 0; i < text.length; i++) {
    if (after.includes(text[i]!)) {
      parts.push(<Fragment key={i}>{text.slice(start, i + 1)}<wbr /></Fragment>);
      start = i + 1;
    }
  }
  if (start < text.length) parts.push(<Fragment key="end">{text.slice(start)}</Fragment>);
  return parts;
}
