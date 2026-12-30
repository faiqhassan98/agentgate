/**
 * Guard: no application-clock calls outside the explicit allowlist.
 *
 * Adding a new `new Date(` or `Date.now(` to src/ must appear in ALLOWLIST below,
 * otherwise this test fails CI. This prevents silent re-introduction of JS-clock
 * dependence after the DB-clock refactor.
 *
 * Amendment 6 of the approved DB-clock plan.
 */

import * as fs from 'node:fs';
import * as path from 'node:path';

// Each entry is a file-relative path fragment + the exact substring that is allowed.
// Format: "relative/path/from/src:match-text"
const ALLOWLIST: ReadonlyArray<string> = [
  // systemClock definition — the clock abstraction itself must be allowed to call new Date().
  'clock/index.ts:new Date()',

  // Row-parsing in audit/chain.ts isoOrNull (used by chainedEventFromRow and every reader of
  // stored timestamps) — a stored timestamp string to ISO 8601 is I/O parsing, not an app-clock call.
  'audit/chain.ts:new Date(t)',
  // The audit writer follows a VERIFIED previous event's stored created_at (at most 1 s ahead
  // of DB time); parsing that stored time, not "now".
  'audit/writer.ts:new Date(prev)',

  // Receipt writer — converting the DB-returned created_at timestamp to ISO 8601.
  // This is I/O parsing (pg returns a Date from TIMESTAMPTZ), not an app-clock call.
  'receipt/repair.ts:new Date(src.event.createdAt)',
  // Parse the TTL recorded in the HMAC'd proposed event.
  'audit/proof.ts:new Date(ttl)',
  // Parses the decision event's stored created_at (a DB timestamp), not "now".
  'receipt/repair.ts:new Date(d.createdAt)',
  // The decision event's HMAC'd created_at (a DB-time string), parsed for the receipt written in the decision's transaction.
  'services/ApprovalService.ts:new Date(ev.createdAt)',
  // Parses an operator's --since/--until argument, not "now".
  'cli/repair-receipts.ts:new Date(v)',

  // EvidenceService — parsing DB-returned audit event created_at to ISO 8601 (I/O parsing).
  'services/EvidenceService.ts:new Date(r.created_at)',

  // EvidenceService — parsing quorum_votes.voted_at (a DB timestamp string) to ISO 8601.
  // This is I/O parsing, not an app-clock call.
  'services/EvidenceService.ts:new Date(v.voted_at)',

  // EvidenceService — exported_at records when the evidence bundle HTTP response was produced.
  // This timestamp is not stored in the DB and has no DB-side anchor; JS wall-clock is correct here.
  'services/EvidenceService.ts:new Date().toISOString()',

  // agents route — parsing caller-supplied ISO-8601 query param strings into Date objects
  // so they can be passed to the DB query as TIMESTAMPTZ parameters. This is input parsing,
  // not an app-clock call; the guard's concern about wall-clock skew does not apply here.
  'routes/agents.ts:new Date(fromStr)',
  'routes/agents.ts:new Date(toStr)',

  // Slack HMAC signature verifier — verifies that the Slack-provided timestamp is within
  // 300 seconds of wall-clock time (replay guard). The timestamp comes FROM Slack, so this
  // must use JS wall-clock; there is no DB-side anchor for a request timestamp check.
  'connectors/slack/verify.ts:Math.floor(Date.now() / 1000)',

];

function srcRoot(): string {
  return path.resolve(__dirname, '../src');
}

function findMatches(dir: string, pattern: RegExp): Array<{ file: string; line: number; text: string }> {
  const results: Array<{ file: string; line: number; text: string }> = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      results.push(...findMatches(full, pattern));
    } else if (entry.isFile() && entry.name.endsWith('.ts') && !entry.name.endsWith('.d.ts')) {
      const content = fs.readFileSync(full, 'utf8');
      const lines = content.split('\n');
      lines.forEach((line, idx) => {
        if (pattern.test(line)) {
          results.push({ file: full, line: idx + 1, text: line.trim() });
        }
      });
    }
  }
  return results;
}

test('no new Date() or Date.now() in src/ outside the explicit allowlist', () => {
  const root = srcRoot();
  const matches = findMatches(root, /new Date\(|Date\.now\(/);

  const violations: string[] = [];
  for (const { file, line, text } of matches) {
    const relPath = path.relative(root, file).replace(/\\/g, '/');
    const allowed = ALLOWLIST.some(entry => {
      const [pathFrag = '', matchText = ''] = entry.split(':');
      return relPath.includes(pathFrag) && text.includes(matchText);
    });
    if (!allowed) {
      violations.push(`  ${relPath}:${line}  →  ${text}`);
    }
  }

  if (violations.length > 0) {
    throw new Error(
      'App-clock usage found outside allowlist. Add an entry to ALLOWLIST in test/app-clock-guard.test.ts ' +
      'only if DB time truly cannot be used (e.g. parsing a DB timestamp string).\n\n' +
      violations.join('\n'),
    );
  }
});
