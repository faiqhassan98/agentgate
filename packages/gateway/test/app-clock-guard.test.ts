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

  // Row-parsing in audit/writer.ts loadChain — parsing a DB timestamp string to Date
  // so it can be re-serialised as ISO 8601. This is I/O parsing, not an app-clock call.
  'audit/writer.ts:new Date(r.created_at)',

  // Same pattern in the verify-chain CLI — pg returns created_at as a Date object;
  // converting it to ISO 8601 is I/O parsing, not an app-clock call.
  'cli/verify-chain.ts:new Date(r.created_at)',

  // Receipt writer — converting the DB-returned created_at timestamp to ISO 8601.
  // This is I/O parsing (pg returns a Date from TIMESTAMPTZ), not an app-clock call.
  'services/ApprovalService.ts:new Date(ev.created_at)',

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
