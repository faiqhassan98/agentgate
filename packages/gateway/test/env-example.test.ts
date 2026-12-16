/**
 * Guard: every env var read in config.ts must appear in the root .env.example.
 *
 * Prevents new config.ts vars from being silently undocumented.
 */

import * as fs from 'node:fs';
import * as path from 'node:path';

const CONFIG_PATH = path.resolve(__dirname, '../src/config.ts');
const ENV_EXAMPLE_PATH = path.resolve(__dirname, '../../../.env.example');

function extractVarNames(src: string): string[] {
  const names = new Set<string>();
  // Match get('VAR_NAME') calls
  const re = /\bget\(\s*'([A-Z_][A-Z0-9_]*)'\s*\)/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(src)) !== null) {
    names.add(m[1]!);
  }
  return [...names].sort();
}

test('every env var in config.ts is documented in the root .env.example', () => {
  const configSrc = fs.readFileSync(CONFIG_PATH, 'utf8');
  const envExample = fs.readFileSync(ENV_EXAMPLE_PATH, 'utf8');

  const vars = extractVarNames(configSrc);
  expect(vars.length).toBeGreaterThan(0);

  const missing = vars.filter(v => !envExample.includes(v));
  if (missing.length > 0) {
    throw new Error(
      `These env vars from config.ts are missing from the root .env.example:\n  ${missing.join('\n  ')}\n\n` +
      `Add them to ${ENV_EXAMPLE_PATH}`,
    );
  }
});
