/**
 * The lint guard behind "one checkout path": anywhere in src/ except
 * src/db/pool.ts, a direct pool.connect() or client.connect() is a lint error.
 * withClient() is the only way to check out a database client.
 */
import { readFileSync, readdirSync } from 'node:fs';
import path from 'node:path';
import { ESLint } from 'eslint';

const root = path.resolve(__dirname, '..');

// eslint-disable-next-line @typescript-eslint/no-require-imports
const projectConfig = require('../eslint.config.js') as ESLint.Options['baseConfig'];
const eslint = new ESLint({
  cwd: root,
  overrideConfigFile: true,
  baseConfig: projectConfig,
  overrideConfig: {
    languageOptions: { parserOptions: { project: null } },
    rules: { '@typescript-eslint/no-floating-promises': 'off' },
  },
});

async function ruleIds(code: string, file: string): Promise<string[]> {
  const [result] = await eslint.lintText(code, { filePath: path.join(root, file) });
  return (result?.messages ?? []).map(m => m.ruleId ?? 'parse-error');
}

describe('lint: database clients are checked out only through withClient', () => {
  it.each([
    ['pool.connect() in a service', `import type { Pool } from 'pg';\nexport async function f(pool: Pool) { const c = await pool.connect(); c.release(); }\n`, 'src/services/LintFixture.ts'],
    ['pool.connect() in the executor', `import type { Pool } from 'pg';\nexport async function f(pool: Pool) { return pool.connect(); }\n`, 'src/executor/lintFixture.ts'],
    ['pool.connect() in a CLI', `import { Pool } from 'pg';\nexport async function f() { const p = new Pool(); return p.connect(); }\n`, 'src/cli/lintFixture.ts'],
    ['a long-lived pg Client', `import { Client } from 'pg';\nexport async function f() { const c = new Client(); await c.connect(); }\n`, 'src/audit/lintFixture.ts'],
    ['pool.connect passed as a callback', `import type { Pool } from 'pg';\nexport function f(pool: Pool) { return pool.connect.bind(pool); }\n`, 'src/routes/lintFixture.ts'],
  ])('%s is an error', async (_name, code, file) => {
    expect(await ruleIds(code, file)).toEqual(['no-restricted-properties']);
  });

  it('withClient() is fine, and src/db/pool.ts may call pool.connect()', async () => {
    expect(await ruleIds(`import type { Pool } from 'pg';\nimport { withClient } from '../db/pool';\nexport function f(pool: Pool) { return withClient(pool, async c => c.query('SELECT 1')); }\n`, 'src/services/lintFixture.ts')).toEqual([]);
    expect(await ruleIds(`import type { Pool } from 'pg';\nexport async function f(pool: Pool) { return pool.connect(); }\n`, 'src/db/pool.ts')).toEqual([]);
  });

  it('the source tree has no direct checkout today', async () => {
    const files = readdirSync(path.join(root, 'src'), { recursive: true, encoding: 'utf8' })
      .filter(f => f.endsWith('.ts'))
      .map(f => path.join('src', f));
    expect(files.length).toBeGreaterThan(50);
    const hits: string[] = [];
    for (const f of files) {
      const [result] = await eslint.lintText(readFileSync(path.join(root, f), 'utf8'), { filePath: path.join(root, f) });
      for (const m of result?.messages ?? []) if (m.ruleId === 'no-restricted-properties') hits.push(`${f}:${m.line}`);
    }
    expect(hits).toEqual([]);
  }, 120_000);
});
