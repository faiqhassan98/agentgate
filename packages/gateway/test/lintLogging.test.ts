/**
 * The lint guard behind "one logging path": in gateway server code, console.*,
 * a second pino instance and logging an error's message are lint errors. CLIs
 * (src/cli) keep their stdout; src/logging is where pino is configured.
 */
import path from 'node:path';
import { ESLint } from 'eslint';

const root = path.resolve(__dirname, '..');

// The project's own config, passed in directly (loading it by path needs a
// dynamic import that Jest's VM does not allow). Type information is not needed
// for these rules, so the program is not built.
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

describe('lint: one logging path in gateway server code', () => {
  it.each([
    ['console.log', `console.log('x');\n`],
    ['console.error', `console.error(new Error('x'));\n`],
    ['console.warn', `console.warn('x');\n`],
  ])('%s in src/ is an error', async (_name, code) => {
    expect(await ruleIds(code, 'src/services/LintFixture.ts')).toEqual(['no-console']);
  });

  it('importing pino or pino-http outside src/logging is an error', async () => {
    expect(await ruleIds(`import pino from 'pino';\nexport const l = pino();\n`, 'src/routes/lintFixture.ts'))
      .toEqual(['no-restricted-imports']);
    expect(await ruleIds(`import pinoHttp from 'pino-http';\nexport const h = pinoHttp();\n`, 'src/app.ts'))
      .toEqual(['no-restricted-imports']);
  });

  it('logging err.message is an error; logging the error object is fine', async () => {
    const bad = `import { logger } from './logger';\ntry { f(); } catch (err) { logger.error({ err: (err as Error).message }, 'x'); }\ndeclare function f(): void;\n`;
    const good = `import { logger } from './logger';\ntry { f(); } catch (err) { logger.error({ err }, 'x'); }\ndeclare function f(): void;\n`;
    expect(await ruleIds(bad, 'src/lintFixture.ts')).toEqual(['no-restricted-syntax']);
    expect(await ruleIds(good, 'src/lintFixture.ts')).toEqual([]);
  });

  it('CLIs and src/logging are exempt', async () => {
    expect(await ruleIds(`console.log('x');\n`, 'src/cli/lintFixture.ts')).toEqual([]);
    expect(await ruleIds(`import pino from 'pino';\nexport const l = pino();\n`, 'src/logging/lintFixture.ts')).toEqual([]);
  });
});
