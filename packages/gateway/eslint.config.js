// @ts-check
const tsPlugin = require('@typescript-eslint/eslint-plugin');
const tsParser = require('@typescript-eslint/parser');

/** @type {import('eslint').Linter.Config[]} */
module.exports = [
  {
    linterOptions: { reportUnusedDisableDirectives: 'off' },
    files: ['src/**/*.ts', 'test/**/*.ts'],
    languageOptions: {
      parser: tsParser,
      parserOptions: {
        project: './tsconfig.json',
        tsconfigRootDir: __dirname,
      },
    },
    plugins: {
      '@typescript-eslint': tsPlugin,
    },
    rules: {
      '@typescript-eslint/no-floating-promises': ['error', { ignoreVoid: true }],
      'no-restricted-imports': ['error', {
        patterns: [
          { group: ['../../*'], message: 'Use @gateway/* path alias instead of deep relative imports.' },
        ],
      }],
    },
  },
  // One logging path (src/logging/): no console.* in server code, no second pino
  // instance, and no error messages handed to the logger (pass the error itself;
  // serializeError decides what is safe). CLIs keep their stdout.
  {
    files: ['src/**/*.ts'],
    ignores: ['src/cli/**', 'src/logging/**'],
    rules: {
      'no-console': 'error',
      'no-restricted-imports': ['error', {
        paths: [
          { name: 'pino', message: 'Log through src/logger.ts; pino is configured only in src/logging/.' },
          { name: 'pino-http', message: 'Request logging is configured only in src/logging/http.ts.' },
        ],
        patterns: [
          { group: ['../../*'], message: 'Use @gateway/* path alias instead of deep relative imports.' },
        ],
      }],
      'no-restricted-syntax': ['error', {
        selector: "CallExpression[callee.object.name='logger'] MemberExpression[property.name='message']",
        message: 'Pass the error object (err), not its message: messages can quote input or data.',
      }],
    },
  },
  // One checkout path (src/db/pool.ts withClient): it keeps an 'error' listener on the client and
  // destroys broken ones. A bare pool.connect() / client.connect() crashes the process when
  // Postgres drops the connection.
  {
    files: ['src/**/*.ts'],
    ignores: ['src/db/pool.ts'],
    rules: {
      'no-restricted-properties': ['error', {
        property: 'connect',
        message: 'Check out database clients only with withClient() from src/db/pool.ts.',
      }],
    },
  },
];
