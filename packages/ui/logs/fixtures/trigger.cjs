/**
 * Test-only preload (NODE_OPTIONS=--require) for serverLogs.logtest.ts. Never
 * loaded by the UI itself.
 *
 * On SIGUSR2 the UI server process raises the errors Next.js prints itself:
 * an uncaught exception, an unhandled rejection and a console.error with an
 * Error, each quoting TRIGGER_CANARY and the UI's APPROVER_TOKEN, and a raw
 * stderr write quoting the token.
 * Nothing is printed until the signal arrives.
 */
'use strict';
const canary = process.env.TRIGGER_CANARY || 'trigger-canary';

process.on('SIGUSR2', () => {
  const token = process.env.APPROVER_TOKEN || '';
  setTimeout(() => { throw new Error(`uncaught ${canary} Bearer ${token}`); }, 0);
  Promise.reject(new Error(`rejected ${canary} ${token}`));
  console.error('console.error', new Error(`logged ${canary}`), `token=${token}`);
  // Raw writes can only be scrubbed of known secrets, so this one quotes just the token.
  process.stderr.write(`direct stderr write token=${token}\n`);
  setTimeout(() => console.log('TRIGGER_DONE'), 200);
});
