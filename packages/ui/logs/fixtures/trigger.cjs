/**
 * Test-only preload (NODE_OPTIONS=--require) for serverLogs.logtest.ts. Never
 * loaded by the UI itself.
 *
 * On SIGUSR2 the UI server process raises the errors Next.js prints itself:
 * an uncaught exception, an unhandled rejection and a console.error with an
 * Error, each quoting TRIGGER_CANARY and the UI's APPROVER_TOKEN, and a raw
 * stderr write quoting the token.
 *
 * If TRIGGER_COOKIE_FILE names a file (the test writes the real session cookie,
 * "pactra_session=Fe26.2*…", into it after signing in), the cookie is also
 * thrown as a string, rejected inside an object, and printed as a plain
 * string, inside nested objects and as a bare sealed value.
 * Nothing is printed until the signal arrives.
 */
'use strict';
const { existsSync, readFileSync } = require('node:fs');
const canary = process.env.TRIGGER_CANARY || 'trigger-canary';

process.on('SIGUSR2', () => {
  const token = process.env.APPROVER_TOKEN || '';
  setTimeout(() => { throw new Error(`uncaught ${canary} Bearer ${token}`); }, 0);
  Promise.reject(new Error(`rejected ${canary} ${token}`));
  console.error('console.error', new Error(`logged ${canary}`), `token=${token}`);
  // Raw writes can only be scrubbed of known secrets, so this one quotes just the token.
  process.stderr.write(`direct stderr write token=${token}\n`);
  const file = process.env.TRIGGER_COOKIE_FILE;
  if (file && existsSync(file)) {
    const cookie = readFileSync(file, 'utf8').trim();
    const sealed = cookie.slice(cookie.indexOf('=') + 1);
    setTimeout(() => { throw `thrown string with ${cookie}`; }, 0); // eslint-disable-line no-throw-literal
    Promise.reject({ headers: { cookie: `theme=dark; ${cookie}` }, sealed });
    console.log(`plain string ${cookie}`);
    console.warn({ request: { headers: { cookie } }, list: [sealed] });
    console.info('bare seal', sealed);
  }
  setTimeout(() => console.log('TRIGGER_DONE'), 200);
});
