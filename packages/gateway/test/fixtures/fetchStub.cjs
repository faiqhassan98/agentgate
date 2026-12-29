/**
 * Test-only preload (node --require) for logRedaction.integration.test.ts.
 * Never loaded by the gateway itself.
 *
 * Replaces global fetch so the built server can run its GitHub executor and
 * Slack notification paths without the network. Any other host is refused.
 *
 * The upstream responses are hostile on purpose: they quote FETCH_STUB_CANARY
 * and echo the Authorization header the gateway sent, so the test can see
 * whether any response content or credential reaches the logs.
 *
 * Each call is appended to FETCH_STUB_LOG (one JSON line: host, method, path)
 * so the test knows the path really ran. Nothing is written to stdout/stderr.
 *
 * Outage tests (dbOutage.integration.test.ts) also set:
 *  - FETCH_STUB_NAME: which gateway process made the call (recorded as `name`);
 *  - FETCH_STUB_RECORD_TITLE=1: record the request body's `title` (the test
 *    puts the run's idempotency key there, to count calls per run);
 *  - FETCH_STUB_HOLD_DIR: while the file <dir>/hold exists, a GitHub call is
 *    recorded, writes <dir>/held-<name>, and then waits until <dir>/release
 *    exists (or the caller aborts it, as real fetch would).
 */
'use strict';
const { appendFileSync, existsSync, writeFileSync } = require('node:fs');
const { join } = require('node:path');

const canary = process.env.FETCH_STUB_CANARY || 'fetch-stub-canary';
const callLog = process.env.FETCH_STUB_LOG;
const stubName = process.env.FETCH_STUB_NAME || '';
const recordTitle = process.env.FETCH_STUB_RECORD_TITLE === '1';
const holdDir = process.env.FETCH_STUB_HOLD_DIR;

function titleOf(init) {
  try { const b = JSON.parse(init && init.body); return typeof b.title === 'string' ? b.title : undefined; }
  catch { return undefined; }
}

/** Waits while <holdDir>/hold exists and <holdDir>/release doesn't. */
function hold(signal) {
  if (!holdDir || !existsSync(join(holdDir, 'hold'))) return Promise.resolve();
  writeFileSync(join(holdDir, `held-${stubName}`), '');
  return new Promise((resolve, reject) => {
    const t = setInterval(() => {
      if (existsSync(join(holdDir, 'release'))) { clearInterval(t); resolve(); }
    }, 25);
    if (signal) signal.addEventListener('abort', () => {
      clearInterval(t);
      const e = new Error('This operation was aborted'); e.name = 'AbortError'; reject(e);
    }, { once: true });
  });
}

function record(entry) {
  if (callLog) appendFileSync(callLog, JSON.stringify(entry) + '\n');
}

function json(status, body) {
  return new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } });
}

function headerOf(init, name) {
  const h = new Headers(init && init.headers);
  return h.get(name) || '';
}

globalThis.fetch = async function fetchStub(input, init) {
  const url = new URL(typeof input === 'string' || input instanceof URL ? String(input) : input.url);
  const method = (init && init.method) || 'GET';
  const auth = headerOf(init, 'authorization');
  const entry = { host: url.hostname, method, path: url.pathname };
  if (stubName) entry.name = stubName;
  if (recordTitle) entry.title = titleOf(init);
  record(entry);

  if (url.hostname === 'api.github.com') {
    await hold(init && init.signal);
    // /repos/octo/ok/...   → success, with the canary in the returned data
    // anything else         → 422 whose message quotes the canary and the token
    if (url.pathname.startsWith('/repos/octo/ok/')) {
      return json(200, { number: 1, title: `issue ${canary}`, body: `${canary} ${auth}` });
    }
    return json(422, { message: `Validation failed for ${canary} using ${auth}`, documentation_url: canary });
  }

  if (url.hostname === 'slack.com') {
    if (url.pathname === '/api/chat.postMessage') return json(200, { ok: true, ts: '1700000000.000100' });
    // chat.update fails with a non-standard error string quoting the canary and token.
    return json(200, { ok: false, error: `bad ${canary} ${auth}` });
  }

  throw new TypeError('fetch stub: host not allowed in tests');
};
