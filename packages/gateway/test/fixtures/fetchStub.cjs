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
 */
'use strict';
const { appendFileSync } = require('node:fs');

const canary = process.env.FETCH_STUB_CANARY || 'fetch-stub-canary';
const callLog = process.env.FETCH_STUB_LOG;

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
  record({ host: url.hostname, method, path: url.pathname });

  if (url.hostname === 'api.github.com') {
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
