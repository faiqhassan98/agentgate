#!/usr/bin/env node
/**
 * Minimal load test: fires N concurrent HTTP requests to /health,
 * asserts no 5xx responses, and reports p50/p95 latency.
 *
 * Usage: node scripts/load-test.js [url] [concurrency] [total]
 *   url         Base URL (default http://127.0.0.1:3000)
 *   concurrency Concurrent requests at a time (default 10)
 *   total       Total requests to fire (default 100)
 *
 * Exit 0 on success, 1 if any 5xx responses occur.
 */

'use strict';

const http = require('http');
const url = require('url');

const BASE_URL   = process.argv[2] ?? 'http://127.0.0.1:3000';
const CONCURRENCY = parseInt(process.argv[3] ?? '10', 10);
const TOTAL       = parseInt(process.argv[4] ?? '100', 10);

const parsed = url.parse(BASE_URL);
const options = {
  hostname: parsed.hostname,
  port:     parseInt(parsed.port ?? '80', 10),
  path:     '/health',
  method:   'GET',
};

/** Fire a single request; resolve with { status, durationMs }. */
function request() {
  return new Promise((resolve, reject) => {
    const start = Date.now();
    const req = http.request(options, (res) => {
      res.resume(); // drain
      res.on('end', () => resolve({ status: res.statusCode, durationMs: Date.now() - start }));
    });
    req.on('error', reject);
    req.end();
  });
}

/** Run all requests with bounded concurrency; collect results. */
async function run() {
  const results = [];
  let sent = 0;
  let errors5xx = 0;

  async function worker() {
    while (sent < TOTAL) {
      sent++;
      const result = await request();
      results.push(result);
      if (result.status >= 500) errors5xx++;
    }
  }

  const workers = Array.from({ length: CONCURRENCY }, () => worker());
  await Promise.all(workers);

  results.sort((a, b) => a.durationMs - b.durationMs);
  const p50 = results[Math.floor(results.length * 0.50)]?.durationMs ?? 0;
  const p95 = results[Math.floor(results.length * 0.95)]?.durationMs ?? 0;
  const max = results[results.length - 1]?.durationMs ?? 0;

  console.log(`load-test: total=${TOTAL} concurrency=${CONCURRENCY} errors5xx=${errors5xx} p50=${p50}ms p95=${p95}ms max=${max}ms`);

  if (errors5xx > 0) {
    console.error(`load-test FAILED: ${errors5xx} 5xx responses`);
    process.exit(1);
  }
}

run().catch((err) => {
  console.error('load-test error:', err.message);
  process.exit(1);
});
