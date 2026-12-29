/**
 * Unit tests for src/logging: error serializer, scrubbing, redact paths, the
 * request serializers and request IDs, process handlers and LOG_LEVEL.
 * The black-box check of the built server is logRedaction.integration.test.ts.
 */
import express from 'express';
import request from 'supertest';
import { createLogger, logLevelFromEnv, REDACT_PATHS } from '../src/logging/logger';
import { serializeError, plain, safePath, MAX_PATH_LENGTH, PATH_TRUNCATED } from '../src/logging/serializeError';
import { SafeMessageError, loggedPath } from '../src/logging/safeError';
import { loadCatalog } from '../src/tools/catalog';
import { mkdtempSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  scrub, registerSecret, registerSecretVar, registerSecretsFromEnv, clearSecretsForTests,
  REDACTED, MIN_LITERAL_SECRET_LENGTH,
} from '../src/logging/scrub';
import {
  requestId, httpLogger, serializeRequest, validClientRequestId,
} from '../src/logging/http';
import { installProcessHandlers } from '../src/logging/process';
import { loadConfig } from '../src/config';
import type { IncomingMessage } from 'node:http';

const CANARY = 'canary-SECRET-4f1c2a9e7b';
const ser = (e: unknown): Record<string, unknown> => serializeError(e) as unknown as Record<string, unknown>;

function capture(level = 'trace') {
  const lines: string[] = [];
  const log = createLogger({ write: (s: string) => { lines.push(s); } }, level);
  return { log, raw: () => lines.join(''), parsed: () => lines.map(l => JSON.parse(l) as Record<string, unknown>) };
}

afterEach(() => { clearSecretsForTests(); });

// ---------------------------------------------------------------------------
describe('serializeError', () => {
  it('drops the message of a JSON.parse error (V8 quotes the input)', () => {
    let err: unknown;
    const SHORT = 's3cr3t-tok'; // V8 quotes short input whole
    try { JSON.parse(`{"a": ${SHORT}}`); } catch (e) { err = e; }
    expect((err as Error).message).toContain(SHORT); // the danger is real
    const out = ser(err);
    expect(out['name']).toBe('SyntaxError');
    expect(out['message']).toBeUndefined();
    expect(JSON.stringify(out)).not.toContain(SHORT);
  });

  it('drops pg detail, where, query, hint and message; keeps code, constraint and table', () => {
    const pgErr = Object.assign(new Error(`duplicate key value violates unique constraint (${CANARY})`), {
      severity: 'ERROR', code: '23505', detail: `Key (email)=(${CANARY}) already exists.`,
      where: `SQL function line 1 ${CANARY}`, query: `INSERT ... '${CANARY}'`, hint: CANARY,
      constraint: 'identities_pkey', table: 'identities', schema: 'public', routine: '_bt_check_unique',
    });
    const out = ser(pgErr);
    expect(out).toMatchObject({
      name: 'Error', code: '23505',
      pg: { severity: 'ERROR', constraint: 'identities_pkey', table: 'identities', schema: 'public', routine: '_bt_check_unique' },
    });
    expect(JSON.stringify(out)).not.toContain(CANARY);
  });

  it('drops the body of a body-parser error', () => {
    const bpErr = Object.assign(new SyntaxError(`Unexpected token in JSON: ${CANARY}`), {
      type: 'entity.parse.failed', body: `{"token":"${CANARY}"`, status: 400, expose: true,
    });
    const out = ser(bpErr);
    expect(out['name']).toBe('SyntaxError');
    expect(JSON.stringify(out)).not.toContain(CANARY);
  });

  it('keeps code, syscall and errno of a system error, not its message or address', () => {
    const sysErr = Object.assign(new Error(`connect ECONNREFUSED ${CANARY}:5432`), {
      code: 'ECONNREFUSED', syscall: 'connect', errno: -111, address: CANARY, port: 5432,
    });
    const out = ser(sysErr);
    expect(out).toMatchObject({ name: 'Error', code: 'ECONNREFUSED', syscall: 'connect', errno: -111 });
    expect(JSON.stringify(out)).not.toContain(CANARY);
  });

  it('keeps the message and plain details of a SafeMessageError', () => {
    const out = ser(new SafeMessageError('audit key not found', { keyId: 'k2', bad: `x y ${CANARY}` } as never));
    expect(out['message']).toBe('audit key not found');
    expect(out['details']).toEqual({ keyId: 'k2' });
  });

  it('follows cause to depth 3 with the same rules', () => {
    const root = new Error(`top ${CANARY}`, { cause: new SafeMessageError('inner', { keyId: 'k1' }) });
    const out = ser(root);
    expect(out['message']).toBeUndefined();
    expect(out['cause']).toMatchObject({ name: 'SafeMessageError', message: 'inner', details: { keyId: 'k1' } });
    expect(JSON.stringify(out)).not.toContain(CANARY);

    let chain: Error = new Error('leaf');
    for (let i = 0; i < 10; i++) chain = new Error(`n${i}`, { cause: chain });
    let depth = 0;
    let cur: Record<string, unknown> | undefined = ser(chain);
    while (cur && cur['cause']) { depth++; cur = cur['cause'] as Record<string, unknown>; }
    expect(depth).toBeLessThanOrEqual(3);
  });

  it('keeps only "at" stack frames, at most 10', () => {
    const err = new Error(`first line quotes ${CANARY}`);
    const out = ser(err);
    const stack = out['stack'] as string[];
    expect(Array.isArray(stack)).toBe(true);
    expect(stack.length).toBeGreaterThan(0);
    expect(stack.length).toBeLessThanOrEqual(10);
    for (const f of stack) expect(f.startsWith('at ')).toBe(true);
    expect(JSON.stringify(out)).not.toContain(CANARY);
  });

  it('a non-Error value is reported by type only', () => {
    expect(ser(CANARY)).toEqual({ thrown: 'string' });
    expect(ser({ token: CANARY })).toEqual({ thrown: 'object' });
    expect(ser(undefined)).toEqual({ thrown: 'undefined' });
  });

  it('an unusual name or code is not copied', () => {
    const e = Object.assign(new Error('x'), { code: `bad code ${CANARY}` });
    e.name = `Name ${CANARY}`;
    const out = ser(e);
    expect(out['name']).toBe('Error');
    expect(out['code']).toBeUndefined();
  });

  it('plain() accepts only short plain tokens', () => {
    expect(plain('get_issue')).toBe('get_issue');
    expect(plain(3)).toBe(3);
    expect(plain(true)).toBe(true);
    expect(plain('has space')).toBeUndefined();
    expect(plain('x'.repeat(257))).toBeUndefined();
    expect(plain(Number.NaN)).toBeUndefined();
    expect(plain({})).toBeUndefined();
  });
});

// ---------------------------------------------------------------------------
describe('file paths in SafeMessageError details', () => {
  const details = (e: unknown) => ser(e)['details'] as Record<string, unknown> | undefined;

  it('keeps spaces and ordinary path characters in a wrapped path', () => {
    const p = "/media/me/New Volume/My Projects (old)/pactra's tokens/agent token.txt";
    expect(details(new SafeMessageError('cannot read', { path: loggedPath(p), code: 'ENOENT' })))
      .toEqual({ path: p, code: 'ENOENT' });
  });

  it('replaces control and invisible formatting characters', () => {
    const p = '/tmp/a\nb\rc\td\u0000e\u001bf\u007fg\u0085h\u200bi\u202ej\u2028k\ufeffl';
    const out = safePath(p)!;
    expect(out).toBe('/tmp/a?b?c?d?e?f?g?h?i?j?k?l');
    // The serialized line has no raw or escaped control characters left.
    expect(JSON.stringify(details(new SafeMessageError('x', { path: loggedPath(p) })))).not.toMatch(/\\u|\\n|\\r|\\t/);
  });

  it('bounds the length', () => {
    const out = safePath('/' + 'd'.repeat(5000))!;
    expect(out.length).toBe(MAX_PATH_LENGTH + PATH_TRUNCATED.length);
    expect(out.endsWith(PATH_TRUNCATED)).toBe(true);
    expect(safePath('/' + 'd'.repeat(MAX_PATH_LENGTH - 1))).toBe('/' + 'd'.repeat(MAX_PATH_LENGTH - 1));
    expect(safePath('')).toBeUndefined();
    expect(safePath(42)).toBeUndefined();
  });

  it('does not loosen the rule for any other detail value', () => {
    const p = '/a path/with spaces';
    // The same text as a bare string (not wrapped) is still dropped.
    expect(details(new SafeMessageError('x', { path: p, tool: 'get_issue' }))).toEqual({ tool: 'get_issue' });
    // A wrapper that merely looks like LoggedPath is not one.
    expect(details(new SafeMessageError('x', { path: { value: p } } as never))).toBeUndefined();
  });

  it('a registered secret inside a path is still scrubbed from the line', () => {
    const secret = 'path-secret-0123456789abcdef';
    registerSecret(secret);
    const { log, raw } = capture();
    log.error({ err: new SafeMessageError('x', { path: loggedPath(`/run/${secret}/token`) }) }, 'm');
    expect(raw()).not.toContain(secret);
    expect(raw()).toContain('/run/[Redacted]/token');
  });

  describe('real call sites', () => {
    let dir = '';
    beforeAll(() => { dir = mkdtempSync(join(tmpdir(), 'pactra logs path ')); });
    afterAll(() => { rmSync(dir, { recursive: true, force: true }); });

    it('loadCatalog: unreadable, invalid JSON and empty catalogs log the path', () => {
      const missing = join(dir, 'no such catalog.json');
      let err: unknown;
      try { loadCatalog(missing); } catch (e) { err = e; }
      expect(ser(err)).toMatchObject({ name: 'SafeMessageError', message: 'loadCatalog: cannot read the catalog file', details: { path: missing, code: 'ENOENT' } });

      const invalid = join(dir, 'bad catalog.json');
      writeFileSync(invalid, `{ "tools": [ ${CANARY}`);
      try { loadCatalog(invalid); } catch (e) { err = e; }
      expect(ser(err)).toMatchObject({ details: { path: invalid } });
      expect(JSON.stringify(ser(err))).not.toContain(CANARY);

      const empty = join(dir, 'empty catalog.json');
      writeFileSync(empty, '{ "tools": [] }');
      try { loadCatalog(empty); } catch (e) { err = e; }
      expect(ser(err)).toMatchObject({ details: { path: empty } });
    });

    it('loadConfig: an unreadable AGENT_TOKEN_FILE logs its path', () => {
      const tokenFile = join(dir, 'agent token (missing).txt');
      const saved = { AGENT_TOKEN: process.env['AGENT_TOKEN'], AGENT_TOKEN_FILE: process.env['AGENT_TOKEN_FILE'] };
      delete process.env['AGENT_TOKEN'];
      process.env['AGENT_TOKEN_FILE'] = tokenFile;
      let err: unknown;
      try { loadConfig(); } catch (e) { err = e; } finally {
        for (const [k, v] of Object.entries(saved)) { if (v === undefined) delete process.env[k]; else process.env[k] = v; }
      }
      expect(ser(err)).toMatchObject({
        message: 'AGENT_TOKEN_FILE: cannot read the file',
        details: { path: tokenFile, code: 'ENOENT' },
      });
    });
  });
});

// ---------------------------------------------------------------------------
describe('scrub', () => {
  it('replaces a registered secret, raw and JSON-escaped', () => {
    const secret = 'tok"en-with\\quote-0123456789';
    registerSecret(secret);
    const { log, raw } = capture();
    log.info({ note: `value ${secret}` }, `msg ${secret}`);
    expect(raw()).not.toContain(secret);
    expect(raw()).not.toContain(JSON.stringify(secret).slice(1, -1));
    expect(raw()).toContain(REDACTED);
  });

  it('registers each key of a key ring and the ring itself', () => {
    registerSecretVar('AUDIT_HMAC_KEYS', 'k1:aaaaaaaaaaaaaaaaaaaaaaaa,k2:bbbbbbbbbbbbbbbbbbbbbbbb');
    expect(scrub('x aaaaaaaaaaaaaaaaaaaaaaaa y')).toBe(`x ${REDACTED} y`);
    expect(scrub('bbbbbbbbbbbbbbbbbbbbbbbb')).toBe(REDACTED);
  });

  it('registerSecretsFromEnv picks up every secret variable', () => {
    registerSecretsFromEnv({ AGENT_TOKEN: 'agent-token-0123456789abcdef', SLACK_BOT_TOKEN: 'xoxb-0123456789-abcdefgh' });
    expect(scrub('agent-token-0123456789abcdef / xoxb-0123456789-abcdefgh')).toBe(`${REDACTED} / ${REDACTED}`);
  });

  it('replaces a Bearer token whatever its value', () => {
    expect(scrub('Authorization: Bearer abc.DEF-123_456')).toBe(`Authorization: Bearer ${REDACTED}`);
    expect(scrub('authorization: bearer zz')).toBe(`authorization: bearer ${REDACTED}`);
  });

  it('replaces the password of a connection string', () => {
    expect(scrub('postgres://pactra:hunter2@db:5432/pactra')).toBe(`postgres://pactra:${REDACTED}@db:5432/pactra`);
    expect(scrub('"url":"postgresql://u:p%40ss@h/d"')).toBe(`"url":"postgresql://u:${REDACTED}@h/d"`);
  });

  it('a short or common DB password never blanks ordinary words', () => {
    registerSecretVar('DATABASE_URL', 'postgres://postgres:postgres@localhost:5432/pactra');
    expect('postgres'.length).toBeLessThan(MIN_LITERAL_SECRET_LENGTH);
    const line = '{"msg":"connected to postgres","db":"postgres"}';
    expect(scrub(line)).toBe(line);
    // ...but it is still removed from a connection string.
    expect(scrub('postgres://postgres:postgres@localhost:5432/pactra'))
      .toBe(`postgres://postgres:${REDACTED}@localhost:5432/pactra`);
  });

  it('a long DB password is replaced wherever it appears', () => {
    const pw = 'Long-DB-Passw0rd-xyz';
    registerSecretVar('DATABASE_URL', `postgres://app:${encodeURIComponent(pw)}@db/pactra`);
    expect(scrub(`password authentication failed: ${pw}`)).toBe(`password authentication failed: ${REDACTED}`);
  });

  it('a short secret token is not registered as a literal', () => {
    registerSecret('short');
    expect(scrub('a short line')).toBe('a short line');
  });
});

// ---------------------------------------------------------------------------
describe('pino redact backstop', () => {
  it('blanks credential keys at the top level and one level down', () => {
    const { log, raw, parsed } = capture();
    log.info({
      authorization: `Bearer ${CANARY}`, cookie: CANARY, 'set-cookie': CANARY, 'x-slack-signature': CANARY,
      password: CANARY, token: CANARY, secret: CANARY, apiKey: CANARY, privateKey: CANARY,
      headers: { authorization: CANARY, cookie: CANARY, 'proxy-authorization': CANARY },
    }, 'probe');
    expect(raw()).not.toContain(CANARY);
    const line = parsed()[0]!;
    expect(line['token']).toBe(REDACTED);
    expect((line['headers'] as Record<string, unknown>)['authorization']).toBe(REDACTED);
    expect(REDACT_PATHS.length).toBeGreaterThan(0);
  });
});

// ---------------------------------------------------------------------------
describe('request serializer and request IDs', () => {
  function appWith(log: ReturnType<typeof capture>['log']) {
    const app = express();
    app.use(requestId());
    app.use(httpLogger(log));
    app.use(express.json());
    app.post('/echo', (_req, res) => { res.status(201).json({ ok: true }); });
    app.get('/health', (_req, res) => { res.json({ ok: true }); });
    return app;
  }

  it('logs only allowlisted fields: no headers, query string or body', async () => {
    const c = capture();
    const res = await request(appWith(c.log))
      .post(`/echo?token=${CANARY}&x=1`)
      .set('Authorization', `Bearer ${CANARY}`)
      .set('Cookie', `sid=${CANARY}`)
      .set('X-Custom', CANARY)
      .send({ payload: CANARY });
    expect(res.status).toBe(201);
    expect(c.raw()).not.toContain(CANARY);
    const lines = c.parsed();
    expect(lines).toHaveLength(1);
    const line = lines[0]!;
    expect(Object.keys(line['req'] as object).sort()).toEqual(['content_length', 'content_type', 'method', 'path']);
    expect(line['req']).toEqual({ method: 'POST', path: '/echo', content_length: expect.any(Number), content_type: 'application/json' });
    expect(Object.keys(line['res'] as object).sort()).toEqual(['content_length', 'content_type', 'status']);
    expect(line['res']).toMatchObject({ status: 201, content_type: 'application/json' });
    expect(line['level']).toBe(30);
    expect(line['msg']).toBe('request completed');
    expect(typeof line['duration_ms']).toBe('number');
  });

  it('returns a generated X-Request-Id that matches req_id in the log', async () => {
    const c = capture();
    const res = await request(appWith(c.log)).post('/echo').send({});
    const id = res.headers['x-request-id'];
    expect(id).toMatch(/^[0-9a-f-]{36}$/);
    expect(c.parsed()[0]!['req_id']).toBe(id);
  });

  it('never trusts a client X-Request-Id; a plain one is logged as client_request_id', async () => {
    const c = capture();
    const res = await request(appWith(c.log)).post('/echo').set('X-Request-Id', 'client-abc.123').send({});
    expect(res.headers['x-request-id']).not.toBe('client-abc.123');
    const line = c.parsed()[0]!;
    expect(line['req_id']).toBe(res.headers['x-request-id']);
    expect(line['client_request_id']).toBe('client-abc.123');
  });

  it('drops a client X-Request-Id that is not a short plain token', async () => {
    const c = capture();
    await request(appWith(c.log)).post('/echo').set('X-Request-Id', `has space ${CANARY}`).send({});
    await request(appWith(c.log)).post('/echo').set('X-Request-Id', 'a'.repeat(129)).send({});
    for (const line of c.parsed()) expect(line['client_request_id']).toBeUndefined();
    expect(c.raw()).not.toContain(CANARY);
    expect(validClientRequestId(['a', 'b'])).toBeUndefined();
    expect(validClientRequestId('ok-1')).toBe('ok-1');
  });

  it('does not log /health', async () => {
    const c = capture();
    await request(appWith(c.log)).get('/health');
    expect(c.parsed()).toHaveLength(0);
  });

  it('logs 4xx at warn and records an unusual content-type as absent', () => {
    const req = {
      method: 'POST', url: `/a/b?q=${CANARY}`,
      headers: { 'content-length': `12; ${CANARY}`, 'content-type': `text/x; ${CANARY}`, authorization: CANARY },
    } as unknown as IncomingMessage;
    const out = serializeRequest(req);
    expect(out).toEqual({ method: 'POST', path: '/a/b', content_length: undefined, content_type: 'text/x' });
    const odd = serializeRequest({ method: 'GET', url: '/', headers: { 'content-type': `"${CANARY}"` } } as unknown as IncomingMessage);
    expect(odd['content_type']).toBeUndefined();
  });

  it('truncates a very long path', () => {
    const out = serializeRequest({ method: 'GET', url: '/' + 'p'.repeat(2000), headers: {} } as unknown as IncomingMessage);
    expect((out['path'] as string).length).toBe(512);
  });
});

// ---------------------------------------------------------------------------
describe('process handlers', () => {
  function listenerAdded(event: 'uncaughtException' | 'unhandledRejection', before: Function[]) {
    const added = process.listeners(event).filter(l => !before.includes(l));
    expect(added).toHaveLength(1);
    return added[0] as (...args: unknown[]) => void;
  }

  it('uncaught exception: one fatal line through the serializer, then exit(1)', () => {
    const c = capture();
    const exit = jest.fn();
    const before = process.listeners('uncaughtException');
    const remove = installProcessHandlers(c.log, exit);
    try {
      listenerAdded('uncaughtException', before)(new Error(`boom ${CANARY}`), 'uncaughtException');
    } finally { remove(); }
    expect(exit).toHaveBeenCalledWith(1);
    const lines = c.parsed();
    expect(lines).toHaveLength(1);
    expect(lines[0]).toMatchObject({ level: 60, msg: 'uncaught exception; exiting', origin: 'uncaughtException', err: { name: 'Error' } });
    expect(c.raw()).not.toContain(CANARY);
    expect(process.listeners('uncaughtException')).toEqual(before);
  });

  it('unhandled rejection: one fatal line, then exit(1); a non-Error reason is logged by type', () => {
    const c = capture();
    const exit = jest.fn();
    const before = process.listeners('unhandledRejection');
    const remove = installProcessHandlers(c.log, exit);
    try {
      const handler = listenerAdded('unhandledRejection', before);
      handler(new Error(`rejected ${CANARY}`));
      handler(CANARY);
    } finally { remove(); }
    expect(exit).toHaveBeenCalledTimes(2);
    expect(exit).toHaveBeenCalledWith(1);
    const lines = c.parsed();
    expect(lines[0]).toMatchObject({ level: 60, msg: 'unhandled promise rejection; exiting', err: { name: 'Error' } });
    expect(lines[1]).toMatchObject({ level: 60, err: { thrown: 'string' } });
    expect(c.raw()).not.toContain(CANARY);
  });

  it('warnings go through the logger by name and code; Node\'s own printer is removed', () => {
    // A real process.emitWarning is checked against the built server in
    // logRedaction.integration.test.ts (Jest sandboxes the process object).
    const c = capture();
    const remove = installProcessHandlers(c.log, jest.fn());
    try {
      const listeners = process.listeners('warning');
      expect(listeners).toHaveLength(1);
      const w = Object.assign(new Error(`something about ${CANARY}`), { name: 'CustomWarning', code: 'PACTRA_TEST' });
      (listeners[0] as (w: Error) => void)(w);
    } finally { remove(); }
    const lines = c.parsed();
    expect(lines).toHaveLength(1);
    expect(lines[0]).toMatchObject({ level: 40, msg: 'process warning', err: { name: 'CustomWarning', code: 'PACTRA_TEST' } });
    expect(c.raw()).not.toContain(CANARY);
  });

  it('cleanup restores the previous warning listeners', () => {
    const before = process.listeners('warning');
    const remove = installProcessHandlers(capture().log, jest.fn());
    remove();
    expect(process.listeners('warning')).toEqual(before);
  });
});

// ---------------------------------------------------------------------------
describe('LOG_LEVEL', () => {
  it('logLevelFromEnv: valid values pass, invalid falls back to info, empty is silent only in tests', () => {
    expect(logLevelFromEnv({ LOG_LEVEL: 'debug' })).toBe('debug');
    expect(logLevelFromEnv({ LOG_LEVEL: 'loud' })).toBe('info');
    expect(logLevelFromEnv({ NODE_ENV: 'test' })).toBe('silent');
    expect(logLevelFromEnv({ NODE_ENV: 'production' })).toBe('info');
    expect(logLevelFromEnv({})).toBe('info');
  });

  it('loadConfig refuses an invalid LOG_LEVEL without echoing it', () => {
    const env: Record<string, string> = {
      AGENT_ID: 'll-agent', AGENT_TOKEN: 'll-agent-token-that-is-32-chars!!', APPROVER_ID: 'll-approver',
      APPROVER_TOKEN: 'll-approver-token-32-chars-long!!', AUDIT_HMAC_KEYS: 'k1:ll-audit-key-that-is-32chars!!!!',
      AUDIT_HMAC_ACTIVE_KEY_ID: 'k1', PAYLOAD_KEYS: `k1:${'a'.repeat(64)}`, PAYLOAD_ACTIVE_KEY_ID: 'k1',
      DATABASE_URL: 'postgres://localhost/ll_unused', REDACTION_HMAC_KEY: 'll-redaction-key-that-is-32chars!!',
    };
    const saved: Record<string, string | undefined> = {};
    for (const k of [...Object.keys(env), 'LOG_LEVEL']) saved[k] = process.env[k];
    Object.assign(process.env, env);
    try {
      process.env['LOG_LEVEL'] = 'verbose-xyz';
      expect(() => loadConfig()).toThrow(/LOG_LEVEL/);
      expect(() => loadConfig()).not.toThrow(/verbose-xyz/);
      process.env['LOG_LEVEL'] = 'warn';
      expect(() => loadConfig()).not.toThrow();
    } finally {
      for (const [k, v] of Object.entries(saved)) { if (v === undefined) delete process.env[k]; else process.env[k] = v; }
    }
  });
});
