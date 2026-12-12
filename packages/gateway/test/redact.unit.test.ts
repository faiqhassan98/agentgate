import fc from 'fast-check';
import { redactPayload } from '../src/audit/redact';
import type { ToolDef } from '../src/tools/registry';

const KEY  = 'test-redaction-key-is-32-chars!!'; // 32 chars
const KEY2 = 'other-redaction-key-32-chars-min'; // different key

function isToken(v: unknown): boolean {
  return typeof v === 'string' && /^hmac:[0-9a-f]{16}$/.test(v);
}

// GitHub-like tool: owner/repo are plain (via resourceKey + auditPlainFields), title/body are not.
const githubTool: ToolDef = {
  actionClass: 'write',
  riskTier: 2,
  schema: {
    type: 'object',
    additionalProperties: false,
    maxProperties: 6,
    properties: {
      owner: { type: 'string', maxLength: 39 },
      repo:  { type: 'string', maxLength: 100 },
      title: { type: 'string', maxLength: 256 },
      body:  { type: 'string', maxLength: 65536 },
    },
  },
  resourceKey: '{owner}/{repo}',
  auditPlainFields: ['owner', 'repo'],
};

describe('redactPayload', () => {
  it('owner and repo stay readable when no PII', () => {
    const result = redactPayload(
      { owner: 'acme', repo: 'my-repo', title: 'Fix bug' },
      githubTool, KEY,
    ) as Record<string, unknown>;
    expect(result['owner']).toBe('acme');
    expect(result['repo']).toBe('my-repo');
  });

  it('title and body are always tokenized', () => {
    const result = redactPayload(
      { owner: 'acme', repo: 'my-repo', title: 'Fix bug', body: 'Details here' },
      githubTool, KEY,
    ) as Record<string, unknown>;
    expect(isToken(result['title'])).toBe(true);
    expect(isToken(result['body'])).toBe(true);
  });

  it('PII in a plain field is tokenized despite being plain', () => {
    // owner contains an email pattern → tokenized even though it is in auditPlainFields
    const result = redactPayload(
      { owner: 'user@example.com', repo: 'my-repo' },
      githubTool, KEY,
    ) as Record<string, unknown>;
    expect(isToken(result['owner'])).toBe(true);
    // repo without PII stays plain
    expect(result['repo']).toBe('my-repo');
  });

  it('unknown tool: every key name and value is tokenized', () => {
    const result = redactPayload(
      { owner: 'acme', repo: 'my-repo', secret: 'very secret' },
      null, KEY,
    ) as Record<string, unknown>;
    const keys = Object.keys(result);
    // All key names should be tokens
    expect(keys.every(isToken)).toBe(true);
    // All values should be tokens
    expect(Object.values(result).every(isToken)).toBe(true);
  });

  it('unknown keys: key name is tokenized', () => {
    const result = redactPayload(
      { owner: 'acme', repo: 'my-repo', secret_data: 'evil' },
      githubTool, KEY,
    ) as Record<string, unknown>;
    const keys = Object.keys(result);
    // owner and repo are known schema keys, should be preserved
    expect(keys).toContain('owner');
    expect(keys).toContain('repo');
    // secret_data is not in schema → key name tokenized
    const tokenKeys = keys.filter(isToken);
    expect(tokenKeys.length).toBe(1);
    // The value under the tokenized key is also tokenized
    expect(isToken(result[tokenKeys[0]!])).toBe(true);
  });

  it('arrays: each element is processed under the same context', () => {
    const toolWithArray: ToolDef = {
      actionClass: 'read',
      riskTier: 1,
      schema: {
        type: 'object', additionalProperties: false, maxProperties: 2,
        properties: {
          items: { type: 'array', maxItems: 10, items: { type: 'string', maxLength: 100 } },
          label: { type: 'string', maxLength: 50 },
        },
      },
      auditPlainFields: ['label'],
    };
    const result = redactPayload(
      { items: ['a', 'b', 'c'], label: 'safe-label' },
      toolWithArray, KEY,
    ) as Record<string, unknown>;
    // items is a known but non-plain field → all elements tokenized
    const items = result['items'] as unknown[];
    expect(items.every(isToken)).toBe(true);
    // label is plain and has no PII → preserved
    expect(result['label']).toBe('safe-label');
  });

  it('nested object within a non-plain field: all values tokenized', () => {
    const toolWithNested: ToolDef = {
      actionClass: 'read',
      riskTier: 1,
      schema: {
        type: 'object', additionalProperties: false, maxProperties: 2,
        properties: {
          meta: {
            type: 'object', additionalProperties: false, maxProperties: 3,
            properties: {
              a: { type: 'string', maxLength: 50 },
              b: { type: 'string', maxLength: 50 },
            },
          },
          label: { type: 'string', maxLength: 50 },
        },
      },
      auditPlainFields: ['label'],
    };
    const result = redactPayload(
      { meta: { a: 'alpha', b: 'beta' }, label: 'ok' },
      toolWithNested, KEY,
    ) as Record<string, unknown>;
    const meta = result['meta'] as Record<string, unknown>;
    // meta is non-plain; nested string values tokenized
    expect(isToken(meta['a'])).toBe(true);
    expect(isToken(meta['b'])).toBe(true);
    expect(result['label']).toBe('ok');
  });

  it('same value → same token', () => {
    const r1 = redactPayload(
      { owner: 'acme', repo: 'x', title: 'hello' }, githubTool, KEY,
    ) as Record<string, unknown>;
    const r2 = redactPayload(
      { owner: 'acme', repo: 'x', title: 'hello' }, githubTool, KEY,
    ) as Record<string, unknown>;
    expect(r1['title']).toBe(r2['title']);
  });

  it('different key → different token for the same value', () => {
    const r1 = redactPayload(
      { owner: 'acme', repo: 'x', title: 'hello' }, githubTool, KEY,
    ) as Record<string, unknown>;
    const r2 = redactPayload(
      { owner: 'acme', repo: 'x', title: 'hello' }, githubTool, KEY2,
    ) as Record<string, unknown>;
    expect(r1['title']).not.toBe(r2['title']);
  });

  it('numbers on non-plain fields are tokenized', () => {
    const toolWithNum: ToolDef = {
      actionClass: 'read',
      riskTier: 1,
      schema: {
        type: 'object', additionalProperties: false, maxProperties: 2,
        properties: {
          id:    { type: 'integer' },
          label: { type: 'string', maxLength: 50 },
        },
      },
      auditPlainFields: ['label'],
    };
    const result = redactPayload({ id: 42, label: 'x' }, toolWithNum, KEY) as Record<string, unknown>;
    expect(isToken(result['id'])).toBe(true);
    expect(result['label']).toBe('x');
  });

  it('numbers on plain fields are kept', () => {
    const toolWithPlainNum: ToolDef = {
      actionClass: 'read',
      riskTier: 1,
      schema: {
        type: 'object', additionalProperties: false, maxProperties: 2,
        properties: {
          number: { type: 'integer' },
          title:  { type: 'string', maxLength: 50 },
        },
      },
      auditPlainFields: ['number'],
    };
    const result = redactPayload({ number: 42, title: 'x' }, toolWithPlainNum, KEY) as Record<string, unknown>;
    expect(result['number']).toBe(42);
    expect(isToken(result['title'])).toBe(true);
  });

  it('null values are kept as null in both contexts', () => {
    const result = redactPayload(
      { owner: null, repo: 'x', title: null },
      githubTool, KEY,
    ) as Record<string, unknown>;
    expect(result['owner']).toBeNull();
    expect(result['title']).toBeNull();
  });

  // Property test: non-plain fields must NEVER appear as their original plaintext value.
  it('fast-check: non-plain fields are always tokenized (never original plaintext)', () => {
    fc.assert(fc.property(
      fc.record({
        owner: fc.string({ maxLength: 10 }).filter(s => !s.includes('@')),
        repo:  fc.string({ maxLength: 10 }).filter(s => !s.includes('@')),
        title: fc.string({ maxLength: 100 }),
        body:  fc.string({ maxLength: 100 }),
      }),
      (payload) => {
        const result = redactPayload(payload, githubTool, KEY) as Record<string, unknown>;
        // title and body must always be tokens, never the original string
        return isToken(result['title']) && isToken(result['body']);
      },
    ));
  });
});
