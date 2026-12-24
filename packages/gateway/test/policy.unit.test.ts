import fc from 'fast-check';
import { combineVerdicts } from '../src/policy/engine';
import { actionClassRule } from '../src/policy/rules/actionClass';
import { parameterSchemaRule } from '../src/policy/rules/parameterSchema';
import { resourceAllowlistRule } from '../src/policy/rules/resourceAllowlist';
import { piiFieldCheckRule } from '../src/policy/rules/piiFieldCheck';
import { advisorySignalRule } from '../src/policy/rules/advisorySignal';
import { ToolCatalog } from '../src/tools/registry';
import { loadCatalog } from '../src/tools/catalog';
import { join } from 'node:path';
import { ReasonCode } from '../src/errors/codes';
import type { PolicyVerdict } from '../src/policy/types';

// ---------------------------------------------------------------------------
// Tool catalog for schema tests
// ---------------------------------------------------------------------------
let catalog: ToolCatalog;

beforeAll(() => {
  catalog = new ToolCatalog();
  catalog.register('schema_test_strict', {
    actionClass: 'write',
    riskTier: 2,
    schema: {
      type: 'object',
      properties: { x: { type: 'number' } },
      required: ['x'],
      additionalProperties: false,
      maxProperties: 1,
    },
  });
  catalog.register('resource_test', {
    actionClass: 'write',
    riskTier: 2,
    schema: { type: 'object', properties: { repo: { type: 'string', maxLength: 100 } }, additionalProperties: false, maxProperties: 1 },
    resourceField: 'repo',
    resourceAllowlist: ['org/allowed-repo'],
  });
  catalog.register('pii_allowed_tool', {
    actionClass: 'read',
    riskTier: 1,
    schema: { type: 'object', additionalProperties: false, maxProperties: 0 },
    piiAllowed: true,
  });
  catalog.register('no_pii_tool', {
    actionClass: 'read',
    riskTier: 1,
    schema: { type: 'object', additionalProperties: false, maxProperties: 0 },
  });
});

// ---------------------------------------------------------------------------
// ToolCatalog.register — schema additionalProperties: false enforcement
// ---------------------------------------------------------------------------
describe('ToolCatalog — schema enforcement', () => {
  // Each test uses a fresh local catalog so names don't collide.
  const freshCatalog = () => new ToolCatalog();

  it('schema {} → throws (missing type and additionalProperties)', () => {
    expect(() => freshCatalog().register('_bad_empty', {
      actionClass: 'read', riskTier: 1,
      schema: {},
    })).toThrow(/top-level schema/);
  });

  it('schema { type: "string" } → throws (non-object top-level type)', () => {
    expect(() => freshCatalog().register('_bad_string_type', {
      actionClass: 'read', riskTier: 1,
      schema: { type: 'string' },
    })).toThrow(/top-level schema/);
  });

  it('schema true → throws (non-object schema)', () => {
    expect(() => freshCatalog().register('_bad_boolean', {
      actionClass: 'read', riskTier: 1,
      schema: true as unknown as Record<string, unknown>,
    })).toThrow(/top-level schema/);
  });

  it('loose top-level schema (additionalProperties omitted) → throws', () => {
    expect(() => freshCatalog().register('_bad_top', {
      actionClass: 'read', riskTier: 1,
      schema: { type: 'object', properties: { x: { type: 'string' } } },
    })).toThrow(/additionalProperties: false/);
  });

  it('loose nested property (nested object lacks additionalProperties: false) → throws', () => {
    expect(() => freshCatalog().register('_bad_nested', {
      actionClass: 'read', riskTier: 1,
      schema: {
        type: 'object',
        additionalProperties: false,
        maxProperties: 1,
        properties: {
          inner: { type: 'object', properties: { y: { type: 'number' } } },
        },
      },
    })).toThrow(/additionalProperties: false/);
  });

  it('loose object inside items → throws', () => {
    expect(() => freshCatalog().register('_bad_items', {
      actionClass: 'read', riskTier: 1,
      schema: {
        type: 'object',
        additionalProperties: false,
        maxProperties: 1,
        properties: {
          list: {
            type: 'array',
            maxItems: 10,
            items: { type: 'object', properties: { z: { type: 'string', maxLength: 10 } } },
          },
        },
      },
    })).toThrow(/additionalProperties: false/);
  });

  it('loose object inside $defs → throws', () => {
    expect(() => freshCatalog().register('_bad_defs', {
      actionClass: 'read', riskTier: 1,
      schema: {
        type: 'object',
        additionalProperties: false,
        maxProperties: 0,
        $defs: {
          addr: { type: 'object', properties: { street: { type: 'string' } } },
        },
      },
    })).toThrow(/additionalProperties: false/);
  });

  it('fully strict schema (all object nodes have additionalProperties: false and maxProperties) → registers ok', () => {
    expect(() => freshCatalog().register('_good_strict', {
      actionClass: 'read', riskTier: 1,
      schema: {
        type: 'object',
        additionalProperties: false,
        maxProperties: 1,
        properties: {
          inner: {
            type: 'object',
            additionalProperties: false,
            maxProperties: 1,
            properties: { n: { type: 'number' } },
          },
        },
      },
    })).not.toThrow();
  });

  // Bounds rejection tests
  it('string without maxLength → throws', () => {
    expect(() => freshCatalog().register('_bad_string_no_max', {
      actionClass: 'read', riskTier: 1,
      schema: {
        type: 'object', additionalProperties: false, maxProperties: 1,
        properties: { name: { type: 'string' } },
      },
    })).toThrow(/maxLength/);
  });

  it('array without maxItems → throws', () => {
    expect(() => freshCatalog().register('_bad_array_no_max', {
      actionClass: 'read', riskTier: 1,
      schema: {
        type: 'object', additionalProperties: false, maxProperties: 1,
        properties: { tags: { type: 'array', items: { type: 'number' } } },
      },
    })).toThrow(/maxItems/);
  });

  it('object without maxProperties → throws', () => {
    expect(() => freshCatalog().register('_bad_object_no_maxprops', {
      actionClass: 'read', riskTier: 1,
      schema: { type: 'object', additionalProperties: false, properties: { x: { type: 'number' } } },
    })).toThrow(/maxProperties/);
  });

  it('pattern without maxLength → throws', () => {
    expect(() => freshCatalog().register('_bad_pattern_no_max', {
      actionClass: 'read', riskTier: 1,
      schema: {
        type: 'object', additionalProperties: false, maxProperties: 1,
        properties: { code: { type: 'string', pattern: '^[A-Z]{3}$' } },
      },
    })).toThrow(/maxLength/);
  });
});

// ---------------------------------------------------------------------------
// actionClassRule
// ---------------------------------------------------------------------------
describe('actionClassRule', () => {
  it('read → allow', () => {
    expect(actionClassRule('read').outcome).toBe('allow');
  });
  it('write → escalate ESCALATED_WRITE_ACTION', () => {
    const v = actionClassRule('write');
    expect(v.outcome).toBe('escalate');
    expect(v.reason).toBe(ReasonCode.ESCALATED_WRITE_ACTION);
  });
  it('destructive → escalate ESCALATED_DESTRUCTIVE_ACTION', () => {
    const v = actionClassRule('destructive');
    expect(v.outcome).toBe('escalate');
    expect(v.reason).toBe(ReasonCode.ESCALATED_DESTRUCTIVE_ACTION);
  });
});

// ---------------------------------------------------------------------------
// parameterSchemaRule
// ---------------------------------------------------------------------------
describe('parameterSchemaRule', () => {
  it('valid payload → allow', () => {
    expect(parameterSchemaRule('schema_test_strict', { x: 42 }, catalog).outcome).toBe('allow');
  });
  it('missing required field → block BLOCKED_SCHEMA_INVALID', () => {
    const v = parameterSchemaRule('schema_test_strict', {}, catalog);
    expect(v.outcome).toBe('block');
    expect(v.reason).toBe(ReasonCode.BLOCKED_SCHEMA_INVALID);
  });
  it('additional property → block BLOCKED_SCHEMA_INVALID', () => {
    const v = parameterSchemaRule('schema_test_strict', { x: 1, extra: true }, catalog);
    expect(v.outcome).toBe('block');
    expect(v.reason).toBe(ReasonCode.BLOCKED_SCHEMA_INVALID);
  });
  it('wrong type → block BLOCKED_SCHEMA_INVALID', () => {
    const v = parameterSchemaRule('schema_test_strict', { x: 'not-a-number' }, catalog);
    expect(v.outcome).toBe('block');
    expect(v.reason).toBe(ReasonCode.BLOCKED_SCHEMA_INVALID);
  });
  it('unregistered tool → block BLOCKED_SCHEMA_INVALID (fails closed)', () => {
    const v = parameterSchemaRule('no_such_tool_xyz', { x: 1 }, catalog);
    expect(v.outcome).toBe('block');
    expect(v.reason).toBe(ReasonCode.BLOCKED_SCHEMA_INVALID);
  });
});

// ---------------------------------------------------------------------------
// resourceAllowlistRule
// ---------------------------------------------------------------------------
describe('resourceAllowlistRule', () => {
  it('allowed resource value → allow', () => {
    expect(resourceAllowlistRule('resource_test', { repo: 'org/allowed-repo' }, catalog).outcome).toBe('allow');
  });
  it('disallowed resource value → block BLOCKED_RESOURCE_NOT_ALLOWED', () => {
    const v = resourceAllowlistRule('resource_test', { repo: 'org/other-repo' }, catalog);
    expect(v.outcome).toBe('block');
    expect(v.reason).toBe(ReasonCode.BLOCKED_RESOURCE_NOT_ALLOWED);
  });
  it('missing resource field → block BLOCKED_RESOURCE_NOT_ALLOWED', () => {
    const v = resourceAllowlistRule('resource_test', {}, catalog);
    expect(v.outcome).toBe('block');
    expect(v.reason).toBe(ReasonCode.BLOCKED_RESOURCE_NOT_ALLOWED);
  });
  it('tool with no resourceField → allow', () => {
    expect(resourceAllowlistRule('schema_test_strict', { x: 1 }, catalog).outcome).toBe('allow');
  });

  // resourceKey (composite key) tests
  describe('resourceKey composite key', () => {
    let rkCatalog: ToolCatalog;

    beforeAll(() => {
      rkCatalog = new ToolCatalog();
      rkCatalog.register('rk_tool', {
        actionClass: 'write', riskTier: 2,
        resourceKey: '{owner}/{repo}',
        resourceAllowlist: ['myorg/myrepo'],
        schema: {
          type: 'object', additionalProperties: false, maxProperties: 2,
          properties: {
            owner: { type: 'string', maxLength: 39 },
            repo:  { type: 'string', maxLength: 100 },
          },
        },
      });
      rkCatalog.register('rk_empty_tool', {
        actionClass: 'write', riskTier: 2,
        resourceKey: '{owner}/{repo}',
        resourceAllowlist: [],
        schema: { type: 'object', additionalProperties: false, maxProperties: 0 },
      });
    });

    it('composite key in allowlist → allow', () => {
      const v = resourceAllowlistRule('rk_tool', { owner: 'myorg', repo: 'myrepo' }, rkCatalog);
      expect(v.outcome).toBe('allow');
    });

    it('composite key not in allowlist → block', () => {
      const v = resourceAllowlistRule('rk_tool', { owner: 'other', repo: 'myrepo' }, rkCatalog);
      expect(v.outcome).toBe('block');
      expect(v.reason).toBe(ReasonCode.BLOCKED_RESOURCE_NOT_ALLOWED);
    });

    it('malformed key (missing field) → block', () => {
      const v = resourceAllowlistRule('rk_tool', { owner: 'myorg' }, rkCatalog);
      expect(v.outcome).toBe('block');
      expect(v.reason).toBe(ReasonCode.BLOCKED_RESOURCE_NOT_ALLOWED);
    });

    it('empty allowlist → block', () => {
      const v = resourceAllowlistRule('rk_empty_tool', { owner: 'x', repo: 'y' }, rkCatalog);
      expect(v.outcome).toBe('block');
      expect(v.reason).toBe(ReasonCode.BLOCKED_RESOURCE_NOT_ALLOWED);
    });

    // Single-pass replace: special $-patterns in values must be literal
    it("repo value containing $' (post-match text pattern) → block, not misresolved", () => {
      // With string.replace(..., "$'myrepo"), "$'" expands to the text after the match
      // ("" here), making the old code resolve to "me/" not "me/$'myrepo".
      // The fixed single-pass replace treats the value as a literal string.
      const v = resourceAllowlistRule('rk_tool', { owner: 'me', repo: "$'myrepo" }, rkCatalog);
      expect(v.outcome).toBe('block');
      expect(v.reason).toBe(ReasonCode.BLOCKED_RESOURCE_NOT_ALLOWED);
    });

    it("owner value containing $` (pre-match text pattern) → block, not misresolved", () => {
      // With string.replace(..., "$`me"), "$`" expands to text before the match
      // ("" here), so old code collapses owner to "" giving "/myrepo" → not in list.
      // The fixed code also blocks, but for the right reason (literal "$`me/myrepo").
      const v = resourceAllowlistRule('rk_tool', { owner: '$`me', repo: 'myrepo' }, rkCatalog);
      expect(v.outcome).toBe('block');
      expect(v.reason).toBe(ReasonCode.BLOCKED_RESOURCE_NOT_ALLOWED);
    });

    it('owner value containing a template placeholder → block, not re-scanned', () => {
      // If the value itself looks like a template, single-pass ensures it is never
      // substituted a second time.  Old sequential code accidentally re-expanded it.
      const v = resourceAllowlistRule('rk_tool', { owner: '{repo}', repo: 'myrepo' }, rkCatalog);
      expect(v.outcome).toBe('block');
      expect(v.reason).toBe(ReasonCode.BLOCKED_RESOURCE_NOT_ALLOWED);
    });
  });
});

// loadCatalog boot guard: write/destructive tools without resourceAllowlist
describe('loadCatalog — resourceAllowlist boot guard', () => {
  const { loadCatalog } = require('../src/tools/catalog');
  const path = require('node:path');
  const os = require('node:os');
  const fs = require('node:fs');

  function writeTemp(catalog: unknown): string {
    const f = path.join(os.tmpdir(), `tools_test_${Date.now()}.json`);
    fs.writeFileSync(f, JSON.stringify(catalog));
    return f;
  }

  it('write tool without resourceAllowlist → throws at boot', () => {
    const f = writeTemp({ tools: [{
      name: 'bad_write',
      actionClass: 'write', riskTier: 2,
      schema: { type: 'object', additionalProperties: false, maxProperties: 0 },
    }] });
    expect(() => loadCatalog(f)).toThrow(/resourceAllowlist/);
  });

  it('destructive tool without resourceAllowlist → throws at boot', () => {
    const f = writeTemp({ tools: [{
      name: 'bad_destructive',
      actionClass: 'destructive', riskTier: 3,
      schema: { type: 'object', additionalProperties: false, maxProperties: 0 },
    }] });
    expect(() => loadCatalog(f)).toThrow(/resourceAllowlist/);
  });

  it('write tool with allowlist but no resourceKey or resourceField → throws at boot', () => {
    const f = writeTemp({ tools: [{
      name: 'bad_allowlist_no_key',
      actionClass: 'write', riskTier: 2,
      resourceAllowlist: [],
      schema: { type: 'object', additionalProperties: false, maxProperties: 0 },
    }] });
    expect(() => loadCatalog(f)).toThrow(/resourceKey.*resourceField/);
  });

  it('write tool with resourceKey but no resourceAllowlist → throws at boot', () => {
    const f = writeTemp({ tools: [{
      name: 'bad_key_no_allowlist',
      actionClass: 'write', riskTier: 2,
      resourceKey: '{owner}',
      schema: { type: 'object', additionalProperties: false, maxProperties: 1,
        properties: { owner: { type: 'string', maxLength: 39 } } },
    }] });
    expect(() => loadCatalog(f)).toThrow(/resourceAllowlist/);
  });

  it('write tool with both resourceKey and resourceAllowlist → boot succeeds', () => {
    const f = writeTemp({ tools: [{
      name: 'write_with_key_and_allowlist',
      actionClass: 'write', riskTier: 2,
      resourceKey: '{owner}',
      resourceAllowlist: ['myorg'],
      schema: { type: 'object', additionalProperties: false, maxProperties: 1,
        properties: { owner: { type: 'string', maxLength: 39 } } },
    }] });
    expect(() => loadCatalog(f)).not.toThrow();
  });

  it('read tool without resourceAllowlist → boot succeeds (read tools are exempt)', () => {
    const f = writeTemp({ tools: [{
      name: 'read_no_allowlist',
      actionClass: 'read', riskTier: 1,
      schema: { type: 'object', additionalProperties: false, maxProperties: 0 },
    }] });
    expect(() => loadCatalog(f)).not.toThrow();
  });
});

// ---------------------------------------------------------------------------
// piiFieldCheckRule — key-name detection
// ---------------------------------------------------------------------------
describe('piiFieldCheckRule — key-name scan', () => {
  const check = (payload: unknown) => piiFieldCheckRule('no_pii_tool', payload, false);

  it('user_email key → escalate', () => {
    expect(check({ user_email: 'x' }).outcome).toBe('escalate');
  });
  it('contactPhone key → escalate', () => {
    expect(check({ contactPhone: '555-1234' }).outcome).toBe('escalate');
  });
  it('home_address key → escalate', () => {
    expect(check({ home_address: '123 Main' }).outcome).toBe('escalate');
  });
  it('password → escalate', () => {
    expect(check({ password: 'secret' }).outcome).toBe('escalate');
  });
  it('dob → escalate (exact match)', () => {
    expect(check({ dob: '1990-01-01' }).outcome).toBe('escalate');
  });
  it('ssn → escalate (exact match)', () => {
    expect(check({ ssn: '123-45-6789' }).outcome).toBe('escalate');
  });

  // Explicitly excluded keys
  it('iphone_model → allow', () => {
    expect(check({ iphone_model: 'iPhone 15' }).outcome).toBe('allow');
  });
  it('iphone → allow', () => {
    expect(check({ iphone: 'iPhone 15' }).outcome).toBe('allow');
  });
  it('ip_address → allow', () => {
    expect(check({ ip_address: '1.2.3.4' }).outcome).toBe('allow');
  });
  it('mac_address → allow', () => {
    expect(check({ mac_address: 'aa:bb:cc' }).outcome).toBe('allow');
  });

  // Audio/device keys ending in 'phone' must NOT be flagged (excluded explicitly)
  it('microphone → allow', () => {
    expect(check({ microphone: 'built-in' }).outcome).toBe('allow');
  });
  it('earphone → allow', () => {
    expect(check({ earphone: 'AirPods' }).outcome).toBe('allow');
  });
  it('headphone → allow', () => {
    expect(check({ headphone: true }).outcome).toBe('allow');
  });

  // Benign keys that must not be flagged
  it('repo_name → allow', () => {
    expect(check({ repo_name: 'my-repo' }).outcome).toBe('allow');
  });
  it('tool_name → allow', () => {
    expect(check({ tool_name: 'do_thing' }).outcome).toBe('allow');
  });
  it('adobe → allow', () => {
    expect(check({ adobe: 'creative cloud' }).outcome).toBe('allow');
  });

  it('nested PII key → escalate', () => {
    expect(check({ user: { user_email: 'x@x.com' } }).outcome).toBe('escalate');
  });

  it('piiAllowed=true → allow even with PII key', () => {
    expect(piiFieldCheckRule('pii_allowed_tool', { user_email: 'x' }, true).outcome).toBe('allow');
  });
});

// ---------------------------------------------------------------------------
// piiFieldCheckRule — string value scan (every string at any depth)
// ---------------------------------------------------------------------------
describe('piiFieldCheckRule — string value scan', () => {
  const check = (payload: unknown) => piiFieldCheckRule('no_pii_tool', payload, false);

  // Patterns fire in any field, not just dedicated "free-text" fields
  it('email in title → escalate', () => {
    expect(check({ title: 'Contact me at user@example.com please' }).outcome).toBe('escalate');
  });
  it('phone in labels[0] → escalate', () => {
    expect(check({ labels: ['+1-555-234-5678'] }).outcome).toBe('escalate');
  });
  it('email in description → escalate', () => {
    expect(check({ description: 'Contact me at user@example.com please' }).outcome).toBe('escalate');
  });
  it('SSN in body → escalate', () => {
    expect(check({ body: 'SSN: 123-45-6789' }).outcome).toBe('escalate');
  });
  it('phone in message → escalate (+1-555-234-5678)', () => {
    expect(check({ message: 'Call +1-555-234-5678' }).outcome).toBe('escalate');
  });
  it('phone in note → escalate ((555) 234-5678)', () => {
    expect(check({ note: 'Call (555) 234-5678' }).outcome).toBe('escalate');
  });
  it('email in nested array item → escalate', () => {
    expect(check({ tags: ['user@example.com'] }).outcome).toBe('escalate');
  });

  // Values that must NOT be flagged — in any field
  it('v1.2.3-456 in title → allow', () => {
    expect(check({ title: 'Version v1.2.3-456 released' }).outcome).toBe('allow');
  });
  it('ISO timestamp 2026-11-29T22:26:00Z in any field → allow', () => {
    expect(check({ updated_at: '2026-11-29T22:26:00Z' }).outcome).toBe('allow');
  });
  it('long numeric ID 12345678901234 in any field → allow', () => {
    expect(check({ job_id: '12345678901234' }).outcome).toBe('allow');
  });
  it('plain text without PII → allow', () => {
    expect(check({ summary: 'Deploy the new feature to production' }).outcome).toBe('allow');
  });
});

// ---------------------------------------------------------------------------
// piiFieldCheckRule — ReDoS / adversarial timing
// Must complete in well under 300 ms even on worst-case inputs.
// ---------------------------------------------------------------------------
describe('piiFieldCheckRule — adversarial timing (ReDoS guard)', () => {
  const check = (payload: unknown) => piiFieldCheckRule('no_pii_tool', payload, false);

  it('256 KB string of "a." (no @) scans in under 300 ms', () => {
    const s = 'a.'.repeat(131_000); // ~262 KB
    const t0 = Date.now();
    check({ description: s });
    expect(Date.now() - t0).toBeLessThan(300);
  });

  it('256 KB string of "1-" scans in under 300 ms (phone regex)', () => {
    const s = '1-'.repeat(130_000); // ~260 KB
    const t0 = Date.now();
    check({ note: s });
    expect(Date.now() - t0).toBeLessThan(300);
  });

  it('200 KB local part + @ + 50 KB domain scans in under 300 ms (email regex)', () => {
    const s = 'a.'.repeat(100_000) + '@' + 'a'.repeat(50_000);
    const t0 = Date.now();
    check({ body: s });
    expect(Date.now() - t0).toBeLessThan(300);
  });

  it('260 KB of "a@" repeats (many @, 1-char local parts) scans in under 300 ms', () => {
    const s = 'a@'.repeat(130_000); // 260 KB, 130k '@' signs
    const t0 = Date.now();
    check({ body: s });
    expect(Date.now() - t0).toBeLessThan(300);
  });

  it('261 KB of "a.@" repeats (many @, 2-char local parts) scans in under 300 ms', () => {
    const s = 'a.@'.repeat(87_000); // ~261 KB, 87k '@' signs
    const t0 = Date.now();
    check({ body: s });
    expect(Date.now() - t0).toBeLessThan(300);
  });

  it('single @ + 260 KB hyphenated domain scans in under 300 ms', () => {
    const s = 'x@' + 'a-'.repeat(130_000); // single @, huge domain suffix without dots
    const t0 = Date.now();
    check({ body: s });
    expect(Date.now() - t0).toBeLessThan(300);
  });
});

// ---------------------------------------------------------------------------
// advisorySignalRule
// ---------------------------------------------------------------------------
describe('advisorySignalRule', () => {
  it('absent signal → allow', () => {
    expect(advisorySignalRule(undefined, 0.8).outcome).toBe('allow');
  });
  it('confidence >= threshold → allow', () => {
    expect(advisorySignalRule({ confidence: 0.8 }, 0.8).outcome).toBe('allow');
    expect(advisorySignalRule({ confidence: 1.0 }, 0.8).outcome).toBe('allow');
  });
  it('confidence < threshold → escalate ESCALATED_ADVISORY_SIGNAL', () => {
    const v = advisorySignalRule({ confidence: 0.5 }, 0.8);
    expect(v.outcome).toBe('escalate');
    expect(v.reason).toBe(ReasonCode.ESCALATED_ADVISORY_SIGNAL);
  });
  it('advisory signal can never produce block outcome', () => {
    const v = advisorySignalRule({ confidence: 0 }, 0.8);
    expect(v.outcome).not.toBe('block');
  });
});

// ---------------------------------------------------------------------------
// combineVerdicts
// ---------------------------------------------------------------------------
describe('combineVerdicts', () => {
  it('all allow → policy_allow', () => {
    const result = combineVerdicts([
      { rule: 'a', outcome: 'allow' },
      { rule: 'b', outcome: 'allow' },
    ]);
    expect(result.type).toBe('policy_allow');
  });

  it('single escalate → policy_escalate', () => {
    const result = combineVerdicts([
      { rule: 'a', outcome: 'escalate', reason: ReasonCode.ESCALATED_WRITE_ACTION },
    ]);
    expect(result.type).toBe('policy_escalate');
  });

  it('single block → policy_block', () => {
    const result = combineVerdicts([
      { rule: 'a', outcome: 'block', reason: ReasonCode.BLOCKED_DESTRUCTIVE },
    ]);
    expect(result.type).toBe('policy_block');
  });

  it('block + escalate → block wins', () => {
    const result = combineVerdicts([
      { rule: 'a', outcome: 'escalate', reason: ReasonCode.ESCALATED_WRITE_ACTION },
      { rule: 'b', outcome: 'block', reason: ReasonCode.BLOCKED_DESTRUCTIVE },
    ]);
    expect(result.type).toBe('policy_block');
  });

  it('first block reason is reported', () => {
    const result = combineVerdicts([
      { rule: 'a', outcome: 'block', reason: ReasonCode.BLOCKED_CIRCUIT_OPEN },
      { rule: 'b', outcome: 'block', reason: ReasonCode.BLOCKED_DESTRUCTIVE },
    ]);
    expect(result.type).toBe('policy_block');
    if (result.type === 'policy_block') {
      expect(result.reason).toBe(ReasonCode.BLOCKED_CIRCUIT_OPEN);
    }
  });

  it('advisory escalate + deterministic block → block still wins', () => {
    const result = combineVerdicts([
      { rule: 'advisorySignal', outcome: 'escalate', reason: ReasonCode.ESCALATED_ADVISORY_SIGNAL },
      { rule: 'actionClass', outcome: 'block', reason: ReasonCode.BLOCKED_DESTRUCTIVE },
    ]);
    expect(result.type).toBe('policy_block');
  });

  it('empty verdicts → policy_allow', () => {
    expect(combineVerdicts([]).type).toBe('policy_allow');
  });
});

// ---------------------------------------------------------------------------
// Property test: combineVerdicts invariants
// ---------------------------------------------------------------------------
describe('combineVerdicts — property tests', () => {
  const reasonArb = fc.constantFrom(
    ReasonCode.BLOCKED_CIRCUIT_OPEN,
    ReasonCode.BLOCKED_DESTRUCTIVE,
    ReasonCode.ESCALATED_WRITE_ACTION,
    ReasonCode.ESCALATED_ADVISORY_SIGNAL,
  );

  const verdictArb: fc.Arbitrary<PolicyVerdict> = fc.oneof(
    fc.constant({ rule: 'x', outcome: 'allow' as const }),
    reasonArb.map(r => ({ rule: 'x', outcome: 'escalate' as const, reason: r })),
    reasonArb.map(r => ({ rule: 'x', outcome: 'block' as const, reason: r })),
  );

  it('if any verdict is block, result is policy_block', () => {
    fc.assert(fc.property(
      fc.array(verdictArb, { minLength: 1 }),
      (verdicts) => {
        const hasBlock = verdicts.some(v => v.outcome === 'block');
        if (!hasBlock) return true;
        return combineVerdicts(verdicts).type === 'policy_block';
      },
    ));
  });

  it('if no block but any escalate, result is policy_escalate', () => {
    fc.assert(fc.property(
      fc.array(verdictArb, { minLength: 1 }),
      (verdicts) => {
        const hasBlock = verdicts.some(v => v.outcome === 'block');
        const hasEscalate = verdicts.some(v => v.outcome === 'escalate');
        if (hasBlock || !hasEscalate) return true;
        return combineVerdicts(verdicts).type === 'policy_escalate';
      },
    ));
  });

  it('result is never policy_allow when any verdict is block or escalate', () => {
    fc.assert(fc.property(
      fc.array(verdictArb, { minLength: 1 }),
      (verdicts) => {
        const hasBlockOrEscalate = verdicts.some(v => v.outcome !== 'allow');
        if (!hasBlockOrEscalate) return true;
        return combineVerdicts(verdicts).type !== 'policy_allow';
      },
    ));
  });

  it('advisory-only escalate cannot turn into policy_allow when deterministic block present', () => {
    fc.assert(fc.property(
      fc.array(verdictArb.filter(v => v.outcome === 'block'), { minLength: 1 }),
      fc.array(fc.constant({ rule: 'advisorySignal', outcome: 'escalate' as const, reason: ReasonCode.ESCALATED_ADVISORY_SIGNAL })),
      (blocks, advisoryEscalates) => {
        const verdicts = [...blocks, ...advisoryEscalates];
        return combineVerdicts(verdicts).type === 'policy_block';
      },
    ));
  });
});

// ---------------------------------------------------------------------------
// ToolCatalog — duplicate name + immutability
// ---------------------------------------------------------------------------
describe('ToolCatalog — duplicate and immutability', () => {
  const UNIQUE = '_immut_test_tool';
  let immutCatalog: ToolCatalog;

  beforeAll(() => {
    immutCatalog = new ToolCatalog();
    immutCatalog.register(UNIQUE, {
      actionClass: 'read', riskTier: 1,
      schema: { type: 'object', additionalProperties: false, maxProperties: 1, properties: { x: { type: 'number' } } },
      resourceAllowlist: ['a', 'b'],
    });
  });

  afterAll(() => { immutCatalog.clear(); });

  it('duplicate registration throws', () => {
    expect(() => immutCatalog.register(UNIQUE, {
      actionClass: 'read', riskTier: 1,
      schema: { type: 'object', additionalProperties: false, maxProperties: 0 },
    })).toThrow(/already registered/);
  });

  it('mutating original allowlist after registration has no effect on stored definition', () => {
    const original: string[] = ['a', 'b'];
    const localCatalog = new ToolCatalog();
    localCatalog.register('_immut_allowlist', {
      actionClass: 'read', riskTier: 1,
      schema: { type: 'object', additionalProperties: false, maxProperties: 0 },
      resourceAllowlist: original,
    });
    original.push('injected');
    const stored = localCatalog.lookup('_immut_allowlist');
    expect(stored?.resourceAllowlist).not.toContain('injected');
    localCatalog.clear();
  });
});

// ---------------------------------------------------------------------------
// resourceAllowlistRule against the shipped catalogs
// ---------------------------------------------------------------------------
describe('resourceAllowlistRule — shipped catalogs', () => {
  const CONFIG_DIR = join(__dirname, '..', 'config');
  const CALLS: Array<[string, Record<string, unknown>]> = [
    ['get_issue',           { owner: 'octocat', repo: 'hello-world', number: 1 }],
    ['create_pull_request', { owner: 'octocat', repo: 'hello-world', title: 't', head: 'h', base: 'main' }],
    ['close_issue',         { owner: 'octocat', repo: 'hello-world', number: 1 }],
  ];

  it('config/tools.json: get_issue has no resourceAllowlist key (missing, not empty)', () => {
    const def = loadCatalog(join(CONFIG_DIR, 'tools.json')).catalog.lookup('get_issue');
    expect(def?.resourceKey).toBeDefined();
    expect(def?.resourceAllowlist).toBeUndefined();
  });

  it.each(CALLS)('config/tools.json: %s with no allowlist entries → block BLOCKED_RESOURCE_NOT_ALLOWED', (tool, payload) => {
    const { catalog: shipped } = loadCatalog(join(CONFIG_DIR, 'tools.json'));
    const v = resourceAllowlistRule(tool, payload, shipped);
    expect(v.outcome).toBe('block');
    expect(v.reason).toBe(ReasonCode.BLOCKED_RESOURCE_NOT_ALLOWED);
  });

  it.each(CALLS)('config/tools.demo.json: %s on demo-org/demo-repo → allow', (tool, payload) => {
    const { catalog: demo } = loadCatalog(join(CONFIG_DIR, 'tools.demo.json'));
    expect(resourceAllowlistRule(tool, { ...payload, owner: 'demo-org', repo: 'demo-repo' }, demo).outcome).toBe('allow');
  });
});
