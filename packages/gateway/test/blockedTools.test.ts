import fc from 'fast-check';
import { logs, clearLogs } from './helpers/logCapture';
jest.mock('../src/logger', () => ({
  ...jest.requireActual('../src/logger'),
  logger: jest.requireActual('./helpers/logCapture').captureLogger,
}));
import * as registry from '../src/tools/registry';
import { ToolCatalog, blocksEveryCall, type ToolDef } from '../src/tools/registry';
import { resourceAllowlistRule } from '../src/policy/rules/resourceAllowlist';

// One shared function decides "every call is blocked": the policy rule, the boot warning
// and the approver catalog flag all use it, so they can't drift apart.

const SCHEMA = {
  type: 'object', additionalProperties: false, maxProperties: 2,
  properties: { owner: { type: 'string', maxLength: 64 }, repo: { type: 'string', maxLength: 64 } },
};

function def(extra: Partial<ToolDef>): ToolDef {
  return { actionClass: 'read', riskTier: 1, schema: SCHEMA, ...extra };
}

describe('blocksEveryCall', () => {
  it.each<[string, Partial<ToolDef>, boolean]>([
    ['resourceKey, empty allowlist',     { resourceKey: '{owner}/{repo}', resourceAllowlist: [] }, true],
    ['resourceKey, missing allowlist',   { resourceKey: '{owner}/{repo}' }, true],
    ['resourceKey, filled allowlist',    { resourceKey: '{owner}/{repo}', resourceAllowlist: ['a/b'] }, false],
    ['resourceField, empty allowlist',   { resourceField: 'owner', resourceAllowlist: [] }, true],
    ['resourceField, missing allowlist', { resourceField: 'owner' }, true],
    ['resourceField, filled allowlist',  { resourceField: 'owner', resourceAllowlist: ['a'] }, false],
    ['no resourceKey/Field, no allowlist',    {}, false],
    ['no resourceKey/Field, empty allowlist', { resourceAllowlist: [] }, false],
  ])('%s → %s', (_label, extra, expected) => {
    expect(blocksEveryCall(def(extra))).toBe(expected);
  });

  // Independent oracle for the rule, used below. Payload fields are always strings here.
  function expectedOutcome(d: ToolDef, payload: { owner: string; repo: string }): 'allow' | 'block' {
    if (d.resourceKey === undefined && d.resourceField === undefined) return 'allow';
    const list = d.resourceAllowlist;
    if (!list || list.length === 0) return 'block';
    const resolved = d.resourceKey !== undefined
      // One pass, like the rule, so a value that looks like a placeholder is never re-read.
      // Bounded alternation on the trusted test template, not on user input.
      ? d.resourceKey.replace(/\{(owner|repo)\}/g, (_m, f: 'owner' | 'repo') => payload[f])
      : payload[d.resourceField as 'owner'];
    return list.includes(resolved) ? 'allow' : 'block';
  }

  /** A payload that resolves to `entry` for this tool, or null if none can. */
  function payloadFor(d: ToolDef, entry: string): { owner: string; repo: string } | null {
    if (d.resourceKey === '{owner}/{repo}') {
      const i = entry.indexOf('/');
      return i < 0 ? null : { owner: entry.slice(0, i), repo: entry.slice(i + 1) };
    }
    if (d.resourceKey === '{owner}' || (d.resourceKey === undefined && d.resourceField === 'owner')) return { owner: entry, repo: 'x' };
    if (d.resourceKey === 'fixed') return entry === 'fixed' ? { owner: 'x', repo: 'x' } : null;
    return null;
  }

  it('the rule matches an independent oracle for every tool shape and payload; flagged tools block every payload; '
    + 'unflagged checked tools allow each reachable list entry', () => {
    // Mix fixed values with random ones so payloads sometimes match a list entry.
    const value = fc.oneof(fc.constantFrom('a', 'b', 'fixed', ''), fc.string({ maxLength: 8 }));
    const defArb = fc.record({
      resourceKey:       fc.option(fc.constantFrom('{owner}/{repo}', '{owner}', 'fixed'), { nil: undefined }),
      resourceField:     fc.option(fc.constant('owner'), { nil: undefined }),
      resourceAllowlist: fc.option(fc.array(fc.constantFrom('a', 'a/b', 'fixed'), { maxLength: 3 }), { nil: undefined }),
    });
    fc.assert(fc.property(defArb, fc.record({ owner: value, repo: value }), (extra, payload) => {
      const clean = Object.fromEntries(Object.entries(extra).filter(([, v]) => v !== undefined)) as Partial<ToolDef>;
      const d = def(clean);
      const c = new ToolCatalog();
      c.register('t', d);
      const verdict = resourceAllowlistRule('t', payload, c);

      expect(verdict.outcome).toBe(expectedOutcome(d, payload));
      if (verdict.outcome === 'block') expect(verdict.reason).toBe('BLOCKED_RESOURCE_NOT_ALLOWED');
      if (blocksEveryCall(d)) expect(verdict.outcome).toBe('block');

      const hasCheck = d.resourceKey !== undefined || d.resourceField !== undefined;
      if (hasCheck && !blocksEveryCall(d)) {
        // Covers resourceKey with a filled list too: every entry some payload can reach is allowed.
        for (const entry of d.resourceAllowlist ?? []) {
          const p = payloadFor(d, entry);
          if (p) expect(resourceAllowlistRule('t', p, c).outcome).toBe('allow');
        }
      }
    }));
  });

  it('fails closed on its own: a checked tool with a missing or empty list blocks even if blocksEveryCall says false', () => {
    // Simulate blocksEveryCall drifting (always false): the rule must still never allow.
    const spy = jest.spyOn(registry, 'blocksEveryCall').mockReturnValue(false);
    try {
      for (const extra of [{ resourceKey: '{owner}' }, { resourceKey: '{owner}', resourceAllowlist: [] },
        { resourceField: 'owner' }, { resourceField: 'owner', resourceAllowlist: [] }] as Partial<ToolDef>[]) {
        const c = new ToolCatalog();
        c.register('t', def(extra));
        expect(resourceAllowlistRule('t', { owner: 'a', repo: 'b' }, c))
          .toEqual({ rule: 'resourceAllowlist', outcome: 'block', reason: 'BLOCKED_RESOURCE_NOT_ALLOWED' });
      }
      expect(spy).toHaveBeenCalledTimes(0); // the rule's own check blocked first
      // The spy does reach the rule (so the line above means something): forced true, it only adds a block.
      spy.mockReturnValue(true);
      const filled = new ToolCatalog();
      filled.register('t', def({ resourceField: 'owner', resourceAllowlist: ['a'] }));
      expect(resourceAllowlistRule('t', { owner: 'a', repo: 'b' }, filled).outcome).toBe('block');
      expect(spy).toHaveBeenCalledTimes(1);
      spy.mockReturnValue(false);
      expect(resourceAllowlistRule('t', { owner: 'a', repo: 'b' }, filled).outcome).toBe('allow');
      // A tool with neither key nor field is still allowed without a list.
      const c = new ToolCatalog();
      c.register('plain', def({}));
      expect(resourceAllowlistRule('plain', {}, c).outcome).toBe('allow');
    } finally {
      spy.mockRestore();
    }
  });

  it('not detected: a filled list that can never match is not flagged, yet blocks every call', () => {
    // Documented limit of blocksEveryCall: "a" can never equal "<owner>/<repo>".
    const d = def({ resourceKey: '{owner}/{repo}', resourceAllowlist: ['a'] });
    const c = new ToolCatalog();
    c.register('t', d);
    expect(blocksEveryCall(d)).toBe(false);
    fc.assert(fc.property(fc.string({ maxLength: 8 }), fc.string({ maxLength: 8 }), (owner, repo) => {
      expect(resourceAllowlistRule('t', { owner, repo }, c).outcome).toBe('block');
    }));
  });

  it('the boot warning lists exactly the flagged tools', () => {
    const c = new ToolCatalog();
    const cases: Record<string, Partial<ToolDef>> = {
      empty:   { resourceKey: '{owner}/{repo}', resourceAllowlist: [] },
      missing: { resourceField: 'owner' },
      filled:  { resourceField: 'owner', resourceAllowlist: ['a'] },
      none:    {},
    };
    for (const [name, extra] of Object.entries(cases)) c.register(name, def(extra));
    clearLogs();
    c.warnIfMissingAllowlist();
    expect(logs()).toHaveLength(1);
    const parsed = logs()[0] as { level: number; tools: string[] };
    expect(parsed.level).toBe(40);
    expect(parsed.tools).toEqual(c.listAll().filter(t => blocksEveryCall(t.def)).map(t => t.name));
    expect(parsed.tools).toEqual(['empty', 'missing']);
  });
});
