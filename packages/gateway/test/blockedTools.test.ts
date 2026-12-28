import fc from 'fast-check';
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

  it('matches the policy rule: flagged tools block every payload, unflagged ones allow some payload', () => {
    const value = fc.string({ maxLength: 8 });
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
      if (blocksEveryCall(d)) {
        expect(verdict.outcome).toBe('block');
      } else {
        // Not flagged: the first allowlist entry (or any payload, with no check) gets through.
        const first = d.resourceAllowlist?.[0];
        const hasCheck = d.resourceKey !== undefined || d.resourceField !== undefined;
        if (!hasCheck) {
          expect(verdict.outcome).toBe('allow');
        } else if (first !== undefined && d.resourceKey === undefined) {
          expect(resourceAllowlistRule('t', { owner: first }, c).outcome).toBe('allow');
        }
      }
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
    const warnSpy = jest.spyOn(console, 'warn').mockImplementation(() => {});
    try {
      c.warnIfMissingAllowlist();
      const parsed = JSON.parse(warnSpy.mock.calls[0]?.[0] as string) as { tools: string[] };
      expect(parsed.tools).toEqual(c.listAll().filter(t => blocksEveryCall(t.def)).map(t => t.name));
      expect(parsed.tools).toEqual(['empty', 'missing']);
    } finally {
      warnSpy.mockRestore();
    }
  });
});
