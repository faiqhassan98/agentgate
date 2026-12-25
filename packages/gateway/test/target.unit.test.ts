import fc from 'fast-check';
import { resolveTarget } from '../src/tools/target';
import { redactPayload } from '../src/audit/redact';
import type { ToolDef } from '../src/tools/registry';

const KEY = 'test-redaction-key-is-32-chars!!';

const schema = {
  type: 'object',
  additionalProperties: false,
  properties: {
    owner: { type: 'string' }, repo: { type: 'string' }, title: { type: 'string' }, number: { type: 'number' },
  },
};

const github: ToolDef = {
  actionClass: 'write', riskTier: 2, schema,
  resourceKey: '{owner}/{repo}',
  auditPlainFields: ['owner', 'repo'],
};

describe('resolveTarget', () => {
  it('fills resourceKey from plain fields of the redacted payload', () => {
    const redacted = redactPayload({ owner: 'acme', repo: 'widgets', title: 'secret' }, github, KEY);
    expect(resolveTarget(github, redacted)).toBe('acme/widgets');
  });

  it('keeps literal text around placeholders', () => {
    const def: ToolDef = { ...github, resourceKey: 'gh:{owner}/{repo}#' };
    expect(resolveTarget(def, { owner: 'acme', repo: 'widgets' })).toBe('gh:acme/widgets#');
  });

  it('uses resourceField when there is no resourceKey', () => {
    const def: ToolDef = { actionClass: 'write', riskTier: 2, schema, resourceField: 'repo', auditPlainFields: ['repo'] };
    expect(resolveTarget(def, { repo: 'widgets' })).toBe('widgets');
  });

  it('null when a placeholder field is not in auditPlainFields, even if the value is plain', () => {
    // The redactor treats resourceKey placeholders as plain on its own; the list
    // only shows fields the catalog lists explicitly.
    const def: ToolDef = { ...github, auditPlainFields: ['owner'] };
    const redacted = redactPayload({ owner: 'acme', repo: 'widgets' }, def, KEY);
    expect((redacted as Record<string, unknown>)['repo']).toBe('widgets');
    expect(resolveTarget(def, redacted)).toBeNull();
  });

  it('null when the redactor tokenized the value (PII hit)', () => {
    const redacted = redactPayload({ owner: 'jane.doe@example.com', repo: 'widgets' }, github, KEY);
    expect((redacted as Record<string, string>)['owner']).toMatch(/^hmac:/);
    expect(resolveTarget(github, redacted)).toBeNull();
  });

  it.each([
    ['missing field', { owner: 'acme' }],
    ['non-string value', { owner: 'acme', repo: 7 }],
    ['null payload', null],
    ['array payload', ['acme', 'widgets']],
    ['string payload', 'acme/widgets'],
  ])('null for %s', (_label, payload) => {
    expect(resolveTarget(github, payload)).toBeNull();
  });

  it('null for an unknown tool or a tool without a resource definition', () => {
    expect(resolveTarget(null, { owner: 'acme', repo: 'widgets' })).toBeNull();
    const def: ToolDef = { actionClass: 'read', riskTier: 1, schema, auditPlainFields: ['owner'] };
    expect(resolveTarget(def, { owner: 'acme' })).toBeNull();
  });

  it('never returns a tokenized value, whatever the payload', () => {
    fc.assert(fc.property(
      fc.record({ owner: fc.string(), repo: fc.string(), title: fc.string() }),
      (payload) => {
        const target = resolveTarget(github, redactPayload(payload, github, KEY));
        expect(target === null || !target.includes('hmac:')).toBe(true);
        if (target !== null) expect(target).toBe(`${payload.owner}/${payload.repo}`);
      },
    ));
  });
});
