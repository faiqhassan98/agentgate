import { bindingHash } from '../src/audit/canonical';

describe('bindingHash', () => {
  it('same inputs produce the same hash', () => {
    expect(bindingHash('close_issue', 'v1.0', { n: 1 }))
      .toBe(bindingHash('close_issue', 'v1.0', { n: 1 }));
  });

  it('different tool_name produces different hash (same payload + catalogVersion)', () => {
    expect(bindingHash('close_issue', 'v1.0', { n: 1 }))
      .not.toBe(bindingHash('open_issue', 'v1.0', { n: 1 }));
  });

  it('different catalog_version produces different hash (same payload + toolName)', () => {
    expect(bindingHash('close_issue', 'v1.0', { n: 1 }))
      .not.toBe(bindingHash('close_issue', 'v2.0', { n: 1 }));
  });

  it('null vs non-null catalogVersion produces different hash', () => {
    expect(bindingHash('close_issue', null, { n: 1 }))
      .not.toBe(bindingHash('close_issue', 'v1.0', { n: 1 }));
  });

  it('different payload produces different hash (same toolName + catalogVersion)', () => {
    expect(bindingHash('close_issue', 'v1.0', { n: 1 }))
      .not.toBe(bindingHash('close_issue', 'v1.0', { n: 2 }));
  });

  it('key order is irrelevant — hash is over canonical JSON (sorted keys)', () => {
    const h1 = bindingHash('t', 'v1', { b: 2, a: 1 });
    const h2 = bindingHash('t', 'v1', { a: 1, b: 2 });
    expect(h1).toBe(h2);
  });

  it('returns a 64-char hex string', () => {
    const h = bindingHash('tool', null, {});
    expect(h).toMatch(/^[0-9a-f]{64}$/);
  });

  it('null catalogVersion is treated same as empty string in AAD (v:1 envelope uses actual null)', () => {
    // In the envelope, catalog_version:null is distinct from catalog_version:"" in canonical JSON
    expect(bindingHash('t', null, {})).not.toBe(bindingHash('t', '', {}));
  });

  it('payload-only sha256 differs from binding hash', () => {
    const { hashCanonical, canonicalize } = require('../src/audit/canonical');
    const payloadOnly = hashCanonical(canonicalize({ n: 1 }));
    const binding = bindingHash('tool', 'v1', { n: 1 });
    expect(payloadOnly).not.toBe(binding);
  });
});
