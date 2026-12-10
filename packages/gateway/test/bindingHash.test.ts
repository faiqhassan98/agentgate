import { bindingHash, canonicalize, hashCanonical } from '../src/audit/canonical';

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
    const payloadOnly = hashCanonical(canonicalize({ n: 1 }));
    const binding = bindingHash('tool', 'v1', { n: 1 });
    expect(payloadOnly).not.toBe(binding);
  });
});

describe('bindingHash known-answer vectors', () => {
  it('pins bindingHash("create_pull_request","abc",{a:1,b:[1,2]}) to a fixed hex vector', () => {
    expect(bindingHash('create_pull_request', 'abc', { a: 1, b: [1, 2] }))
      .toBe('8ace387d81d218d8f494227cd554b22abd301eb1a31c13b39dafd98cfba0324e');
  });

  it('pins bindingHash("t",null,{}) to a fixed hex vector', () => {
    expect(bindingHash('t', null, {}))
      .toBe('6bd6b8628874fca3487593bc6e16168c37dd5bf1b217d0829345e2c6d49be22b');
  });

  it('canonical envelope is exactly {"catalog_version":...,"payload":...,"tool_name":...,"v":1}', () => {
    const envelope = canonicalize({ v: 1, catalog_version: 'abc', payload: { a: 1, b: [1, 2] }, tool_name: 'create_pull_request' });
    expect(envelope).toBe('{"catalog_version":"abc","payload":{"a":1,"b":[1,2]},"tool_name":"create_pull_request","v":1}');

    const envelopeNull = canonicalize({ v: 1, catalog_version: null, payload: {}, tool_name: 't' });
    expect(envelopeNull).toBe('{"catalog_version":null,"payload":{},"tool_name":"t","v":1}');
  });

  it('removing v:1 from the envelope produces a different hash', () => {
    const withoutV = hashCanonical(canonicalize({ catalog_version: 'abc', payload: { a: 1, b: [1, 2] }, tool_name: 'create_pull_request' }));
    expect(withoutV).not.toBe('8ace387d81d218d8f494227cd554b22abd301eb1a31c13b39dafd98cfba0324e');
  });
});
