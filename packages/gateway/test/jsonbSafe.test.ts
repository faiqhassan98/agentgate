import { assertJsonbSafe, JsonbUnsafeError } from '../src/audit/jsonbSafe';

describe('assertJsonbSafe', () => {
  // --- safe primitives ---
  it('accepts plain string', () => { expect(() => assertJsonbSafe('hello')).not.toThrow(); });
  it('accepts empty string', () => { expect(() => assertJsonbSafe('')).not.toThrow(); });
  it('accepts number', () => { expect(() => assertJsonbSafe(42)).not.toThrow(); });
  it('accepts boolean', () => { expect(() => assertJsonbSafe(true)).not.toThrow(); });
  it('accepts null', () => { expect(() => assertJsonbSafe(null)).not.toThrow(); });
  it('accepts undefined', () => { expect(() => assertJsonbSafe(undefined)).not.toThrow(); });
  it('accepts array of mixed primitives', () => { expect(() => assertJsonbSafe([1, 'a', null, true])).not.toThrow(); });
  it('accepts plain object', () => { expect(() => assertJsonbSafe({ a: 1, b: 'x' })).not.toThrow(); });
  it('accepts astral emoji U+1F600 (valid surrogate pair)', () => {
    expect(() => assertJsonbSafe('😀')).not.toThrow();
  });
  it('accepts emoji in object key', () => {
    expect(() => assertJsonbSafe({ '😀': 'smile' })).not.toThrow();
  });

  // --- NUL byte ---
  it('throws JsonbUnsafeError on NUL in string value', () => {
    expect(() => assertJsonbSafe('bad\u0000val')).toThrow(JsonbUnsafeError);
  });
  it('throws JsonbUnsafeError on NUL in object key', () => {
    expect(() => assertJsonbSafe({ ['bad\u0000key']: 1 })).toThrow(JsonbUnsafeError);
  });
  it('throws JsonbUnsafeError on NUL inside nested value', () => {
    expect(() => assertJsonbSafe({ outer: { inner: 'x\u0000y' } })).toThrow(JsonbUnsafeError);
  });

  // --- lone surrogates ---
  it('throws JsonbUnsafeError on lone high surrogate in string value', () => {
    expect(() => assertJsonbSafe('\uD800')).toThrow(JsonbUnsafeError);
  });
  it('throws JsonbUnsafeError on lone low surrogate in string value', () => {
    expect(() => assertJsonbSafe('\uDC00')).toThrow(JsonbUnsafeError);
  });
  it('throws JsonbUnsafeError on lone surrogate in object key', () => {
    expect(() => assertJsonbSafe({ ['\uD800']: 'value' })).toThrow(JsonbUnsafeError);
  });
  it('throws JsonbUnsafeError on lone surrogate inside array element', () => {
    expect(() => assertJsonbSafe(['\uD800'])).toThrow(JsonbUnsafeError);
  });

  // --- depth ---
  it('accepts object nested exactly at MAX_DEPTH (20)', () => {
    let obj: unknown = { leaf: 'x' };
    for (let i = 0; i < 19; i++) obj = { nested: obj };
    expect(() => assertJsonbSafe(obj)).not.toThrow();
  });
  it('throws JsonbUnsafeError on object nested 25 deep (exceeds MAX_DEPTH=20)', () => {
    let obj: unknown = { leaf: 'x' };
    for (let i = 0; i < 25; i++) obj = { nested: obj };
    expect(() => assertJsonbSafe(obj)).toThrow(JsonbUnsafeError);
  });

  // --- cycles ---
  it('throws JsonbUnsafeError on cyclic object (must not hang)', () => {
    const a: Record<string, unknown> = {};
    a.self = a;
    expect(() => assertJsonbSafe(a)).toThrow(JsonbUnsafeError);
  });
  it('throws JsonbUnsafeError on indirect cycle', () => {
    const a: Record<string, unknown> = {};
    const b: Record<string, unknown> = { back: a };
    a.fwd = b;
    expect(() => assertJsonbSafe(a)).toThrow(JsonbUnsafeError);
  });
});
