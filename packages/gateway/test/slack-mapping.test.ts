import { parseApproverMap, resolveApprover } from '../src/connectors/slack/mapping';

describe('parseApproverMap', () => {
  it('parses a single entry', () => {
    const map = parseApproverMap('U12345:approver-001');
    expect(map.get('U12345')).toBe('approver-001');
    expect(map.size).toBe(1);
  });

  it('parses multiple entries', () => {
    const map = parseApproverMap('U12345:approver-001,U67890:approver-002');
    expect(map.get('U12345')).toBe('approver-001');
    expect(map.get('U67890')).toBe('approver-002');
    expect(map.size).toBe(2);
  });

  it('returns an empty map for an empty string', () => {
    expect(parseApproverMap('').size).toBe(0);
  });

  it('throws on a malformed entry with no colon', () => {
    expect(() => parseApproverMap('U12345approver-001')).toThrow(
      'SLACK_APPROVER_MAP: malformed entry (expected slackUserId:identityId)',
    );
    expect(() => parseApproverMap('U12345approver-001')).not.toThrow(/U12345/);
    try { parseApproverMap('ok:approver-1,U12345approver-001'); } catch (e) {
      expect((e as { details?: unknown }).details).toEqual({ entry: 2 });
    }
  });

  it('throws on an entry with an empty slack user ID', () => {
    expect(() => parseApproverMap(':approver-001')).toThrow('SLACK_APPROVER_MAP: empty slackUserId');
  });

  it('throws on an entry with an empty identity ID', () => {
    expect(() => parseApproverMap('U12345:')).toThrow('SLACK_APPROVER_MAP: empty slackUserId or identityId');
  });

  it('trims whitespace around the colon', () => {
    const map = parseApproverMap('U12345 : approver-001');
    expect(map.get('U12345')).toBe('approver-001');
  });

  it('allows identity IDs with colons (uses first colon as delimiter)', () => {
    // identityId portion is everything after the first colon
    const map = parseApproverMap('U12345:ns:approver-001');
    expect(map.get('U12345')).toBe('ns:approver-001');
  });
});

describe('resolveApprover', () => {
  const map = new Map([['U12345', 'approver-001']]);

  it('returns the identity ID for a known Slack user', () => {
    expect(resolveApprover(map, 'U12345')).toBe('approver-001');
  });

  it('returns undefined for an unknown Slack user', () => {
    expect(resolveApprover(map, 'UUNKNOWN')).toBeUndefined();
  });
});
