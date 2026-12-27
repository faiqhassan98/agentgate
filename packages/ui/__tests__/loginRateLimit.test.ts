import { checkLoginRateLimit, recordLoginFailure, clearLoginBucket, extractIp, trustProxyHops, SHARED_LOGIN_BUCKET } from '@/lib/loginBucket';

const TEST_IP = '192.0.2.1';

beforeEach(() => {
  clearLoginBucket(TEST_IP);
});

describe('extractIp', () => {
  const xff = (value: string | null) => ({ get: (n: string) => (n === 'x-forwarded-for' ? value : null) });
  const saved = process.env.UI_TRUST_PROXY_HOPS;
  afterEach(() => {
    if (saved === undefined) delete process.env.UI_TRUST_PROXY_HOPS; else process.env.UI_TRUST_PROXY_HOPS = saved;
  });

  it('ignores X-Forwarded-For by default: every client shares one bucket', () => {
    delete process.env.UI_TRUST_PROXY_HOPS;
    expect(extractIp(xff('1.2.3.4'))).toBe(SHARED_LOGIN_BUCKET);
    expect(extractIp(xff('5.6.7.8, 9.9.9.9'))).toBe(SHARED_LOGIN_BUCKET);
    expect(extractIp(xff(null))).toBe(SHARED_LOGIN_BUCKET);
    process.env.UI_TRUST_PROXY_HOPS = '0';
    expect(extractIp(xff('1.2.3.4'))).toBe(SHARED_LOGIN_BUCKET);
  });

  it('a client rotating X-Forwarded-For still hits the same lockout', () => {
    delete process.env.UI_TRUST_PROXY_HOPS;
    for (let i = 0; i < 10; i++) recordLoginFailure(extractIp(xff(`203.0.113.${i}`)));
    expect(checkLoginRateLimit(extractIp(xff('203.0.113.99'))).limited).toBe(true);
    clearLoginBucket(SHARED_LOGIN_BUCKET);
  });

  it('with UI_TRUST_PROXY_HOPS=n, takes the address n places from the right', () => {
    process.env.UI_TRUST_PROXY_HOPS = '1';
    // The trusted proxy appends the address it saw; anything to its left is the client's own claim.
    expect(extractIp(xff('6.6.6.6, 198.51.100.7'))).toBe('198.51.100.7');
    expect(extractIp(xff(' 198.51.100.7 '))).toBe('198.51.100.7');
    process.env.UI_TRUST_PROXY_HOPS = '2';
    expect(extractIp(xff('6.6.6.6, 198.51.100.7, 10.0.0.2'))).toBe('198.51.100.7');
  });

  it('falls back to the shared bucket when the header is missing, too short or has an empty entry there', () => {
    process.env.UI_TRUST_PROXY_HOPS = '2';
    expect(extractIp(xff(null))).toBe(SHARED_LOGIN_BUCKET);
    expect(extractIp(xff('198.51.100.7'))).toBe(SHARED_LOGIN_BUCKET);
    expect(extractIp(xff(' , 10.0.0.2'))).toBe(SHARED_LOGIN_BUCKET);
  });

  it.each(['-1', '1.5', 'abc', '', '99'])('treats an invalid UI_TRUST_PROXY_HOPS (%j) as 0', (v) => {
    process.env.UI_TRUST_PROXY_HOPS = v;
    expect(trustProxyHops()).toBe(0);
    expect(extractIp(xff('6.6.6.6, 198.51.100.7'))).toBe(SHARED_LOGIN_BUCKET);
  });
});

describe('login rate limiting', () => {
  it('allows first N failures before locking out', () => {
    for (let i = 0; i < 10; i++) {
      expect(checkLoginRateLimit(TEST_IP).limited).toBe(false);
      recordLoginFailure(TEST_IP);
    }
  });

  it('blocks after 10 failures within the window', () => {
    for (let i = 0; i < 10; i++) {
      recordLoginFailure(TEST_IP);
    }
    const result = checkLoginRateLimit(TEST_IP);
    expect(result.limited).toBe(true);
    expect(result.retryAfterSec).toBeGreaterThan(0);
  });

  it('clearLoginBucket resets the lockout', () => {
    for (let i = 0; i < 10; i++) {
      recordLoginFailure(TEST_IP);
    }
    expect(checkLoginRateLimit(TEST_IP).limited).toBe(true);
    clearLoginBucket(TEST_IP);
    expect(checkLoginRateLimit(TEST_IP).limited).toBe(false);
  });

  it('different IPs have independent buckets', () => {
    const OTHER_IP = '10.0.0.1';
    clearLoginBucket(OTHER_IP);
    for (let i = 0; i < 10; i++) {
      recordLoginFailure(TEST_IP);
    }
    expect(checkLoginRateLimit(TEST_IP).limited).toBe(true);
    expect(checkLoginRateLimit(OTHER_IP).limited).toBe(false);
    clearLoginBucket(OTHER_IP);
  });
});
