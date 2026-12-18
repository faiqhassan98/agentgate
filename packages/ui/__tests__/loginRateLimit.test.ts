import { checkLoginRateLimit, recordLoginFailure, clearLoginBucket, extractIp } from '@/lib/loginBucket';

const TEST_IP = '192.0.2.1';

beforeEach(() => {
  clearLoginBucket(TEST_IP);
});

describe('extractIp', () => {
  it('returns first value from x-forwarded-for', () => {
    const headers = { get: (n: string) => n === 'x-forwarded-for' ? '1.2.3.4, 5.6.7.8' : null };
    expect(extractIp(headers)).toBe('1.2.3.4');
  });

  it('falls back to 0.0.0.0 when no header', () => {
    const headers = { get: () => null };
    expect(extractIp(headers)).toBe('0.0.0.0');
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
