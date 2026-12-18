import { checkSessionConfig } from '@/lib/session';

// process.env.NODE_ENV is typed as read-only by @types/node; cast through the env object to mutate it in tests.
const env = process.env as Record<string, string | undefined>;

describe('checkSessionConfig', () => {
  const originalNodeEnv = env.NODE_ENV;
  const originalPw = env.SESSION_PASSWORD;

  afterEach(() => {
    env.NODE_ENV = originalNodeEnv;
    if (originalPw === undefined) {
      delete env.SESSION_PASSWORD;
    } else {
      env.SESSION_PASSWORD = originalPw;
    }
  });

  it('is silent when NODE_ENV is test', () => {
    env.NODE_ENV = 'test';
    delete env.SESSION_PASSWORD;
    expect(() => checkSessionConfig()).not.toThrow();
  });

  it('is silent when NODE_ENV is development', () => {
    env.NODE_ENV = 'development';
    delete env.SESSION_PASSWORD;
    expect(() => checkSessionConfig()).not.toThrow();
  });

  it('is silent when NODE_ENV is unset', () => {
    delete env.NODE_ENV;
    delete env.SESSION_PASSWORD;
    expect(() => checkSessionConfig()).not.toThrow();
  });

  it('throws in production when SESSION_PASSWORD is unset', () => {
    env.NODE_ENV = 'production';
    delete env.SESSION_PASSWORD;
    expect(() => checkSessionConfig()).toThrow(/SESSION_PASSWORD/);
  });

  it('throws in production when SESSION_PASSWORD is too short', () => {
    env.NODE_ENV = 'production';
    env.SESSION_PASSWORD = 'short';
    expect(() => checkSessionConfig()).toThrow(/SESSION_PASSWORD/);
  });

  it('throws in production when SESSION_PASSWORD is exactly 31 chars (below minimum)', () => {
    env.NODE_ENV = 'production';
    env.SESSION_PASSWORD = 'a'.repeat(31);
    expect(() => checkSessionConfig()).toThrow(/SESSION_PASSWORD/);
  });

  it('throws in production when SESSION_PASSWORD equals the dev fallback literal', () => {
    env.NODE_ENV = 'production';
    env.SESSION_PASSWORD = 'dev-only-password-change-in-production';
    expect(() => checkSessionConfig()).toThrow(/SESSION_PASSWORD/);
  });

  it('does not throw in production when SESSION_PASSWORD is at least 32 chars and not the fallback', () => {
    env.NODE_ENV = 'production';
    env.SESSION_PASSWORD = 'a'.repeat(32);
    expect(() => checkSessionConfig()).not.toThrow();
  });
});
