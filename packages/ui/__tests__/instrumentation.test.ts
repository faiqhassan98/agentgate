import { vi } from 'vitest';

// The real guard rewrites console and stdout/stderr; here only whether it is installed matters.
const consoleGuard = vi.hoisted(() => ({ installServerConsole: vi.fn() }));
vi.mock('../lib/serverConsole', () => consoleGuard);

// process.env.NODE_ENV is typed read-only by @types/node; cast through the env object to mutate it.
const env = process.env as Record<string, string | undefined>;

describe('instrumentation register()', () => {
  const originalNodeEnv = env.NODE_ENV;
  const originalRuntime = env.NEXT_RUNTIME;
  const originalPw = env.SESSION_PASSWORD;
  const originalAppUrl = env.APP_URL;
  const originalLegacyAppUrl = env.NEXT_PUBLIC_APP_URL;

  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  let exitSpy: any;
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  let stderrSpy: any;

  beforeEach(() => {
    // Spy on process.exit so it throws instead of killing Vitest
    exitSpy = vi.spyOn(process, 'exit').mockImplementation((_code: unknown) => {
      throw new Error(`process.exit(${_code})`);
    });
    stderrSpy = vi.spyOn(process.stderr, 'write').mockImplementation(() => true);
    delete env.APP_URL;
    delete env.NEXT_PUBLIC_APP_URL;
  });

  afterEach(() => {
    exitSpy.mockRestore();
    stderrSpy.mockRestore();
    env.NODE_ENV = originalNodeEnv;
    env.NEXT_RUNTIME = originalRuntime;
    if (originalPw === undefined) {
      delete env.SESSION_PASSWORD;
    } else {
      env.SESSION_PASSWORD = originalPw;
    }
    for (const [k, v] of [['APP_URL', originalAppUrl], ['NEXT_PUBLIC_APP_URL', originalLegacyAppUrl]] as const) {
      if (v === undefined) delete env[k]; else env[k] = v;
    }
    vi.resetModules();
  });

  async function callRegister() {
    const { register } = await import('../instrumentation');
    return register();
  }

  it('is a no-op when NEXT_RUNTIME is not nodejs', async () => {
    env.NEXT_RUNTIME = 'edge';
    env.NODE_ENV = 'production';
    delete env.SESSION_PASSWORD;
    await callRegister();
    expect(exitSpy).not.toHaveBeenCalled();
  });

  it('is a no-op when NEXT_RUNTIME is unset', async () => {
    delete env.NEXT_RUNTIME;
    env.NODE_ENV = 'production';
    delete env.SESSION_PASSWORD;
    await callRegister();
    expect(exitSpy).not.toHaveBeenCalled();
  });

  it('is a no-op outside production even with nodejs runtime and no SESSION_PASSWORD', async () => {
    env.NEXT_RUNTIME = 'nodejs';
    env.NODE_ENV = 'development';
    delete env.SESSION_PASSWORD;
    await callRegister();
    expect(exitSpy).not.toHaveBeenCalled();
  });

  it('is a no-op in test env even with nodejs runtime and no SESSION_PASSWORD', async () => {
    env.NEXT_RUNTIME = 'nodejs';
    env.NODE_ENV = 'test';
    delete env.SESSION_PASSWORD;
    await callRegister();
    expect(exitSpy).not.toHaveBeenCalled();
  });

  it('calls process.exit(1) with SESSION_PASSWORD missing in production+nodejs', async () => {
    env.NEXT_RUNTIME = 'nodejs';
    env.NODE_ENV = 'production';
    delete env.SESSION_PASSWORD;
    await expect(callRegister()).rejects.toThrow('process.exit(1)');
    expect(stderrSpy).toHaveBeenCalledWith(expect.stringContaining('[agentgate] Fatal:'));
    expect(stderrSpy).toHaveBeenCalledWith(expect.stringContaining('SESSION_PASSWORD'));
  });

  it('calls process.exit(1) when SESSION_PASSWORD is too short', async () => {
    env.NEXT_RUNTIME = 'nodejs';
    env.NODE_ENV = 'production';
    env.SESSION_PASSWORD = 'short';
    await expect(callRegister()).rejects.toThrow('process.exit(1)');
    expect(stderrSpy).toHaveBeenCalledWith(expect.stringContaining('[agentgate] Fatal:'));
  });

  it('calls process.exit(1) when SESSION_PASSWORD is the dev fallback', async () => {
    env.NEXT_RUNTIME = 'nodejs';
    env.NODE_ENV = 'production';
    env.SESSION_PASSWORD = 'dev-only-password-change-in-production';
    await expect(callRegister()).rejects.toThrow('process.exit(1)');
    expect(stderrSpy).toHaveBeenCalledWith(expect.stringContaining('[agentgate] Fatal:'));
  });

  it('installs the server console guard in the nodejs runtime (production and development)', async () => {
    env.NEXT_RUNTIME = 'nodejs';
    env.SESSION_PASSWORD = 'a'.repeat(32);
    env.APP_URL = 'http://localhost:3001';
    consoleGuard.installServerConsole.mockClear();
    env.NODE_ENV = 'production';
    await callRegister();
    env.NODE_ENV = 'development';
    await callRegister();
    expect(consoleGuard.installServerConsole).toHaveBeenCalledTimes(2);
  });

  it('does not install the console guard in the edge runtime', async () => {
    env.NEXT_RUNTIME = 'edge';
    consoleGuard.installServerConsole.mockClear();
    await callRegister();
    expect(consoleGuard.installServerConsole).not.toHaveBeenCalled();
  });

  it('does not install the console guard when the config check fails', async () => {
    env.NEXT_RUNTIME = 'nodejs';
    env.NODE_ENV = 'production';
    delete env.SESSION_PASSWORD;
    consoleGuard.installServerConsole.mockClear();
    await expect(callRegister()).rejects.toThrow('process.exit(1)');
    expect(consoleGuard.installServerConsole).not.toHaveBeenCalled();
  });

  it('does not call process.exit when SESSION_PASSWORD is valid in production+nodejs', async () => {
    env.NEXT_RUNTIME = 'nodejs';
    env.NODE_ENV = 'production';
    env.SESSION_PASSWORD = 'a'.repeat(32);
    env.APP_URL = 'http://localhost:3001';
    await callRegister();
    expect(exitSpy).not.toHaveBeenCalled();
  });

  describe('APP_URL at startup (production+nodejs, valid SESSION_PASSWORD)', () => {
    beforeEach(() => {
      env.NEXT_RUNTIME = 'nodejs';
      env.NODE_ENV = 'production';
      env.SESSION_PASSWORD = 'a'.repeat(32);
    });

    it('exits with a clear message when neither APP_URL nor NEXT_PUBLIC_APP_URL is set', async () => {
      await expect(callRegister()).rejects.toThrow('process.exit(1)');
      expect(stderrSpy).toHaveBeenCalledWith(
        '[agentgate] Fatal: APP_URL is not set. Set it to the address you open the UI at, e.g. http://localhost:3001\n',
      );
    });

    it.each([
      ['a path', 'http://localhost:3001/ui'],
      ['a query', 'http://localhost:3001?x=1'],
      ['credentials', 'http://user:pw@localhost:3001'],
      ['a non-http scheme', 'ftp://localhost:3001'],
      ['not a URL', 'localhost:3001'],
    ])('exits when APP_URL has %s', async (_l, value) => {
      env.APP_URL = value;
      await expect(callRegister()).rejects.toThrow('process.exit(1)');
      expect(stderrSpy).toHaveBeenCalledWith(expect.stringMatching(/^\[agentgate\] Fatal: APP_URL /));
    });

    it('starts with only the old name, NEXT_PUBLIC_APP_URL', async () => {
      env.NEXT_PUBLIC_APP_URL = 'http://localhost:3001';
      await callRegister();
      expect(exitSpy).not.toHaveBeenCalled();
    });

    it('is still a no-op outside production with APP_URL unset', async () => {
      env.NODE_ENV = 'development';
      await callRegister();
      expect(exitSpy).not.toHaveBeenCalled();
    });
  });
});
