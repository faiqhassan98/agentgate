import { vi } from 'vitest';

// process.env.NODE_ENV is typed read-only by @types/node; cast through the env object to mutate it.
const env = process.env as Record<string, string | undefined>;

describe('instrumentation register()', () => {
  const originalNodeEnv = env.NODE_ENV;
  const originalRuntime = env.NEXT_RUNTIME;
  const originalPw = env.SESSION_PASSWORD;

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

  it('does not call process.exit when SESSION_PASSWORD is valid in production+nodejs', async () => {
    env.NEXT_RUNTIME = 'nodejs';
    env.NODE_ENV = 'production';
    env.SESSION_PASSWORD = 'a'.repeat(32);
    await callRegister();
    expect(exitSpy).not.toHaveBeenCalled();
  });
});
