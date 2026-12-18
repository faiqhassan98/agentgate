import { checkSessionConfig } from './lib/session';

// Synchronous register() — Next.js catches thrown errors and continues serving,
// so we use process.exit(1) to hard-stop before the server accepts connections.
export function register() {
  // Run only in the Node.js server worker, not the edge runtime or at build time.
  if (process.env.NEXT_RUNTIME !== 'nodejs') return;
  if (process.env.NODE_ENV !== 'production') return;
  try {
    checkSessionConfig();
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    process.stderr.write(`[agentgate] Fatal: ${msg}\n`);
    process.exit(1);
  }
}
