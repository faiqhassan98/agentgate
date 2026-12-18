// Synchronous register() — Next.js catches thrown errors and continues serving,
// so we use process.exit(1) to hard-stop before the server accepts connections.
export function register() {
  // Run only in the Node.js server worker, not the edge runtime or at build time.
  if (process.env.NEXT_RUNTIME !== 'nodejs') return;
  if (process.env.NODE_ENV !== 'production') return;
  const pw = process.env.SESSION_PASSWORD;
  const DEV_FALLBACK = 'dev-only-password-change-in-production';
  if (!pw || pw.length < 32 || pw === DEV_FALLBACK) {
    process.stderr.write(
      '[agentgate] Fatal: SESSION_PASSWORD must be set to a string of at least 32 ' +
      'characters in production (generate with: openssl rand -base64 32)\n',
    );
    process.exit(1);
  }
}

