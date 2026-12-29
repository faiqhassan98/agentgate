import pino, { type DestinationStream, type Logger, type LoggerOptions } from 'pino';
import { serializeError } from './serializeError';
import { registerSecretsFromEnv, scrub, REDACTED } from './scrub';

/**
 * The gateway's one logger. JSON lines on stdout. Every other module logs
 * through it (eslint forbids console.* and other pino instances in src/).
 *
 * Protections, outermost last:
 * 1. Call sites and the request serializers log only allowlisted fields.
 * 2. `err`/`error` go through serializeError (no messages that can quote data).
 * 3. pino redact blanks credential-named keys at the top level and one level down.
 * 4. scrub() runs on every finished line (configured secrets, Bearer tokens,
 *    connection-string passwords).
 */

export const LOG_LEVELS = ['fatal', 'error', 'warn', 'info', 'debug', 'trace', 'silent'] as const;

/** Invalid values fall back to info here; loadConfig refuses to boot with them. */
export function logLevelFromEnv(env: NodeJS.ProcessEnv = process.env): string {
  const raw = env['LOG_LEVEL']?.trim();
  if (raw && (LOG_LEVELS as readonly string[]).includes(raw)) return raw;
  if (raw) return 'info';
  return env['NODE_ENV'] === 'test' ? 'silent' : 'info';
}

const CREDENTIAL_KEYS = [
  'authorization', 'proxy-authorization', 'cookie', 'set-cookie', 'x-slack-signature',
  'password', 'token', 'secret', 'apiKey', 'privateKey',
];

export const REDACT_PATHS: string[] = CREDENTIAL_KEYS.flatMap(k =>
  /^[A-Za-z_][A-Za-z0-9_]*$/.test(k) ? [k, `*.${k}`] : [`["${k}"]`, `*["${k}"]`],
);

export function loggerOptions(level = logLevelFromEnv()): LoggerOptions {
  return {
    level,
    timestamp: pino.stdTimeFunctions.isoTime,
    serializers: { err: serializeError, error: serializeError },
    redact: { paths: REDACT_PATHS, censor: REDACTED },
    hooks: { streamWrite: scrub },
  };
}

export function createLogger(destination?: DestinationStream, level?: string): Logger {
  return destination ? pino(loggerOptions(level), destination) : pino(loggerOptions(level));
}

// Secrets in the environment are known before anything is logged; loadConfig
// adds values read from *_FILE.
registerSecretsFromEnv();

export const logger: Logger = createLogger();
