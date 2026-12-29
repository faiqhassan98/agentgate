/**
 * Real log output for tests: the production logger configuration (serializers,
 * redact, scrub) writing JSON lines into memory at level trace.
 *
 * Use with:
 *   jest.mock('../src/logger', () => ({
 *     ...jest.requireActual('../src/logger'),
 *     logger: jest.requireActual('./helpers/logCapture').captureLogger,
 *   }));
 */
import { createLogger } from '@gateway/logging/logger';

const lines: string[] = [];

export const captureLogger = createLogger({ write: (s: string) => { lines.push(s); } }, 'trace');

/** Raw lines exactly as written (after redact and scrub). */
export function rawLogs(): string { return lines.join(''); }

export function logs(): Array<Record<string, unknown>> {
  return lines.map(l => JSON.parse(l) as Record<string, unknown>);
}

export function clearLogs(): void { lines.length = 0; }
