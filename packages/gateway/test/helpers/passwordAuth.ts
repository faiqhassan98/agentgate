import { randomUUID } from 'node:crypto';
import { Client } from 'pg';

/**
 * Does the server check passwords for `role` on this connection? Probes with a
 * random wrong password: refused means yes. A server whose pg_hba.conf uses
 * 'trust' for this host (common for a local PostgreSQL) accepts any password,
 * and then a test of "the old password no longer works" can't pass there.
 * Call while the role can log in.
 */
export async function passwordsChecked(dbUrl: string, role: string): Promise<boolean> {
  const u = new URL(dbUrl);
  u.username = role;
  u.password = `wrong-${randomUUID()}`;
  const c = new Client({ connectionString: u.toString() });
  c.on('error', () => undefined);
  try {
    await c.connect();
  } catch (err) {
    if (/password authentication failed/.test((err as Error).message)) return true;
    throw err;
  }
  await c.end().catch(() => undefined);
  return false;
}

/** Fails the test with the reason, when passwords aren't checked (see passwordsChecked). */
export function requirePasswordChecks(checked: boolean, dbUrl: string, role: string): void {
  if (checked) return;
  const u = new URL(dbUrl);
  throw new Error(
    `This PostgreSQL (${u.hostname}:${u.port || '5432'}) let ${role} log in with a wrong password: its pg_hba.conf uses ` +
    `'trust' (no password check) for this connection, so "the old password no longer works" can't be tested here. ` +
    'Run the integration tests against a server that checks passwords (scram-sha-256), e.g. the postgres-test ' +
    'service in docker-compose.yml. This is the test environment, not a gateway failure.',
  );
}
