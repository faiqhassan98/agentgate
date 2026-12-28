import { CONFLICT_ENV, loadEnvTest, urlConflict } from './testDb';

/**
 * Runs once per jest run, before any suite can change process.env, and needs
 * no database (unit runs pass straight through). It records whether
 * TEST_DATABASE_URL names the shell's own DATABASE_URL / DATABASE_ADMIN_URL;
 * the per-suite guard (integrationGuard.ts) refuses if so.
 */
export default function globalSetup(): void {
  loadEnvTest();
  const conflict = urlConflict(process.env['TEST_DATABASE_URL'], {
    DATABASE_URL: process.env['DATABASE_URL'],
    DATABASE_ADMIN_URL: process.env['DATABASE_ADMIN_URL'],
  });
  if (conflict) process.env[CONFLICT_ENV] = conflict;
  else delete process.env[CONFLICT_ENV];
}
