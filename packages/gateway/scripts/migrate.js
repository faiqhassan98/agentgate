#!/usr/bin/env node
/**
 * Applies outstanding migrations to the database.
 *
 * Reads DATABASE_ADMIN_URL from the environment.
 * Tracks applied migrations in a schema_migrations table (created on first run).
 * Safe to run multiple times — already-applied files are skipped.
 * Takes pg_advisory_lock for the whole run to prevent concurrent executions.
 * Stores sha256 per applied migration; fails if a previously applied file changed.
 *
 * Usage:
 *   npm run migrate
 *   DATABASE_ADMIN_URL=postgres://... node scripts/migrate.js
 */
'use strict';

const { Pool }  = require('pg');
const { pinnedConnection } = require('./session-pins');
const { createHash } = require('node:crypto');
const { readFileSync, readdirSync } = require('node:fs');
const { join }  = require('node:path');

const url = process.env.DATABASE_ADMIN_URL;
if (!url) {
  console.error('Error: DATABASE_ADMIN_URL is not set.');
  console.error('Set it to a connection string with admin/superuser rights.');
  process.exit(1);
}

const MIGRATIONS_DIR  = join(__dirname, '../../../migrations');
// Fixed advisory lock id for agentgate migrations (arbitrary constant)
const ADVISORY_LOCK_ID = BigInt('7823941234');

function sha256(text) {
  return createHash('sha256').update(text, 'utf8').digest('hex');
}

/** The key ids of AUDIT_HMAC_KEYS (or AUDIT_HMAC_KEYS_FILE), or null if neither is set. Never the keys. */
function auditKeyIds() {
  let raw = process.env.AUDIT_HMAC_KEYS;
  const file = process.env.AUDIT_HMAC_KEYS_FILE;
  if (file) raw = readFileSync(file, 'utf8');
  if (!raw || !raw.trim()) return null;
  const ids = raw.trim().split(',').map(e => e.slice(0, Math.max(e.indexOf(':'), 0)).trim());
  for (const id of ids) {
    if (!/^[A-Za-z0-9_-]{1,32}$/.test(id)) throw new Error('AUDIT_HMAC_KEYS: every entry must be <id>:<key> with an id matching ^[A-Za-z0-9_-]{1,32}$');
  }
  return ids;
}

/**
 * register-audit-keys from the build (dist/), which also sets the key check
 * values (migration 031): those need the event checks in src/audit, which this
 * script can't run on its own. Null if there is no build, or it predates 031.
 */
function loadRegistrar() {
  try {
    const cli = require('../dist/cli/register-audit-keys.js');
    const cfg = require('../dist/config.js');
    const reg = require('../dist/audit/keyRegistry.js');
    if (typeof cli.registerAuditKeys !== 'function' || typeof cfg.loadAuditKeyRing !== 'function' || typeof reg.keyCheckValue !== 'function') return null;
    return { registerAuditKeys: cli.registerAuditKeys, loadAuditKeyRing: cfg.loadAuditKeyRing };
  } catch {
    return null;
  }
}

async function main() {
  // Pinned session settings (src/db/session.ts): a database or role setting can't change how rows are read.
  const pool = new Pool({ ...pinnedConnection(url) });
  // Dedicated client held for the advisory lock — released by pool.end()
  const lockClient = await pool.connect();
  try {
    await lockClient.query(`SELECT pg_advisory_lock($1)`, [ADVISORY_LOCK_ID]);

    // Create / upgrade tracking table
    await lockClient.query(`
      CREATE TABLE IF NOT EXISTS schema_migrations (
        filename   TEXT PRIMARY KEY,
        applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        checksum   TEXT
      )
    `);
    // Upgrade existing installs that lack the checksum column
    await lockClient.query(`
      ALTER TABLE schema_migrations ADD COLUMN IF NOT EXISTS checksum TEXT
    `);

    const applied = await lockClient
      .query('SELECT filename, checksum FROM schema_migrations')
      .then(r => new Map(r.rows.map(row => [row.filename, row.checksum])));

    const files = readdirSync(MIGRATIONS_DIR)
      .filter(f => f.endsWith('.sql'))
      .sort();

    // Backfill checksums for applied migrations that predate checksum tracking
    for (const file of files) {
      if (!applied.has(file)) continue;
      if (applied.get(file) != null) continue; // already has a checksum
      const sql      = readFileSync(join(MIGRATIONS_DIR, file), 'utf8');
      const checksum = sha256(sql);
      await lockClient.query(
        'UPDATE schema_migrations SET checksum = $1 WHERE filename = $2',
        [checksum, file],
      );
      applied.set(file, checksum);
      console.log(`  backfill checksum ${file}`);
    }

    // Fail fast if any already-applied migration has changed on disk
    for (const file of files) {
      if (!applied.has(file)) continue;
      const sql      = readFileSync(join(MIGRATIONS_DIR, file), 'utf8');
      const current  = sha256(sql);
      const stored   = applied.get(file);
      if (stored !== null && stored !== undefined && stored !== current) {
        throw new Error(
          `Checksum mismatch for already-applied migration "${file}".\n` +
          `  stored : ${stored}\n` +
          `  current: ${current}\n` +
          'Migration files must not be modified after they have been applied.'
        );
      }
    }

    let count = 0;
    for (const file of files) {
      if (applied.has(file)) {
        console.log(`  skip  ${file}`);
        continue;
      }
      const sql      = readFileSync(join(MIGRATIONS_DIR, file), 'utf8');
      const checksum = sha256(sql);
      const client   = await pool.connect();
      // A migration's NOTICE / WARNING lines (e.g. 032's report of rows over a size limit).
      const onNotice = (n) => console.log(`  ${n.severity === 'WARNING' ? 'WARNING' : 'note'}: ${n.message}`);
      client.on('notice', onNotice);
      try {
        await client.query('BEGIN');
        try {
          await client.query(sql);
          await client.query(
            'INSERT INTO schema_migrations (filename, checksum) VALUES ($1, $2)',
            [file, checksum],
          );
          await client.query('COMMIT');
          console.log(`  apply ${file}`);
          count++;
        } catch (err) {
          await client.query('ROLLBACK');
          throw err;
        }
      } finally {
        client.off('notice', onNotice);
        client.release();
      }
    }

    if (count === 0) {
      console.log('Nothing to apply — database is up to date.');
    } else {
      console.log(`Applied ${count} migration(s).`);
    }

    // Register the audit key ids of the ring in this environment (migration 029) and set
    // their check values (031): the gateway refuses to start until its active id is
    // registered and every registered id in its ring has a matching check value. The keys
    // are never sent or printed. Same as `npm run register-audit-keys` (which can also retire
    // one, or override an unverified earliest event).
    const ids = auditKeyIds();
    const { rows: reg } = await lockClient.query(`SELECT to_regclass('public.audit_key_registry') IS NOT NULL AS ok`);
    if (reg[0].ok) {
      const registrar = ids === null ? null : loadRegistrar();
      if (ids === null) {
        console.warn('Warning: AUDIT_HMAC_KEYS is not set: run `npm run register-audit-keys` with the gateway\'s ring before starting it.');
      } else if (registrar === null) {
        const { rows: added } = await lockClient.query(
          'INSERT INTO audit_key_registry (key_id) SELECT unnest($1::text[]) ON CONFLICT DO NOTHING RETURNING key_id', [ids]);
        console.log(`  audit key ids registered: ${ids.join(', ')}${added.length > 0 ? ` (new: ${added.map(r => r.key_id).join(', ')})` : ''}`);
        console.warn('Warning: no current build, so the audit key check values (migration 031) were not set: ' +
          'run `npm run build`, then `npm run register-audit-keys` with the gateway\'s ring, before starting it.');
      } else {
        let report;
        try {
          report = await registrar.registerAuditKeys(pool, registrar.loadAuditKeyRing());
        } catch (err) {
          throw new Error(`the migrations were applied, but the audit keys were not registered (nothing changed there): ${err.message}`);
        }
        console.log(`  audit key ids registered: ${report.registered.join(', ')}${report.added.length > 0 ? ` (new: ${report.added.join(', ')})` : ''}`);
        if (report.checkValuesSet.length > 0) console.log(`  check value set: ${report.checkValuesSet.join(', ')}`);
      }
    }

    // Set the agentgate_app login password from DATABASE_URL so local dev needs
    // no manual ALTER ROLE step.  Skipped in production — password management
    // there belongs to a secrets manager / ALTER ROLE outside of migrations.
    if (process.env.NODE_ENV !== 'production') {
      const appUrl = process.env.DATABASE_URL;
      if (!appUrl) {
        console.warn('Warning: DATABASE_URL not set — skipping agentgate_app password configuration.');
      } else {
        let appPassword;
        try { appPassword = new URL(appUrl).password; } catch { /* invalid URL — skip */ }
        if (appPassword) {
          const escaped = lockClient.escapeLiteral(decodeURIComponent(appPassword));
          await lockClient.query(`ALTER ROLE agentgate_app PASSWORD ${escaped}`);
          console.log('  set   agentgate_app password (from DATABASE_URL)');
        } else {
          console.warn('Warning: DATABASE_URL has no password component — skipping agentgate_app password configuration.');
        }
      }
    }
  } finally {
    lockClient.release();
    await pool.end();
  }
}

main().catch(err => {
  console.error('Migration failed:', err.message);
  process.exit(1);
});
