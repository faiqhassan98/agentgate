#!/usr/bin/env node
/**
 * Applies outstanding migrations to the database.
 *
 * Reads DATABASE_ADMIN_URL from the environment.
 * Tracks applied migrations in a schema_migrations table (created on first run).
 * Safe to run multiple times — already-applied files are skipped.
 *
 * Usage:
 *   npm run migrate
 *   DATABASE_ADMIN_URL=postgres://... node scripts/migrate.js
 */
'use strict';

const { Pool } = require('pg');
const { readFileSync, readdirSync } = require('node:fs');
const { join } = require('node:path');

const url = process.env.DATABASE_ADMIN_URL;
if (!url) {
  console.error('Error: DATABASE_ADMIN_URL is not set.');
  console.error('Set it to a connection string with admin/superuser rights.');
  process.exit(1);
}

const MIGRATIONS_DIR = join(__dirname, '../../../migrations');

async function main() {
  const pool = new Pool({ connectionString: url });
  try {
    // Create the tracking table if it does not exist yet
    await pool.query(`
      CREATE TABLE IF NOT EXISTS schema_migrations (
        filename   TEXT PRIMARY KEY,
        applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
      )
    `);

    const applied = await pool
      .query('SELECT filename FROM schema_migrations')
      .then(r => new Set(r.rows.map(row => row.filename)));

    const files = readdirSync(MIGRATIONS_DIR)
      .filter(f => f.endsWith('.sql'))
      .sort();

    let count = 0;
    for (const file of files) {
      if (applied.has(file)) {
        console.log(`  skip  ${file}`);
        continue;
      }
      const sql = readFileSync(join(MIGRATIONS_DIR, file), 'utf8');
      const client = await pool.connect();
      try {
        await client.query('BEGIN');
        try {
          await client.query(sql);
          await client.query('INSERT INTO schema_migrations (filename) VALUES ($1)', [file]);
          await client.query('COMMIT');
          console.log(`  apply ${file}`);
          count++;
        } catch (err) {
          await client.query('ROLLBACK');
          throw err;
        }
      } finally {
        client.release();
      }
    }

    if (count === 0) {
      console.log('Nothing to apply — database is up to date.');
    } else {
      console.log(`Applied ${count} migration(s).`);
    }
  } finally {
    await pool.end();
  }
}

main().catch(err => {
  console.error('Migration failed:', err.message);
  process.exit(1);
});
