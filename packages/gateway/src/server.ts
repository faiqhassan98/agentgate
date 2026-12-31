import { Pool } from 'pg';
import { join } from 'node:path';
import { createServer } from 'node:http';
import { loadConfig } from './config';
import { createApp } from './app';
import { loadCatalog } from './tools/catalog';
import { createSweeper } from './sweeper';
import { RunIndex } from './runIndex';
import { createExecutor, type Executor } from './executor';
import { createGitHubConnector } from './connectors/github';
import { warnIfTrustProxy } from './warnIfTrustProxy';
import { DbTokenIdentityProvider } from './auth/dbIdentity';
import type { IdentityProvider } from './auth/identity';
import { logger } from './logger';
import { installProcessHandlers } from './logging/process';
import { safePath } from './logging/serializeError';
import { pinnedConnection } from './db/session';
import { readKeyRegistry, registryProblem } from './audit/keyRegistry';
import { repairContext, repairMissingReceipts } from './receipt/repair';
import { gatewayPoolOptions, withClient } from './db/pool';
import { CLEANUP_SESSION_OPTIONS, normaliseRoleSettings } from './db/roleSettings';

/** HTTP server timeout constants. headersTimeout MUST be < requestTimeout. */
export const SERVER_TIMEOUTS = {
  requestTimeout:  30_000,
  headersTimeout:  20_000,
  keepAliveTimeout: 65_000,
} as const;

export async function main(): Promise<void> {
  const config = loadConfig();
  warnIfTrustProxy(config);

  const catalogPath = process.env.CATALOG_PATH
    ?? join(__dirname, '..', 'config', 'tools.json');
  const catalog = loadCatalog(catalogPath);
  config.catalogVersion = catalog.version;
  logger.info({ catalog_version: catalog.version.slice(0, 12), path: safePath(catalogPath) }, 'tool catalog loaded');
  catalog.catalog.warnIfMissingAllowlist();

  // The login's stored session defaults (ALTER ROLE ... SET) come first: the login can change
  // them itself and they outlive a password rotation, so they are put right before the pool
  // opens (src/db/roleSettings.ts), on a connection whose startup options outrank them.
  let rolsuper: boolean;
  const cleanup = new Pool({
    ...pinnedConnection(config.databaseUrl, CLEANUP_SESSION_OPTIONS), max: 1, connectionTimeoutMillis: 5000,
  });
  cleanup.on('error', () => { /* reported by the query below */ });
  try {
    const { rows } = await cleanup.query<{ rolsuper: boolean }>(
      'SELECT r.rolsuper FROM pg_catalog.pg_roles r WHERE r.rolname = session_user');
    rolsuper = rows[0]?.rolsuper ?? false;
    if (!rolsuper) {
      // (This session keeps the old values; the pool is ended below and never used again.)
      const report = await withClient(cleanup, c => normaliseRoleSettings(c));
      if (report.removed.length > 0 || report.restored.length > 0) {
        logger.error({ security: true, step: 'db_role_settings_reset', ...report },
          'session defaults stored on the gateway\'s database login were not the expected ones; removed or set back (see docs/operations.md)');
      }
    }
  } catch (err) {
    logger.fatal({ err }, 'could not verify DB role');
    process.exit(1);
    return; // unreachable; keeps TypeScript happy
  } finally {
    await cleanup.end().catch(() => { /* ignore */ });
  }

  if (rolsuper) {
    logger.fatal('gateway is connected as a PostgreSQL superuser. Set DATABASE_URL to use the agentgate_app role instead.');
    process.exit(1);
    return; // unreachable
  }

  // statement_timeout and lock_timeout are set at role level via migration 007_role_timeouts.sql;
  // no per-session SET hook needed. The statement_timeout is read once, on a fresh short-lived
  // probe connection: the gateway pool's client-side query timeout is derived from it.
  let statementTimeoutMs: number;
  const probe = new Pool({ ...pinnedConnection(config.databaseUrl), max: 1, connectionTimeoutMillis: 5000 });
  probe.on('error', () => { /* reported by the query below */ });
  try {
    const { rows } = await probe.query<{ statement_timeout_ms: string | null }>(
      `SELECT (SELECT setting FROM pg_catalog.pg_settings WHERE name = 'statement_timeout') AS statement_timeout_ms`,
    );
    statementTimeoutMs = Number(rows[0]?.statement_timeout_ms ?? 0);
  } catch (err) {
    logger.fatal({ err }, 'could not verify DB role');
    process.exit(1);
    return; // unreachable; keeps TypeScript happy
  } finally {
    await probe.end().catch(() => { /* ignore */ });
  }

  let netOptions: ReturnType<typeof gatewayPoolOptions>;
  try {
    netOptions = gatewayPoolOptions(statementTimeoutMs);
  } catch (err) {
    logger.fatal({ err }, 'database role is not safe to run with');
    process.exit(1);
    return; // unreachable
  }

  const pool = new Pool({
    ...pinnedConnection(config.databaseUrl), max: config.dbPoolMax, connectionTimeoutMillis: 5000, ...netOptions,
  });
  logger.info({ statement_timeout_ms: statementTimeoutMs, query_timeout_ms: netOptions.query_timeout }, 'database pool ready');

  // An idle pooled connection died (Postgres restart, failover, admin terminate). pg-pool has
  // already dropped it and opens a new one when needed; checked-out clients are covered by withClient.
  pool.on('error', err => logger.warn({ err }, 'idle database connection lost'));

  // Migration 026 must be applied, and RETENTION_DAYS can't be below the database's minimum
  // retention (the delete trigger would refuse such purges anyway; better to say so now).
  try {
    const { rows } = await pool.query<{ min_days: number; cutoff: string | null }>(
      `SELECT min_days, (SELECT seq_no FROM audit_binding_cutoff WHERE id = 1) AS cutoff
         FROM retention_policy WHERE id = 1`,
    );
    const floor = rows[0];
    if (!floor || floor.cutoff === null) {
      logger.fatal('database schema is out of date: apply migration 026 (npm run migrate)');
      process.exit(1);
      return;
    }
    if (config.retentionDays < floor.min_days) {
      logger.fatal({ retention_days: config.retentionDays, minimum_days: floor.min_days },
        'RETENTION_DAYS is below the minimum retention set in the database (retention_policy.min_days)');
      process.exit(1);
      return;
    }
  } catch (err) {
    logger.fatal({ err }, 'could not read the retention policy (apply migration 026)');
    process.exit(1);
    return;
  }
  // Migrations 027 and 028: receipts are looked up by decision slot (several rows may name one
  // decision), idempotency keys and execution claims are per gateway tag.
  try {
    const { rows } = await pool.query<{ ok: boolean; v032: boolean }>(
      `SELECT EXISTS (SELECT 1 FROM information_schema.columns
                       WHERE table_schema = 'public' AND table_name = 'approval_receipts' AND column_name = 'slot_tag')
              AND EXISTS (SELECT 1 FROM information_schema.columns
                       WHERE table_schema = 'public' AND table_name = 'action_runs' AND column_name = 'idem_tag') AS ok,
              EXISTS (SELECT 1 FROM information_schema.columns
                       WHERE table_schema = 'public' AND table_name = 'audit_events' AND column_name = 'byte_size') AS v032`,
    );
    if (rows[0]?.ok === false) {
      logger.fatal('database schema is out of date: apply migration 027 and migration 028 (npm run migrate)');
      process.exit(1);
      return;
    }
    // Migration 032: audit_events.byte_size (every event read uses it).
    if (rows[0]?.v032 === false) {
      logger.fatal('database schema is out of date: apply migration 032 (npm run migrate)');
      process.exit(1);
      return;
    }
  } catch (err) {
    logger.fatal({ err }, 'could not check the database schema (apply migration 028)');
    process.exit(1);
    return;
  }

  // Migrations 029-031: the audit key ids that signed genuine events, registered by the database
  // owner. A registered id missing from the ring, an active id that isn't registered, or a ring
  // value that doesn't give a registered id's check value (or no check value) stops the gateway:
  // a key removed or mistyped would make its genuine runs look like junk.
  try {
    const registered = await readKeyRegistry(pool);
    if (registered === null) {
      logger.fatal('database schema is out of date: apply migration 029 (npm run migrate), then run register-audit-keys');
      process.exit(1);
      return;
    }
    if (registered === 'pre030' || registered === 'pre031') {
      logger.fatal('database schema is out of date: apply migration 031 (npm run migrate), then run register-audit-keys');
      process.exit(1);
      return;
    }
    const problem = registryProblem(registered, config.auditHmacKeys);
    if (problem !== null) {
      logger.fatal({ step: 'audit_key_registry' }, problem);
      process.exit(1);
      return;
    }
  } catch (err) {
    logger.fatal({ err }, 'could not read the audit key registry (apply migrations 029 to 031)');
    process.exit(1);
    return;
  }

  // Record this catalog version if it's new: one row per (version, content) (migration 028),
  // so a copy the database login stored first under this version doesn't keep it out.
  try {
    await pool.query(
      `INSERT INTO tool_catalogs (version, content) VALUES ($1, $2)
       ON CONFLICT (version, (md5(content::text))) DO NOTHING`,
      [catalog.version, catalog.content],
    );
    logger.info({ catalog_version: catalog.version.slice(0, 12) }, 'tool catalog version recorded');
    // Other content under this version was not written by a gateway (the version is the
    // content's hash). Bounded: one row is enough to report it.
    const { rows: other } = await pool.query<{ created_at: Date }>(
      `SELECT created_at FROM tool_catalogs WHERE version = $1 AND md5(content::text) <> md5($2::jsonb::text) LIMIT 1`,
      [catalog.version, catalog.content],
    );
    if (other.length > 0) {
      logger.error({ step: 'tool_catalog_mismatch', security: true, catalog_version: catalog.version.slice(0, 12) },
        'tool_catalogs holds other content under this catalog version; it was not recorded by a gateway');
    }
  } catch (err) {
    logger.fatal({ err }, 'could not record catalog version');
    process.exit(1);
    return;
  }

  // Approve/reject decisions with no receipt that verifies: written in the decision's own
  // transaction since migration 027, so these are older gaps, decisions whose receipt write
  // failed, or ones where only junk rows name the decision. Safe on any number of instances at once.
  const receiptRepair = repairContext(config);
  try {
    let repaired = 0;
    for (let i = 0; i < 20; i++) {
      const { examined, stored } = await repairMissingReceipts(pool, receiptRepair, config.sweeperBatchSize);
      repaired += stored;
      if (examined < config.sweeperBatchSize) break; // no more (refused ones are left out of the next call)
    }
    if (repaired > 0) logger.info({ step: 'receipt_repair', repaired }, 'missing approval receipts created');
  } catch (err) {
    logger.warn({ step: 'receipt_repair', err }, 'could not create missing approval receipts at startup; the sweeper retries');
  }

  // The run index (src/runIndex): the genuine runs in working states, so the executor,
  // the sweeper and the pending queue find them however many junk rows exist. Built
  // in the background; until then those paths also walk as before.
  const runIndex = new RunIndex(pool, {
    keys: config.auditHmacKeys, warnEntries: config.runIndexWarnEntries, refreshMs: config.runIndexRefreshMs,
  });
  runIndex.start();

  const sweeper = createSweeper(pool, { ...config, receiptRepair, runIndex });
  sweeper.start();

  let executor: Executor | undefined;
  if (config.executorEnabled) {
    executor = createExecutor(
      pool, { ...config, runIndex }, catalog.catalog,
      createGitHubConnector(config.githubToken ?? ''),
    );
    executor.start();
  }

  // In db mode, create the DB-backed identity provider and warn on zero approvers.
  let idp: IdentityProvider | undefined;
  if (config.identityMode === 'db') {
    idp = new DbTokenIdentityProvider(pool, config.tokenHmacPepper!);
    try {
      const { rows } = await pool.query<{ cnt: string }>(
        `SELECT COUNT(*)::text AS cnt FROM identities WHERE role = 'approver' AND disabled_at IS NULL`,
      );
      if (Number(rows[0]?.cnt ?? 0) === 0) {
        logger.warn('IDENTITY_TABLE_MODE=db but no active approver identities found: approvals will always fail auth');
      }
    } catch (err) {
      logger.warn({ err }, 'could not check approver identity count');
    }
  }

  const app = createApp(config, pool, catalog.catalog, undefined, undefined, idp, { runIndex });
  const port = Number(process.env.PORT ?? 3000);
  const host = process.env.HOST ?? '127.0.0.1';

  const server = createServer(app);
  server.requestTimeout   = SERVER_TIMEOUTS.requestTimeout;
  server.headersTimeout   = SERVER_TIMEOUTS.headersTimeout;
  server.keepAliveTimeout = SERVER_TIMEOUTS.keepAliveTimeout;

  server.listen(port, host, () => {
    logger.info({ host, port }, 'gateway listening');
  });

  let shuttingDown = false;
  async function shutdown(signal: string) {
    if (shuttingDown) return;
    shuttingDown = true;
    logger.info({ signal }, 'shutting down');
    // Stop accepting new connections; idle keep-alive connections close immediately.
    server.closeIdleConnections();
    server.close(async () => {
      try { app.stop(); } catch { /* ignore */ }
      try { await sweeper.stop(); } catch { /* ignore */ }
      try { await executor?.stop(); } catch { /* ignore */ }
      try { await runIndex.stop(); } catch { /* ignore */ }
      try { await pool.end(); } catch { /* ignore */ }
      process.exit(0);
    });
    // After grace period: drop remaining active connections and force-exit.
    setTimeout(() => {
      server.closeAllConnections();
      process.exit(1);
    }, 15_000).unref();
  }

  process.on('SIGTERM', () => { shutdown('SIGTERM').catch(() => process.exit(1)); });
  process.on('SIGINT',  () => { shutdown('SIGINT').catch(() => process.exit(1)); });
}

// Only auto-run when executed directly (node dist/server.js), not when imported by tests.
if (require.main === module) {
  installProcessHandlers(logger);
  main().catch(err => {
    logger.fatal({ err }, 'gateway failed to start');
    process.exit(1);
  });
}
