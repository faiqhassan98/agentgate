import { Pool } from 'pg';
import { join } from 'node:path';
import { createServer } from 'node:http';
import { loadConfig } from './config';
import { createApp } from './app';
import { loadCatalog } from './tools/catalog';
import { createSweeper } from './sweeper';
import { createExecutor, type Executor } from './executor';
import { createGitHubConnector } from './connectors/github';
import { warnIfTrustProxy } from './warnIfTrustProxy';
import { DbTokenIdentityProvider } from './auth/dbIdentity';
import type { IdentityProvider } from './auth/identity';
import { logger } from './logger';
import { installProcessHandlers } from './logging/process';
import { safePath } from './logging/serializeError';
import { repairMissingReceipts } from './receipt/repair';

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

  const pool = new Pool({ connectionString: config.databaseUrl, max: config.dbPoolMax, connectionTimeoutMillis: 5000 });

  // An idle pooled connection died (Postgres restart, failover, admin terminate). pg-pool has
  // already dropped it and opens a new one when needed; checked-out clients are covered by withClient.
  pool.on('error', err => logger.warn({ err }, 'idle database connection lost'));

  // statement_timeout and lock_timeout are set at role level via migration 007_role_timeouts.sql;
  // no per-session SET hook needed.

  let rolsuper: boolean;
  try {
    const { rows } = await pool.query<{ rolsuper: boolean }>(
      'SELECT rolsuper FROM pg_roles WHERE rolname = current_user',
    );
    rolsuper = rows[0]?.rolsuper ?? false;
  } catch (err) {
    logger.fatal({ err }, 'could not verify DB role');
    process.exit(1);
    return; // unreachable; keeps TypeScript happy
  }

  if (rolsuper) {
    logger.fatal('gateway is connected as a PostgreSQL superuser. Set DATABASE_URL to use the agentgate_app role instead.');
    process.exit(1);
    return; // unreachable
  }

  // Record this catalog version if it's new. ON CONFLICT DO NOTHING is safe
  // because tool_catalogs is append-only and version is the PK.
  try {
    await pool.query(
      `INSERT INTO tool_catalogs (version, content) VALUES ($1, $2) ON CONFLICT (version) DO NOTHING`,
      [catalog.version, catalog.content],
    );
    logger.info({ catalog_version: catalog.version.slice(0, 12) }, 'tool catalog version recorded');
  } catch (err) {
    logger.fatal({ err }, 'could not record catalog version');
    process.exit(1);
    return;
  }

  // Approve/reject decisions whose receipt was never written (the database or the gateway went
  // away right after the decision committed). Safe on any number of instances at once.
  try {
    let repaired = 0;
    for (let i = 0; i < 20; i++) {
      const n = await repairMissingReceipts(pool, config.receiptSigningKeys, config.sweeperBatchSize);
      repaired += n;
      if (n < config.sweeperBatchSize) break;
    }
    if (repaired > 0) logger.info({ step: 'receipt_repair', repaired }, 'missing approval receipts created');
  } catch (err) {
    logger.warn({ step: 'receipt_repair', err }, 'could not create missing approval receipts at startup; the sweeper retries');
  }

  const sweeper = createSweeper(pool, config);
  sweeper.start();

  let executor: Executor | undefined;
  if (config.executorEnabled) {
    executor = createExecutor(
      pool, config, catalog.catalog,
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

  const app = createApp(config, pool, catalog.catalog, undefined, undefined, idp);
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
