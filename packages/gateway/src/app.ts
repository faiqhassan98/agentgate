import express from 'express';
import type { Request, Response, NextFunction } from 'express';
import type { Pool } from 'pg';
import type { GatewayConfig } from './config';
import { logger } from './logger';
import { httpLogger, requestId } from './logging/http';
import { SafeMessageError } from './logging/safeError';
import { authenticate } from './auth/middleware';
import { EnvTokenIdentityProvider } from './auth/identity';
import type { IdentityProvider } from './auth/identity';
import { isUnavailableError } from './db/pool';
import { ReadAbandonedError } from './db/readAbort';
import { abandonedReads } from './middleware/abandonedReads';
import { actionsRouter } from './routes/actions';
import { approvalRouter } from './routes/approval';
import { runsRouter, type RunsRouterOptions } from './routes/runs';
import type { RunIndex } from './runIndex';
import { auditRouter, circuitBreakersRouter } from './routes/audit';
import { catalogRouter } from './routes/catalog';
import { receiptKeysRouter } from './routes/receiptKeys';
import { agentsRouter } from './routes/agents';
import { slackRouter } from './routes/slack';
import { createActionService } from './services/ActionService';
import { createApprovalService } from './services/ApprovalService';
import { createEvidenceService } from './services/EvidenceService';
import { createPolicyEngine } from './policy/engine';
import type { ToolCatalog } from './tools/registry';
import type { PolicyFn } from './policy/types';
import type { Clock } from './clock';
import { preAuthAdmission } from './middleware/admission';
import { createActorThrottle } from './middleware/actorThrottle';
import { authLogger } from './middleware/authLogger';
import { createIpAuthBucket } from './middleware/ipAuthBucket';
import { securityHeaders } from './middleware/securityHeaders';

/** Errors are logged once, on the request line (pino-http reads res.err). */
function asError(err: unknown): Error {
  return err instanceof Error ? err : new SafeMessageError('a non-Error value was thrown', { type: err === null ? 'null' : typeof err });
}

/** Last-resort error handler, exported for tests. */
export function errorMiddleware(err: unknown, _req: Request, res: Response, _next: NextFunction): void {
  // The client has gone and its read was given up: nobody to answer, and no failure to report.
  if (err instanceof ReadAbandonedError) { res.destroy(); return; }
  // Never hand the error back to Express: its default handler prints the stack,
  // message included, to stderr. Log it on the request line and close.
  if (res.headersSent) {
    res.err = asError(err);
    res.destroy();
    return;
  }
  const e = err != null && typeof err === 'object'
    ? err as { type?: unknown; status?: unknown }
    : {} as Record<string, unknown>;
  if (e.type === 'entity.too.large') {
    res.status(413).json({ error: 'PAYLOAD_TOO_LARGE' }); return;
  }
  if (e.type === 'entity.parse.failed') {
    res.status(400).json({ error: 'INVALID_JSON' }); return;
  }
  if (isUnavailableError(err)) {
    res.err = asError(err);
    res.status(503).set('Retry-After', '1').json({ error: 'UNAVAILABLE' }); return;
  }
  if (typeof e.status === 'number' && e.status >= 400 && e.status < 500) {
    res.status(e.status).json({ error: 'BAD_REQUEST' }); return;
  }
  res.err = asError(err);
  res.status(500).json({ error: 'internal' });
}

export type AppBundle = express.Application & { stop(): void };

export interface AppOptions {
  /** The run index (src/runIndex): serves the pending and outcome_unknown lists; /ready reports it. */
  runIndex?: RunIndex;
  /** Test hook: re-reads of a queue page whose rows changed under it. */
  queueRetries?: number;
  /** Test hook (load suite): per-step timing of lists served from the run index. */
  onQueueTiming?: RunsRouterOptions['onQueueTiming'];
}

export function createApp(
  config: GatewayConfig,
  pool: Pool,
  catalog: ToolCatalog,
  policy?: PolicyFn,
  clock?: Clock,
  idp?: IdentityProvider,
  opts: AppOptions = {},
): AppBundle {
  const resolvedPolicy = policy ?? createPolicyEngine(config, catalog);
  const actionService  = createActionService(pool, config, resolvedPolicy, catalog, clock);
  const approvalService = createApprovalService(pool, config, clock);
  const evidenceService = createEvidenceService(pool, config);

  const ipBucket = createIpAuthBucket({
    burst: config.authFailBurst,
    perMinute: config.authFailPerMin,
  });

  const app = express();

  app.disable('x-powered-by');
  if (config.trustProxyHops > 0) app.set('trust proxy', config.trustProxyHops);

  // Request ID and the request log line come first, so every request (also
  // /receipt-keys and /slack below) gets an X-Request-Id and a log line.
  app.use(requestId());
  app.use(httpLogger(logger));

  // Security headers on every response (before any other middleware).
  app.use(securityHeaders(config));

  // /health is registered first so it is exempt from admission and auth.
  app.get('/health', (_req, res) => { res.json({ ok: true }); });

  // /receipt-keys is public: serves public key material only, no secrets.
  app.use('/receipt-keys', receiptKeysRouter(config.receiptSigningKeys));

  // /slack: Slack interactive-components webhook (pre-auth, uses HMAC-based auth).
  // Registered before preAuthAdmission so the URL-encoded body is not rejected as non-JSON.
  if (config.slack) {
    app.use('/slack', slackRouter(pool, config, config.slack, approvalService));
  }

  // /ready: readiness probe — checks DB connectivity and catalog. Use for K8s readinessProbe.
  // /health is for liveness (always 200 if the process is up);
  // /ready is for readiness (503 until DB is reachable and catalog is loaded).
  app.get('/ready', async (_req, res) => {
    try {
      await pool.query('SELECT 1');
    } catch {
      res.status(503).json({ ok: false, reason: 'db_unavailable' });
      return;
    }
    if (config.catalogVersion === undefined) {
      res.status(503).json({ ok: false, reason: 'catalog_not_loaded' });
      return;
    }
    // The run index never makes the gateway unready (the paths walk until it is
    // built, and it is only a hint): its state and any problem are reported.
    if (opts.runIndex) {
      const st = opts.runIndex.status();
      res.json({
        ok: true,
        run_index: st.state,
        run_index_problem: !st.refresh.ok ? 'refresh_failing' : st.overLimit ? 'over_limit' : null,
      });
      return;
    }
    res.json({ ok: true });
  });

  // Pre-auth: reject oversized or non-JSON bodies before reading them.
  app.use(preAuthAdmission());

  // Auth logger must run before authenticate so its finish listener fires before the 401.
  app.use(authLogger());

  // Authentication: IP failure gate is passed so valid credentials never consult the bucket.
  app.use(authenticate(idp ?? new EnvTokenIdentityProvider(config), ipBucket.gate));

  // Post-auth: per-actor in-flight limit and token bucket.
  const throttle = createActorThrottle({
    maxInFlightPerActor: config.maxInFlightPerActor,
    bucketCapacity: config.rateBucketCapacity,
    bucketRefillPerSec: config.rateBucketRefillPerSec,
  });
  app.use(throttle.handler);

  app.use(express.json({ limit: '300kb' }));

  // A GET whose client hangs up stops reading (last, so that nothing above loses the request's context).
  app.use(abandonedReads());

  app.use('/actions',           actionsRouter(actionService, evidenceService, approvalService));
  app.use('/approval',          approvalRouter(approvalService));
  app.use('/runs',              runsRouter(pool, catalog, config.auditHmacKeys, {
    ...(opts.runIndex ? { runIndex: opts.runIndex } : {}),
    ...(opts.queueRetries !== undefined ? { queueRetries: opts.queueRetries } : {}),
    ...(opts.onQueueTiming ? { onQueueTiming: opts.onQueueTiming } : {}),
  }));
  app.use('/audit',             auditRouter(pool));
  app.use('/circuit-breakers',  circuitBreakersRouter(pool, () => catalog.listAll().map(t => t.name), config.circuitBreakerResetSecs));
  app.use('/catalog',           catalogRouter(config.catalogVersion, catalog));
  app.use('/agents',            agentsRouter(evidenceService));

  // Catch-all: any authenticated request that did not match a router → 404 JSON.
  app.use((_req: Request, res: Response) => {
    res.status(404).json({ error: 'NOT_FOUND' });
  });

  const bundle = Object.assign(app, { stop: () => { ipBucket.stop(); throttle.stop(); } });

  bundle.use(errorMiddleware);

  return bundle;
}
