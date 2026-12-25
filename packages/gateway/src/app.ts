import express from 'express';
import type { Request, Response, NextFunction } from 'express';
import type { Pool } from 'pg';
import pinoHttp from 'pino-http';
import type { GatewayConfig } from './config';
import { logger } from './logger';
import { authenticate } from './auth/middleware';
import { EnvTokenIdentityProvider } from './auth/identity';
import type { IdentityProvider } from './auth/identity';
import { isUnavailableError } from './db/pool';
import { actionsRouter } from './routes/actions';
import { approvalRouter } from './routes/approval';
import { runsRouter } from './routes/runs';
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

function log5xx(
  status: number,
  req: Request,
  err: { name?: unknown; code?: unknown; message?: unknown; stack?: unknown },
): void {
  const stack = typeof err.stack === 'string'
    ? err.stack.split('\n').slice(0, 5).join('\n')
    : undefined;
  logger.error({
    msg: `${req.method} ${req.path} → ${status}`,
    method: req.method,
    path: req.path,
    status,
    errName: typeof err.name === 'string' ? err.name : 'Error',
    errCode: typeof err.code === 'string' ? err.code : undefined,
    errMessage: typeof err.message === 'string' ? err.message : String(err),
    stack,
  });
}

export type AppBundle = express.Application & { stop(): void };

export function createApp(
  config: GatewayConfig,
  pool: Pool,
  catalog: ToolCatalog,
  policy?: PolicyFn,
  clock?: Clock,
  idp?: IdentityProvider,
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
    res.json({ ok: true });
  });

  // Request logging via pino-http (skip /health and /ready to avoid noise).
  app.use(pinoHttp({
    logger,
    autoLogging: {
      ignore: (req) => req.url === '/health' || req.url === '/ready',
    },
  }));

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

  app.use('/actions',           actionsRouter(actionService, evidenceService, approvalService));
  app.use('/approval',          approvalRouter(approvalService));
  app.use('/runs',              runsRouter(pool, catalog));
  app.use('/audit',             auditRouter(pool));
  app.use('/circuit-breakers',  circuitBreakersRouter(pool));
  app.use('/catalog',           catalogRouter(config.catalogVersion, catalog));
  app.use('/agents',            agentsRouter(evidenceService));

  // Catch-all: any authenticated request that did not match a router → 404 JSON.
  app.use((_req: Request, res: Response) => {
    res.status(404).json({ error: 'NOT_FOUND' });
  });

  const bundle = Object.assign(app, { stop: () => { ipBucket.stop(); throttle.stop(); } });

  bundle.use((err: unknown, req: Request, res: Response, next: NextFunction) => {
    if (res.headersSent) { next(err); return; }
    const e = err != null && typeof err === 'object'
      ? err as { type?: unknown; status?: unknown; name?: unknown; code?: unknown; message?: unknown; stack?: unknown }
      : {} as Record<string, unknown>;
    if (e.type === 'entity.too.large') {
      res.status(413).json({ error: 'PAYLOAD_TOO_LARGE' }); return;
    }
    if (e.type === 'entity.parse.failed') {
      res.status(400).json({ error: 'INVALID_JSON' }); return;
    }
    if (isUnavailableError(err)) {
      log5xx(503, req, e);
      res.status(503).set('Retry-After', '1').json({ error: 'UNAVAILABLE' }); return;
    }
    if (typeof e.status === 'number' && e.status >= 400 && e.status < 500) {
      res.status(e.status).json({ error: 'BAD_REQUEST' }); return;
    }
    log5xx(500, req, e);
    res.status(500).json({ error: 'internal' });
  });

  return bundle;
}
