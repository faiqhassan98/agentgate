import express from 'express';
import type { Request, Response, NextFunction } from 'express';
import type { Pool } from 'pg';
import type { GatewayConfig } from './config';
import { authenticate } from './auth/middleware';
import { EnvTokenIdentityProvider } from './auth/identity';
import type { IdentityProvider } from './auth/identity';
import { isUnavailableError } from './db/pool';
import { actionsRouter } from './routes/actions';
import { approvalRouter } from './routes/approval';
import { createActionService } from './services/ActionService';
import { createApprovalService } from './services/ApprovalService';
import { createPolicyEngine } from './policy/engine';
import type { ToolCatalog } from './tools/registry';
import type { PolicyFn } from './policy/types';
import type { Clock } from './clock';
import { preAuthAdmission } from './middleware/admission';
import { createActorThrottle } from './middleware/actorThrottle';

export function createApp(
  config: GatewayConfig,
  pool: Pool,
  catalog: ToolCatalog,
  policy?: PolicyFn,
  clock?: Clock,
  idp?: IdentityProvider,
): express.Application {
  const resolvedPolicy = policy ?? createPolicyEngine(config, catalog);
  const actionService  = createActionService(pool, config, resolvedPolicy, catalog, clock);
  const approvalService = createApprovalService(pool, config, clock);

  const app = express();

  app.disable('x-powered-by');

  // /health is registered first so it is exempt from admission and auth.
  app.get('/health', (_req, res) => { res.json({ ok: true }); });

  // Pre-auth: reject oversized or non-JSON bodies before reading them.
  app.use(preAuthAdmission());

  // Authentication and throttling must run before the body is parsed so that
  // an unauthenticated request with a malformed body returns 401, not 400/413.
  app.use(authenticate(idp ?? new EnvTokenIdentityProvider(config)));

  // Post-auth: per-actor in-flight limit and token bucket.
  app.use(createActorThrottle({
    maxInFlightPerActor: config.maxInFlightPerActor,
    bucketCapacity: config.rateBucketCapacity,
    bucketRefillPerSec: config.rateBucketRefillPerSec,
  }));

  app.use(express.json({ limit: '300kb' }));

  app.use('/actions',  actionsRouter(actionService));
  app.use('/approval', approvalRouter(approvalService));

  // eslint-disable-next-line @typescript-eslint/no-unused-vars
  app.use((err: { type?: string; status?: number; message?: string; code?: string }, _req: Request, res: Response, next: NextFunction) => {
    if (res.headersSent) { next(err); return; }
    if (err.type === 'entity.too.large') {
      res.status(413).json({ error: 'PAYLOAD_TOO_LARGE' }); return;
    }
    if (err.type === 'entity.parse.failed') {
      res.status(400).json({ error: 'INVALID_JSON' }); return;
    }
    // pg statement_timeout (57014), lock_timeout (55P03), or pool connection timeout
    if (isUnavailableError(err)) {
      res.status(503).json({ error: 'UNAVAILABLE' }); return;
    }
    if (typeof err.status === 'number' && err.status >= 400 && err.status < 500) {
      res.status(err.status).json({ error: 'BAD_REQUEST' }); return;
    }
    res.status(500).json({ error: 'internal' });
  });

  return app;
}
