import express from 'express';
import type { Request, Response, NextFunction } from 'express';
import type { Pool } from 'pg';
import type { GatewayConfig } from './config';
import { authenticate } from './auth/middleware';
import { actionsRouter } from './routes/actions';
import { approvalRouter } from './routes/approval';
import { createActionService } from './services/ActionService';
import { createApprovalService } from './services/ApprovalService';
import { createPolicyEngine } from './policy/engine';
import type { PolicyFn } from './policy/types';

export function createApp(config: GatewayConfig, pool: Pool, policy?: PolicyFn): express.Application {
  const resolvedPolicy = policy ?? createPolicyEngine(config);
  const actionService  = createActionService(pool, config, resolvedPolicy);
  const approvalService = createApprovalService(pool, config);

  const app = express();

  app.disable('x-powered-by');

  app.use(express.json({ limit: '300kb' }));

  app.get('/health', (_req, res) => { res.json({ ok: true }); });

  app.use(authenticate(config));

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
    // pg statement_timeout (57014) or lock_timeout (55P03), or pool connect timeout
    if (err.code === '57014' || err.code === '55P03' || err.message === 'timeout expired') {
      res.status(503).json({ error: 'UNAVAILABLE' }); return;
    }
    if (typeof err.status === 'number' && err.status >= 400 && err.status < 500) {
      res.status(err.status).json({ error: 'BAD_REQUEST' }); return;
    }
    res.status(500).json({ error: 'internal' });
  });

  return app;
}
