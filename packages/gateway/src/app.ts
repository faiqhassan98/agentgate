import express from 'express';
import type { Request, Response, NextFunction } from 'express';
import type { Pool } from 'pg';
import type { GatewayConfig } from './config';
import { authenticate } from './auth/middleware';
import { actionsRouter } from './routes/actions';
import { approvalRouter } from './routes/approval';
import type { PolicyFn } from './routes/actions';

export function createApp(config: GatewayConfig, pool?: Pool, policy?: PolicyFn): express.Application {
  const app = express();

  // 300 KB hard limit; body-parser emits 'entity.too.large' on overflow
  app.use(express.json({ limit: '300kb' }));

  app.get('/health', (_req, res) => { res.json({ ok: true }); });

  app.use(authenticate(config));

  if (pool) {
    app.use('/actions', actionsRouter(pool, config, policy));
    app.use('/approval', approvalRouter(pool, config));
  }

  // Final error middleware (item 18)
  // eslint-disable-next-line @typescript-eslint/no-unused-vars
  app.use((err: { type?: string; status?: number }, _req: Request, res: Response, _next: NextFunction) => {
    if (err.type === 'entity.too.large') {
      res.status(413).json({ error: 'PAYLOAD_TOO_LARGE' });
      return;
    }
    res.status(500).json({ error: 'internal' });
  });

  return app;
}
