import express from 'express';
import type { GatewayConfig } from './config';
import { authenticate } from './auth/middleware';

export function createApp(config: GatewayConfig) {
  const app = express();
  app.use(express.json());

  app.get('/health', (_req, res) => { res.json({ ok: true }); });

  app.use(authenticate(config));

  return app;
}
