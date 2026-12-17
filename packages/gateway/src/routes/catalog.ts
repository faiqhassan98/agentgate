import express from 'express';
import { requireRole } from '../auth/middleware';
import type { ToolCatalog } from '../tools/registry';

export function catalogRouter(catalogVersion: string | undefined, catalog: ToolCatalog): express.Router {
  const router = express.Router();

  router.get('/', requireRole('approver'), (_req, res): void => {
    const tools = catalog.listAll().map(({ name, def }) => ({
      name,
      action_class: def.actionClass,
      risk_tier:    def.riskTier,
      schema:       def.schema,
    }));
    res.setHeader('Cache-Control', 'no-store');
    res.status(200).json({
      catalog_version: catalogVersion ?? null,
      tools,
    });
  });

  return router;
}
