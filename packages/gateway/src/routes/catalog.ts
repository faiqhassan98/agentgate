import express from 'express';
import { blocksEveryCall, type ToolCatalog } from '../tools/registry';

export function catalogRouter(catalogVersion: string | undefined, catalog: ToolCatalog): express.Router {
  const router = express.Router();

  router.get('/', (req, res): void => {
    const role = req.identity?.role;
    if (role !== 'approver' && role !== 'agent') {
      res.status(403).json({ error: 'Forbidden' });
      return;
    }
    res.setHeader('Cache-Control', 'no-store');

    if (role === 'agent') {
      // Agents get only what they need to build a call: no risk tiers, allowlists or config.
      res.status(200).json({
        tools: catalog.listAll().map(({ name, def }) => ({
          name,
          action_class: def.actionClass,
          schema:       def.schema,
        })),
      });
      return;
    }

    res.status(200).json({
      catalog_version: catalogVersion ?? null,
      tools: catalog.listAll().map(({ name, def }) => ({
        name,
        action_class: def.actionClass,
        risk_tier:    def.riskTier,
        schema:       def.schema,
        // Whether the resource allowlist blocks every call; the allowlist itself is never sent.
        blocked_no_allowlist: blocksEveryCall(def),
      })),
    });
  });

  return router;
}
