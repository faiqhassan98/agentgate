import { readFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { canonicalize } from '../audit/canonical';
import { registerTool } from './registry';
import type { ToolDef, ActionClass } from './registry';

interface CatalogEntry {
  name: string;
  actionClass: ActionClass;
  riskTier: 1 | 2 | 3;
  schema: Record<string, unknown>;
  resourceField?: string;
  resourceAllowlist?: string[];
  piiAllowed?: boolean;
}

interface CatalogFile {
  tools: CatalogEntry[];
}

/**
 * Reads the JSON catalog at filePath, validates and registers every tool via
 * registerTool (throws on any invalid definition — boot fails), and returns
 * the catalog_version: hex(sha256(canonical(parsed file))).
 *
 * catalog_version is computed from the raw parsed file so it is stable across
 * whitespace changes in the JSON source.
 */
export function loadCatalog(filePath: string): string {
  const raw = readFileSync(filePath, 'utf8');
  let parsed: CatalogFile;
  try {
    parsed = JSON.parse(raw) as CatalogFile;
  } catch (e) {
    throw new Error(`loadCatalog: invalid JSON in ${filePath}: ${(e as Error).message}`);
  }

  if (!parsed || !Array.isArray(parsed.tools) || parsed.tools.length === 0) {
    throw new Error(`loadCatalog: catalog at ${filePath} must have a non-empty 'tools' array`);
  }

  for (const entry of parsed.tools) {
    const def: ToolDef = {
      actionClass: entry.actionClass,
      riskTier: entry.riskTier,
      schema: entry.schema,
      resourceField: entry.resourceField,
      resourceAllowlist: entry.resourceAllowlist,
      piiAllowed: entry.piiAllowed,
    };
    registerTool(entry.name, def);
  }

  const catalogVersion = createHash('sha256')
    .update(canonicalize(parsed))
    .digest('hex');

  return catalogVersion;
}
