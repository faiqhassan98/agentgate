import { readFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { canonicalize } from '../audit/canonical';
import { ToolCatalog } from './registry';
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

export interface LoadCatalogResult {
  version: string;
  /** Parsed catalog JSON, suitable for inserting into tool_catalogs.content. */
  content: CatalogFile;
  /** Instance-based catalog; pass this to createApp / createActionService. */
  catalog: ToolCatalog;
}

/**
 * Reads the JSON catalog at filePath, validates and registers every tool, and returns
 * the catalog_version (hex sha256 of canonical JSON), the parsed content, and an
 * injected ToolCatalog instance. Throws on any invalid definition — boot fails.
 *
 * catalog_version is computed from the raw parsed file so it is stable across
 * whitespace changes in the JSON source.
 */
export function loadCatalog(filePath: string): LoadCatalogResult {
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

  const catalog = new ToolCatalog();

  for (const entry of parsed.tools) {
    const def: ToolDef = {
      actionClass: entry.actionClass,
      riskTier: entry.riskTier,
      schema: entry.schema,
      resourceField: entry.resourceField,
      resourceAllowlist: entry.resourceAllowlist,
      piiAllowed: entry.piiAllowed,
    };
    catalog.register(entry.name, def);
  }

  const version = createHash('sha256')
    .update(canonicalize(parsed))
    .digest('hex');

  return { version, content: parsed, catalog };
}
