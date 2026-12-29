import { readFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { canonicalize } from '../audit/canonical';
import { ToolCatalog } from './registry';
import type { ToolDef, ActionClass } from './registry';
import { SafeMessageError, loggedPath } from '../logging/safeError';

interface CatalogEntry {
  name: string;
  actionClass: ActionClass;
  riskTier: 1 | 2 | 3;
  schema: Record<string, unknown>;
  resourceField?: string;
  resourceKey?: string;
  resourceAllowlist?: string[];
  piiAllowed?: boolean;
  auditPlainFields?: string[];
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

// Each slash-separated segment of a resourceAllowlist entry must match this.
// The negative lookahead rejects "." and ".." while allowing names that contain dots.
const RESOURCE_SEGMENT_RE = /^(?!\.\.?$)[A-Za-z0-9._-]+$/;

/**
 * Reads the JSON catalog at filePath, validates and registers every tool, and returns
 * the catalog_version (hex sha256 of canonical JSON), the parsed content, and an
 * injected ToolCatalog instance. Throws on any invalid definition — boot fails.
 *
 * catalog_version is computed from the raw parsed file so it is stable across
 * whitespace changes in the JSON source.
 */
export function loadCatalog(filePath: string): LoadCatalogResult {
  let raw: string;
  try {
    raw = readFileSync(filePath, 'utf8');
  } catch (e) {
    // The fs error's message quotes the path unbounded; log it through loggedPath instead.
    const code = (e as { code?: unknown }).code;
    throw new SafeMessageError('loadCatalog: cannot read the catalog file', {
      path: loggedPath(filePath), ...(typeof code === 'string' ? { code } : {}),
    });
  }
  let parsed: CatalogFile;
  try {
    parsed = JSON.parse(raw) as CatalogFile;
  } catch (e) {
    throw new SafeMessageError('loadCatalog: the catalog file is not valid JSON', { path: loggedPath(filePath) });
  }

  if (!parsed || !Array.isArray(parsed.tools) || parsed.tools.length === 0) {
    throw new SafeMessageError("loadCatalog: the catalog must have a non-empty 'tools' array", { path: loggedPath(filePath) });
  }

  const catalog = new ToolCatalog();

  for (const entry of parsed.tools) {
    const def: ToolDef = {
      actionClass: entry.actionClass,
      riskTier: entry.riskTier,
      schema: entry.schema,
      resourceField: entry.resourceField,
      resourceKey: entry.resourceKey,
      resourceAllowlist: entry.resourceAllowlist,
      piiAllowed: entry.piiAllowed,
      auditPlainFields: entry.auditPlainFields,
    };
    catalog.register(entry.name, def);
  }

  // Boot guard: validate every resourceAllowlist entry's path segments.
  for (const entry of parsed.tools) {
    for (const [position, allowedValue] of (entry.resourceAllowlist ?? []).entries()) {
      for (const segment of allowedValue.split('/')) {
        if (segment.length === 0 || !RESOURCE_SEGMENT_RE.test(segment)) {
          throw new SafeMessageError(
            'loadCatalog: a resourceAllowlist entry contains an invalid segment' +
            ' — segments must match ^(?!\\.\\.\\.?$)[A-Za-z0-9._-]+$',
            { tool: entry.name, allowlistEntry: position + 1 },
          );
        }
      }
    }
  }

  // Boot guard: auditPlainFields must reference existing top-level schema property names.
  for (const entry of parsed.tools) {
    if (!entry.auditPlainFields || entry.auditPlainFields.length === 0) continue;
    const schemaProps = entry.schema.properties;
    if (!schemaProps || typeof schemaProps !== 'object' || Array.isArray(schemaProps)) continue;
    const propKeys = Object.keys(schemaProps as Record<string, unknown>);
    for (const fieldName of entry.auditPlainFields) {
      if (!propKeys.includes(fieldName)) {
        throw new SafeMessageError(
          'loadCatalog: an auditPlainFields entry is not in schema.properties', { tool: entry.name, field: fieldName },
        );
      }
    }
  }

  // Boot guard: every write or destructive tool must declare BOTH a resourceAllowlist
  // AND a resourceKey or resourceField so resource-scope is always explicit and
  // testable.  Read tools without a resourceField or resourceKey are exempt.
  for (const entry of parsed.tools) {
    if (entry.actionClass === 'write' || entry.actionClass === 'destructive') {
      if (entry.resourceAllowlist === undefined) {
        throw new SafeMessageError(
          'loadCatalog: write and destructive tools must declare a resourceAllowlist (an explicit resource scope)',
          { tool: entry.name, actionClass: entry.actionClass },
        );
      }
      if (entry.resourceKey === undefined && entry.resourceField === undefined) {
        throw new SafeMessageError(
          'loadCatalog: write and destructive tools must declare a resourceKey or resourceField' +
          ' — a resourceAllowlist alone cannot be enforced without a key to check',
          { tool: entry.name, actionClass: entry.actionClass },
        );
      }
    }
  }

  const version = createHash('sha256')
    .update(canonicalize(parsed))
    .digest('hex');

  return { version, content: parsed, catalog };
}
