import Ajv, { ValidateFunction } from 'ajv';
import { logger } from '../logger';
import { SafeMessageError } from '../logging/safeError';

const ajv = new Ajv({ allErrors: false, strict: true });

export type ActionClass = 'read' | 'write' | 'destructive';

export interface ToolDef {
  actionClass: ActionClass;
  riskTier: 1 | 2 | 3;
  /** JSON Schema. Must be provided — missing schema fails closed. Every object node
   *  (type:'object' or having a 'properties' key) must set additionalProperties: false. */
  schema: Record<string, unknown>;
  /** If set, payload[resourceField] must be in resourceAllowlist. */
  resourceField?: string;
  /**
   * Template that builds a composite resource key from payload fields, e.g. "{owner}/{repo}".
   * Placeholders are resolved against the payload and the resulting string is checked against
   * resourceAllowlist.  Applied in addition to, or instead of, resourceField.
   */
  resourceKey?: string;
  /** Allowed values for resourceField or the resolved resourceKey. */
  resourceAllowlist?: string[];
  /** Whether PII fields are expected/permitted in this tool's payload. Default false. */
  piiAllowed?: boolean;
  /**
   * Top-level field names that may appear plaintext in payload_redacted.
   * Fields in resourceField and resourceKey placeholders are also auto-plain.
   * Plain string values still go through the PII detector and are tokenized on a hit.
   * Everything else (strings, numbers, booleans on unlisted fields) is tokenized.
   */
  auditPlainFields?: string[];
}

/**
 * True when the tool declares resourceKey or resourceField but its resourceAllowlist is
 * missing or empty, so resourceAllowlistRule blocks every call to it. Covers that case only:
 * a list whose entries can never match (e.g. "acme" for the key "{owner}/{repo}") also
 * blocks every call and is NOT detected. Shared by the boot warning and the approver
 * catalog flag; the rule also checks a missing or empty list itself, so it fails closed
 * even if this function changes.
 */
export function blocksEveryCall(def: ToolDef): boolean {
  const hasCheck = def.resourceKey !== undefined || def.resourceField !== undefined;
  return hasCheck && (!def.resourceAllowlist || def.resourceAllowlist.length === 0);
}

interface CompiledEntry {
  def: ToolDef;
  validate: ValidateFunction;
}

/**
 * Walks a JSON Schema recursively and throws if any object node
 * (type: 'object' or having a 'properties' key) lacks additionalProperties: false.
 * Guards against circular schema references with a WeakSet.
 */
function enforceAdditionalPropertiesFalse(
  schema: Record<string, unknown>,
  path: string,
  seen: WeakSet<object>,
): void {
  if (seen.has(schema)) return;
  seen.add(schema);

  const isObjectNode = schema.type === 'object' || 'properties' in schema;
  if (isObjectNode && schema.additionalProperties !== false) {
    throw new SafeMessageError(
      'a schema node is an object schema but is missing additionalProperties: false', { schemaPath: path },
    );
  }

  if (schema.properties && typeof schema.properties === 'object' && !Array.isArray(schema.properties)) {
    for (const [k, v] of Object.entries(schema.properties as Record<string, unknown>)) {
      if (v && typeof v === 'object' && !Array.isArray(v)) {
        enforceAdditionalPropertiesFalse(v as Record<string, unknown>, `${path}.properties.${k}`, seen);
      }
    }
  }

  if (schema.items && typeof schema.items === 'object' && !Array.isArray(schema.items)) {
    enforceAdditionalPropertiesFalse(schema.items as Record<string, unknown>, `${path}.items`, seen);
  }

  if (Array.isArray(schema.prefixItems)) {
    for (let i = 0; i < (schema.prefixItems as unknown[]).length; i++) {
      const sub = (schema.prefixItems as unknown[])[i];
      if (sub && typeof sub === 'object' && !Array.isArray(sub)) {
        enforceAdditionalPropertiesFalse(sub as Record<string, unknown>, `${path}.prefixItems.${i}`, seen);
      }
    }
  }

  for (const keyword of ['allOf', 'anyOf', 'oneOf'] as const) {
    if (Array.isArray(schema[keyword])) {
      const arr = schema[keyword] as unknown[];
      for (let i = 0; i < arr.length; i++) {
        const sub = arr[i];
        if (sub && typeof sub === 'object' && !Array.isArray(sub)) {
          enforceAdditionalPropertiesFalse(sub as Record<string, unknown>, `${path}.${keyword}.${i}`, seen);
        }
      }
    }
  }

  for (const keyword of ['$defs', 'definitions'] as const) {
    const defs = schema[keyword];
    if (defs && typeof defs === 'object' && !Array.isArray(defs)) {
      for (const [k, v] of Object.entries(defs as Record<string, unknown>)) {
        if (v && typeof v === 'object' && !Array.isArray(v)) {
          enforceAdditionalPropertiesFalse(v as Record<string, unknown>, `${path}.${keyword}.${k}`, seen);
        }
      }
    }
  }

  if (
    schema.additionalProperties &&
    typeof schema.additionalProperties === 'object' &&
    !Array.isArray(schema.additionalProperties)
  ) {
    enforceAdditionalPropertiesFalse(
      schema.additionalProperties as Record<string, unknown>,
      `${path}.additionalProperties`,
      seen,
    );
  }
}

/**
 * Walks a JSON Schema recursively and throws if any node is missing required
 * size bounds:
 *   - type:'string'  without maxLength
 *   - type:'array'   without maxItems
 *   - object node    without maxProperties
 *   - 'pattern' key  without maxLength on the same node
 *
 * This prevents unbounded payloads and ReDoS-class attacks against schemas
 * that use 'pattern'.
 */
function enforceBounds(
  schema: Record<string, unknown>,
  path: string,
  seen: WeakSet<object>,
): void {
  if (seen.has(schema)) return;
  seen.add(schema);

  if (schema.type === 'string' && schema.maxLength === undefined) {
    throw new SafeMessageError("a schema node has type 'string' but is missing maxLength", { schemaPath: path });
  }
  if (schema.pattern !== undefined && schema.maxLength === undefined) {
    throw new SafeMessageError("a schema node has 'pattern' but is missing maxLength", { schemaPath: path });
  }
  if (schema.type === 'array' && schema.maxItems === undefined) {
    throw new SafeMessageError("a schema node has type 'array' but is missing maxItems", { schemaPath: path });
  }
  const isObjectNode = schema.type === 'object' || 'properties' in schema;
  if (isObjectNode && schema.maxProperties === undefined) {
    throw new SafeMessageError('a schema node is an object schema but is missing maxProperties', { schemaPath: path });
  }

  if (schema.properties && typeof schema.properties === 'object' && !Array.isArray(schema.properties)) {
    for (const [k, v] of Object.entries(schema.properties as Record<string, unknown>)) {
      if (v && typeof v === 'object' && !Array.isArray(v)) {
        enforceBounds(v as Record<string, unknown>, `${path}.properties.${k}`, seen);
      }
    }
  }

  if (schema.items && typeof schema.items === 'object' && !Array.isArray(schema.items)) {
    enforceBounds(schema.items as Record<string, unknown>, `${path}.items`, seen);
  }

  if (Array.isArray(schema.prefixItems)) {
    for (let i = 0; i < (schema.prefixItems as unknown[]).length; i++) {
      const sub = (schema.prefixItems as unknown[])[i];
      if (sub && typeof sub === 'object' && !Array.isArray(sub)) {
        enforceBounds(sub as Record<string, unknown>, `${path}.prefixItems.${i}`, seen);
      }
    }
  }

  for (const keyword of ['allOf', 'anyOf', 'oneOf'] as const) {
    if (Array.isArray(schema[keyword])) {
      const arr = schema[keyword] as unknown[];
      for (let i = 0; i < arr.length; i++) {
        const sub = arr[i];
        if (sub && typeof sub === 'object' && !Array.isArray(sub)) {
          enforceBounds(sub as Record<string, unknown>, `${path}.${keyword}.${i}`, seen);
        }
      }
    }
  }

  for (const keyword of ['$defs', 'definitions'] as const) {
    const defs = schema[keyword];
    if (defs && typeof defs === 'object' && !Array.isArray(defs)) {
      for (const [k, v] of Object.entries(defs as Record<string, unknown>)) {
        if (v && typeof v === 'object' && !Array.isArray(v)) {
          enforceBounds(v as Record<string, unknown>, `${path}.${keyword}.${k}`, seen);
        }
      }
    }
  }
}

function deepFreeze<T>(val: T): T {
  if (val === null || typeof val !== 'object') return val;
  Object.freeze(val);
  for (const v of Object.values(val as object)) deepFreeze(v);
  return val;
}

/**
 * Instance-based tool catalog with no module-level mutable state.
 * Production code receives a ToolCatalog via dependency injection from createApp.
 * Tests instantiate their own ToolCatalog directly.
 */
export class ToolCatalog {
  private readonly entries = new Map<string, CompiledEntry>();

  /**
   * Registers a tool definition and compiles its schema once.
   * Throws if a tool with the same name is already registered.
   * Throws if the top-level schema is not type:'object' with additionalProperties:false,
   * or if any nested object node also lacks additionalProperties:false.
   */
  register(name: string, def: ToolDef): void {
    if (this.entries.has(name)) {
      throw new SafeMessageError('tool is already registered — duplicate registration is not allowed', { tool: name });
    }
    if (
      typeof def.schema !== 'object' ||
      def.schema === null ||
      def.schema.type !== 'object' ||
      def.schema.additionalProperties !== false
    ) {
      throw new SafeMessageError(
        "a tool's top-level schema must be { type: 'object', additionalProperties: false, ... }", { tool: name },
      );
    }
    enforceAdditionalPropertiesFalse(def.schema, `${name}.schema`, new WeakSet());
    enforceBounds(def.schema, `${name}.schema`, new WeakSet());
    const frozen = deepFreeze(structuredClone(def));
    const validate = ajv.compile(frozen.schema);
    this.entries.set(name, { def: frozen, validate });
  }

  /** Returns the tool definition or null for an unknown tool name. */
  lookup(name: string): ToolDef | null {
    return this.entries.get(name)?.def ?? null;
  }

  /** Returns the compiled AJV validator for a tool, or null if not registered. */
  getValidator(name: string): ValidateFunction | null {
    return this.entries.get(name)?.validate ?? null;
  }

  /** Clears all registered tools. For use in tests only. */
  clear(): void {
    this.entries.clear();
  }

  /** Returns all registered tools with their public definition. */
  listAll(): Array<{ name: string; def: ToolDef }> {
    return [...this.entries.entries()].map(([name, { def }]) => ({ name, def }));
  }

  /**
   * Logs a structured warning for every registered tool that declares
   * resourceField or resourceKey but has a missing or empty resourceAllowlist.
   * resourceAllowlistRule treats that as deny-all, so every call to such a tool is
   * blocked with BLOCKED_RESOURCE_NOT_ALLOWED until an allowlist is configured.
   * Call once at boot after all tools are registered.
   */
  warnIfMissingAllowlist(): void {
    const tools: string[] = [];
    for (const [name, { def }] of this.entries) {
      if (blocksEveryCall(def)) tools.push(name);
    }
    if (tools.length > 0) {
      logger.warn(
        { tools },
        'tools with resourceField/resourceKey but no resourceAllowlist: all calls to these tools will be blocked (BLOCKED_RESOURCE_NOT_ALLOWED) until an allowlist is configured',
      );
    }
  }
}

