import Ajv, { ValidateFunction } from 'ajv';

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
  /** Allowed values for resourceField. Required when resourceField is set. */
  resourceAllowlist?: string[];
  /** Whether PII fields are expected/permitted in this tool's payload. Default false. */
  piiAllowed?: boolean;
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
    throw new Error(
      `Schema node at '${path}' is an object schema but is missing additionalProperties: false`,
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
        enforceAdditionalPropertiesFalse(sub as Record<string, unknown>, `${path}.prefixItems[${i}]`, seen);
      }
    }
  }

  for (const keyword of ['allOf', 'anyOf', 'oneOf'] as const) {
    if (Array.isArray(schema[keyword])) {
      const arr = schema[keyword] as unknown[];
      for (let i = 0; i < arr.length; i++) {
        const sub = arr[i];
        if (sub && typeof sub === 'object' && !Array.isArray(sub)) {
          enforceAdditionalPropertiesFalse(sub as Record<string, unknown>, `${path}.${keyword}[${i}]`, seen);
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
      throw new Error(`tool('${name}') is already registered — duplicate registration is not allowed`);
    }
    if (
      typeof def.schema !== 'object' ||
      def.schema === null ||
      def.schema.type !== 'object' ||
      def.schema.additionalProperties !== false
    ) {
      throw new Error(
        `tool('${name}') top-level schema must be { type: 'object', additionalProperties: false, ... }` +
        ` — got type=${JSON.stringify(def.schema?.type)}, additionalProperties=${JSON.stringify((def.schema as Record<string,unknown>)?.additionalProperties)}`,
      );
    }
    enforceAdditionalPropertiesFalse(def.schema, `tool('${name}').schema`, new WeakSet());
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
}

// ---------------------------------------------------------------------------
// Module-level convenience shims — for use in tests only.
// Production code receives an injected ToolCatalog via createApp/createActionService.
// ---------------------------------------------------------------------------

const _defaultCatalog = new ToolCatalog();

/** @deprecated Use an injected ToolCatalog in production code. Test helper only. */
export function registerTool(name: string, def: ToolDef): void { _defaultCatalog.register(name, def); }
/** @deprecated Use an injected ToolCatalog in production code. Test helper only. */
export function lookupTool(name: string): ToolDef | null { return _defaultCatalog.lookup(name); }
/** @deprecated Use an injected ToolCatalog in production code. Test helper only. */
export function getValidator(name: string): ValidateFunction | null { return _defaultCatalog.getValidator(name); }
/** @deprecated Use an injected ToolCatalog in production code. Test helper only. */
export function clearRegistry(): void { _defaultCatalog.clear(); }
