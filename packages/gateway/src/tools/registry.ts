import Ajv, { ValidateFunction } from 'ajv';

const ajv = new Ajv({ allErrors: true, strict: true });

export type ActionClass = 'read' | 'write' | 'destructive';

export interface ToolDef {
  actionClass: ActionClass;
  riskTier: 1 | 2 | 3;
  /** JSON Schema with additionalProperties: false. Required — missing schema fails closed. */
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

const REGISTRY = new Map<string, CompiledEntry>();

/** Returns the tool definition or null for an unknown tool name. */
export function lookupTool(name: string): ToolDef | null {
  return REGISTRY.get(name)?.def ?? null;
}

/** Returns the compiled AJV validator for a tool, or null if not registered. */
export function getValidator(name: string): ValidateFunction | null {
  return REGISTRY.get(name)?.validate ?? null;
}

/** Registers (or overwrites) a tool definition and compiles its schema once. */
export function registerTool(name: string, def: ToolDef): void {
  const validate = ajv.compile(def.schema);
  REGISTRY.set(name, { def, validate });
}
