export type ActionClass = 'read' | 'write' | 'destructive';

export interface ToolDef {
  actionClass: ActionClass;
  riskTier: 1 | 2 | 3;
}

const REGISTRY = new Map<string, ToolDef>();

/** Returns the tool definition or null for an unknown tool name. */
export function lookupTool(name: string): ToolDef | null {
  return REGISTRY.get(name) ?? null;
}

/** Registers (or overwrites) a tool definition. Used by connectors and tests. */
export function registerTool(name: string, def: ToolDef): void {
  REGISTRY.set(name, def);
}
