/**
 * Tools whose every call the gateway blocks (BLOCKED_RESOURCE_NOT_ALLOWED): they name a
 * resource to check but have no allowed resources. The approver catalog sends this as
 * blocked_no_allowlist; the allowlist itself is never sent. An older gateway sends no
 * flag, and then no tool is reported blocked.
 */
export interface BlockedFlag { name: string; blocked_no_allowlist?: unknown }

export function isBlockedTool(t: BlockedFlag): boolean {
  return t.blocked_no_allowlist === true;
}

export function blockedToolNames(tools: readonly BlockedFlag[]): string[] {
  return tools.filter(isBlockedTool).map(t => t.name);
}

/** Banner wording around the tool names, for one tool or several. */
export function blockedBannerText(count: number): { lead: string; tail: string } {
  return count === 1
    ? {
      lead: 'Every call to this tool is blocked, reads included, because it has no allowed resources:',
      tail: 'Add allowed resources for it in the tool catalog to let calls through.',
    }
    : {
      lead: 'Every call to these tools is blocked, reads included, because they have no allowed resources:',
      tail: 'Add allowed resources for them in the tool catalog to let calls through.',
    };
}

/** Short label and note for the System page's Tools table. */
export const BLOCKED_TOOL_LABEL = 'Every call blocked';
export const BLOCKED_TOOL_NOTE = 'No allowed resources in the tool catalog, so every call is blocked, reads included.';
