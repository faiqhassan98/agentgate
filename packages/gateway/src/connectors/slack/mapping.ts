/**
 * Parses SLACK_APPROVER_MAP=U12345:approver-001,U67890:approver-002 into a lookup map,
 * and resolves a Slack user ID to a gateway identity ID.
 */
export function parseApproverMap(raw: string): Map<string, string> {
  const map = new Map<string, string>();
  if (!raw) return map;
  for (const entry of raw.split(',')) {
    const colonIdx = entry.indexOf(':');
    if (colonIdx === -1) {
      throw new Error(`SLACK_APPROVER_MAP: malformed entry '${entry}' (expected slackUserId:identityId)`);
    }
    const slackId = entry.slice(0, colonIdx).trim();
    const identityId = entry.slice(colonIdx + 1).trim();
    if (!slackId || !identityId) {
      throw new Error(`SLACK_APPROVER_MAP: empty slackUserId or identityId in '${entry}'`);
    }
    map.set(slackId, identityId);
  }
  return map;
}

export function resolveApprover(map: Map<string, string>, slackUserId: string): string | undefined {
  return map.get(slackUserId);
}
