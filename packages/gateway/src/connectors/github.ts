/**
 * GitHub API connector.
 *
 * Minimum token scopes:
 *   get_issue:            issues:read (fine-grained) or public_repo/repo (classic PAT)
 *   create_pull_request:  pull_requests:write + contents:read (fine-grained) or repo (classic PAT)
 *   close_issue:          issues:write (fine-grained) or repo (classic PAT)
 *   classic PAT minimum:  repo
 */
import type { ConnectorResult, GitHubConnector } from './types';
import { sanitizeFailureMessage } from './sanitize';

const GITHUB_API = 'https://api.github.com';

type Payload = Record<string, unknown>;

function enc(s: string): string {
  return encodeURIComponent(String(s));
}

async function ghFetch(
  method: string,
  url: string,
  token: string,
  body: unknown | undefined,
  timeoutMs: number,
): Promise<ConnectorResult> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetch(url, {
      method,
      headers: {
        Authorization: `Bearer ${token}`,
        Accept: 'application/vnd.github+json',
        'X-GitHub-Api-Version': '2022-11-28',
        ...(body !== undefined ? { 'Content-Type': 'application/json' } : {}),
      },
      body: body !== undefined ? JSON.stringify(body) : undefined,
      signal: controller.signal,
    });
    clearTimeout(timer);
    const data: unknown = await res.json().catch(() => null);
    if (res.ok) return { ok: true, data };
    const transient = res.status >= 500;
    const ghMessage = (data as { message?: unknown } | null)?.message;
    const raw = typeof ghMessage === 'string' && ghMessage.length > 0 ? ghMessage : res.statusText;
    return {
      ok: false, transient, statusCode: res.status,
      message: sanitizeFailureMessage(raw) || `HTTP ${res.status}`,
    };
  } catch (err) {
    clearTimeout(timer);
    // Fixed text: raw network errors can carry internal hostnames or addresses.
    const timedOut = err instanceof Error && (err.name === 'AbortError' || err.name === 'TimeoutError');
    return { ok: false, transient: true, message: timedOut ? 'GitHub request timed out' : 'GitHub request failed' };
  }
}

export function createGitHubConnector(token: string, timeoutMs = 10_000): GitHubConnector {
  return {
    async call(toolName: string, payload: unknown): Promise<ConnectorResult> {
      const p = payload as Payload;
      switch (toolName) {
        case 'get_issue': {
          const owner  = enc(String(p['owner'] ?? ''));
          const repo   = enc(String(p['repo'] ?? ''));
          const number = enc(String(p['number'] ?? ''));
          return ghFetch('GET', `${GITHUB_API}/repos/${owner}/${repo}/issues/${number}`, token, undefined, timeoutMs);
        }
        case 'create_pull_request': {
          const owner = enc(String(p['owner'] ?? ''));
          const repo  = enc(String(p['repo'] ?? ''));
          return ghFetch('POST', `${GITHUB_API}/repos/${owner}/${repo}/pulls`, token, {
            title: p['title'],
            body:  p['body'],
            head:  p['head'],
            base:  p['base'],
          }, timeoutMs);
        }
        case 'close_issue': {
          const owner  = enc(String(p['owner'] ?? ''));
          const repo   = enc(String(p['repo'] ?? ''));
          const number = enc(String(p['number'] ?? ''));
          return ghFetch('PATCH', `${GITHUB_API}/repos/${owner}/${repo}/issues/${number}`, token, { state: 'closed' }, timeoutMs);
        }
        default:
          return { ok: false, transient: false, message: `createGitHubConnector: unknown tool '${toolName}'` };
      }
    },
  };
}
