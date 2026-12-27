import { isSessionEndAnswer, markSessionEnded } from './sessionEnd';

export class FetchError extends Error {
  constructor(readonly status: number, readonly code: string | null) {
    super(code ? `${code} (HTTP ${status})` : `HTTP ${status}`);
    this.name = 'FetchError';
  }

  /** The UI's own sign-in has ended (not the gateway refusing the UI's token). */
  get sessionEnded(): boolean {
    return isSessionEndAnswer(this.status, this.code);
  }
}

/**
 * Throws FetchError on a non-2xx response so SWR reports it as an error, not
 * as empty data. The UI's own 401 UNAUTHENTICATED also marks the session ended.
 */
export async function assertOk(res: Response): Promise<Response> {
  if (res.ok) return res;
  let code: string | null = null;
  try {
    const body = await res.json() as { error?: unknown };
    if (typeof body.error === 'string') code = body.error;
  } catch { /* non-JSON error body */ }
  const error = new FetchError(res.status, code);
  // Deferred one task: SWR discards an error that arrives while it is paused,
  // so this request's own error must be recorded (and shown) first.
  if (error.sessionEnded) setTimeout(markSessionEnded, 0);
  throw error;
}

export async function fetchJson<T>(url: string): Promise<T> {
  const res = await assertOk(await fetch(url));
  return res.json() as Promise<T>;
}

const inFlight = new Map<string, Promise<unknown>>();

/**
 * fetchJson, but a request for a URL that is already on its way shares that
 * request instead of sending another. History and Audit poll page 1 on its
 * own and also hold it in their paged list; SWR doesn't dedupe between the
 * two, and every request counts against the gateway's per-actor limit.
 */
export function fetchJsonShared<T>(url: string): Promise<T> {
  const pending = inFlight.get(url);
  if (pending) return pending as Promise<T>;
  const p = fetchJson<T>(url).finally(() => { inFlight.delete(url); });
  inFlight.set(url, p);
  return p;
}
