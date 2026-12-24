export class FetchError extends Error {
  constructor(readonly status: number, readonly code: string | null) {
    super(code ? `${code} (HTTP ${status})` : `HTTP ${status}`);
    this.name = 'FetchError';
  }
}

/** Throws FetchError on a non-2xx response so SWR reports it as an error, not as empty data. */
export async function assertOk(res: Response): Promise<Response> {
  if (res.ok) return res;
  let code: string | null = null;
  try {
    const body = await res.json() as { error?: unknown };
    if (typeof body.error === 'string') code = body.error;
  } catch { /* non-JSON error body */ }
  throw new FetchError(res.status, code);
}

export async function fetchJson<T>(url: string): Promise<T> {
  const res = await assertOk(await fetch(url));
  return res.json() as Promise<T>;
}
