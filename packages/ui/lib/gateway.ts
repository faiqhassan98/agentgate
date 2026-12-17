const GATEWAY_URL = process.env.GATEWAY_URL ?? 'http://localhost:3000';
const APPROVER_TOKEN = process.env.APPROVER_TOKEN ?? '';

export async function gatewayFetch(
  path: string,
  init?: RequestInit,
): Promise<Response> {
  const url = `${GATEWAY_URL}${path}`;
  return fetch(url, {
    ...init,
    headers: {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${APPROVER_TOKEN}`,
      ...(init?.headers ?? {}),
    },
    cache: 'no-store',
  });
}
