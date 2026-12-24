/**
 * Full page load: drops the client router cache and SWR's in-memory data,
 * which a client-side push would keep. Its own module so tests can mock it.
 */
export function hardNavigate(url: string): void {
  window.location.assign(url);
}
