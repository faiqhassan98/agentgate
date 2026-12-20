import { createHmac, timingSafeEqual } from 'node:crypto';

/**
 * Verifies a Slack interactive payload signature.
 * Returns true only if the HMAC-SHA256 matches at least one of the provided secrets
 * AND the timestamp is within 300 seconds of nowSecs (replay guard).
 */
export function verifySlackRequest(
  rawBody: Buffer,
  timestamp: string,
  signature: string,
  signingSecret: string,
  signingSecretPrev?: string,
  nowSecs?: number,
): boolean {
  const now = nowSecs ?? Math.floor(Date.now() / 1000);
  const tsNum = Number(timestamp);
  if (!Number.isInteger(tsNum) || Math.abs(now - tsNum) > 300) return false;

  const baseString = `v0:${timestamp}:${rawBody.toString('utf8')}`;
  const secrets = signingSecretPrev
    ? [signingSecret, signingSecretPrev]
    : [signingSecret];

  for (const secret of secrets) {
    const expected = `v0=${createHmac('sha256', secret).update(baseString).digest('hex')}`;
    // Both strings are v0=<64-hex-chars> = 71 chars; length equality is a cheap short-circuit.
    if (signature.length === expected.length) {
      if (timingSafeEqual(Buffer.from(signature, 'utf8'), Buffer.from(expected, 'utf8'))) {
        return true;
      }
    }
  }
  return false;
}
