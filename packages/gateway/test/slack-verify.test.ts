import { createHmac } from 'node:crypto';
import { verifySlackRequest } from '../src/connectors/slack/verify';

const SECRET = 'test-slack-signing-secret-1234567890ab';
const PREV_SECRET = 'old-slack-signing-secret-older-xyzab';

function makeSignature(body: string, timestamp: number, secret: string): string {
  const base = `v0:${timestamp}:${body}`;
  return `v0=${createHmac('sha256', secret).update(base).digest('hex')}`;
}

const NOW = 1700000000;
const BODY = Buffer.from('payload=%7B%22type%22%3A%22block_actions%22%7D', 'utf8');
const BODY_STR = BODY.toString('utf8');

describe('verifySlackRequest', () => {
  it('accepts a valid request', () => {
    const ts = String(NOW);
    const sig = makeSignature(BODY_STR, NOW, SECRET);
    expect(verifySlackRequest(BODY, ts, sig, SECRET, undefined, NOW)).toBe(true);
  });

  it('rejects a request with wrong secret', () => {
    const ts = String(NOW);
    const sig = makeSignature(BODY_STR, NOW, 'wrong-secret-wrong-secret-wrong-secret!!');
    expect(verifySlackRequest(BODY, ts, sig, SECRET, undefined, NOW)).toBe(false);
  });

  it('rejects a request with tampered body', () => {
    const ts = String(NOW);
    const sig = makeSignature(BODY_STR, NOW, SECRET);
    const tamperedBody = Buffer.from('payload=tampered', 'utf8');
    expect(verifySlackRequest(tamperedBody, ts, sig, SECRET, undefined, NOW)).toBe(false);
  });

  it('rejects a timestamp older than 300 seconds', () => {
    const oldTs = String(NOW - 301);
    const sig = makeSignature(BODY_STR, NOW - 301, SECRET);
    expect(verifySlackRequest(BODY, oldTs, sig, SECRET, undefined, NOW)).toBe(false);
  });

  it('rejects a timestamp more than 300 seconds in the future', () => {
    const futureTs = String(NOW + 301);
    const sig = makeSignature(BODY_STR, NOW + 301, SECRET);
    expect(verifySlackRequest(BODY, futureTs, sig, SECRET, undefined, NOW)).toBe(false);
  });

  it('accepts a timestamp exactly at the 300-second boundary (not stale)', () => {
    const ts = String(NOW - 300);
    const sig = makeSignature(BODY_STR, NOW - 300, SECRET);
    expect(verifySlackRequest(BODY, ts, sig, SECRET, undefined, NOW)).toBe(true);
  });

  it('rejects a non-integer timestamp', () => {
    const sig = makeSignature(BODY_STR, NOW, SECRET);
    expect(verifySlackRequest(BODY, 'not-a-number', sig, SECRET, undefined, NOW)).toBe(false);
  });

  it('accepts a request signed with the previous secret (rotation grace window)', () => {
    const ts = String(NOW);
    const sig = makeSignature(BODY_STR, NOW, PREV_SECRET);
    expect(verifySlackRequest(BODY, ts, sig, SECRET, PREV_SECRET, NOW)).toBe(true);
  });

  it('rejects a request signed with the previous secret when prev is not provided', () => {
    const ts = String(NOW);
    const sig = makeSignature(BODY_STR, NOW, PREV_SECRET);
    expect(verifySlackRequest(BODY, ts, sig, SECRET, undefined, NOW)).toBe(false);
  });

  it('uses real clock when nowSecs is omitted (smoke test — just runs without throwing)', () => {
    const ts = String(Math.floor(Date.now() / 1000));
    const sig = makeSignature(BODY_STR, Number(ts), SECRET);
    expect(verifySlackRequest(BODY, ts, sig, SECRET)).toBe(true);
  });
});
