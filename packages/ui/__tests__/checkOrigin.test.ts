import { checkOrigin } from '@/lib/checkOrigin';
import type { NextRequest } from 'next/server';

function makeReq(headers: Record<string, string>): NextRequest {
  return {
    headers: {
      get: (name: string) => headers[name.toLowerCase()] ?? null,
    },
  } as unknown as NextRequest;
}

describe('checkOrigin', () => {
  const originalEnv = process.env.NEXT_PUBLIC_APP_URL;

  beforeEach(() => {
    process.env.NEXT_PUBLIC_APP_URL = 'http://localhost:3001';
  });

  afterEach(() => {
    process.env.NEXT_PUBLIC_APP_URL = originalEnv;
  });

  describe('Origin header (exact match)', () => {
    it('allows matching origin', () => {
      expect(checkOrigin(makeReq({ origin: 'http://localhost:3001' }))).toBe(true);
    });

    it('rejects different port', () => {
      expect(checkOrigin(makeReq({ origin: 'http://localhost:3002' }))).toBe(false);
    });

    it('rejects subdomain prefix attack', () => {
      expect(checkOrigin(makeReq({ origin: 'http://localhost:3001.evil.com' }))).toBe(false);
    });

    it('rejects https vs http mismatch', () => {
      expect(checkOrigin(makeReq({ origin: 'https://localhost:3001' }))).toBe(false);
    });
  });

  describe('Referer header fallback (origin comparison)', () => {
    it('allows matching referer with path', () => {
      expect(checkOrigin(makeReq({ referer: 'http://localhost:3001/queue' }))).toBe(true);
    });

    it('rejects prefix-spoofed referer — same host but longer port', () => {
      expect(checkOrigin(makeReq({ referer: 'http://localhost:30011/path' }))).toBe(false);
    });

    it('rejects prefix-spoofed referer — appended domain', () => {
      expect(checkOrigin(makeReq({ referer: 'http://localhost:3001.evil.com/x' }))).toBe(false);
    });

    it('rejects unparseable referer', () => {
      expect(checkOrigin(makeReq({ referer: 'not-a-url' }))).toBe(false);
    });

    it('rejects empty string referer', () => {
      expect(checkOrigin(makeReq({ referer: '' }))).toBe(false);
    });
  });

  describe('No headers', () => {
    it('rejects request with neither origin nor referer', () => {
      expect(checkOrigin(makeReq({}))).toBe(false);
    });
  });
});
