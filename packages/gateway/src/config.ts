import { timingSafeEqual, createHash } from 'node:crypto';

export interface GatewayConfig {
  agentId: string;
  agentTokenHash: Buffer;
  approverId: string;
  approverTokenHash: Buffer;
  auditHmacKey: string;
  payloadEncryptionKey: Buffer; // 32 bytes
  databaseUrl: string;
  defaultTtlSeconds: number;
}

function hashToken(token: string): Buffer {
  return createHash('sha256').update(token).digest();
}

/** Loads and validates all required env vars. Throws on any problem. */
export function loadConfig(): GatewayConfig {
  const required = [
    'AGENT_ID', 'AGENT_TOKEN',
    'APPROVER_ID', 'APPROVER_TOKEN',
    'AUDIT_HMAC_KEY', 'PAYLOAD_ENCRYPTION_KEY',
    'DATABASE_URL',
  ] as const;

  const get = (k: string): string => (process.env[k] ?? '').trim();

  const missing = required.filter(k => !get(k));
  if (missing.length) throw new Error(`Missing required env vars: ${missing.join(', ')}`);

  const agentId       = get('AGENT_ID');
  const agentToken    = get('AGENT_TOKEN');
  const approverId    = get('APPROVER_ID');
  const approverToken = get('APPROVER_TOKEN');
  const auditHmacKey  = get('AUDIT_HMAC_KEY');
  const encKeyHex     = get('PAYLOAD_ENCRYPTION_KEY');
  const databaseUrl   = get('DATABASE_URL');

  if (agentToken.length < 32) throw new Error('AGENT_TOKEN must be at least 32 characters');
  if (approverToken.length < 32) throw new Error('APPROVER_TOKEN must be at least 32 characters');
  if (auditHmacKey.length < 32) throw new Error('AUDIT_HMAC_KEY must be at least 32 characters');
  if (agentToken === approverToken) throw new Error('AGENT_TOKEN and APPROVER_TOKEN must differ');
  if (agentId === approverId) throw new Error('AGENT_ID and APPROVER_ID must differ');
  if (!/^[0-9a-fA-F]{64}$/.test(encKeyHex)) throw new Error('PAYLOAD_ENCRYPTION_KEY must be 64 hex chars (32 bytes)');

  const ttlRaw = get('TTL_DEFAULT_SECONDS');
  const defaultTtlSeconds = ttlRaw ? Number(ttlRaw) : 300;
  if (!Number.isInteger(defaultTtlSeconds) || defaultTtlSeconds <= 0) {
    throw new Error('TTL_DEFAULT_SECONDS must be a positive integer');
  }

  return {
    agentId, agentTokenHash: hashToken(agentToken),
    approverId, approverTokenHash: hashToken(approverToken),
    auditHmacKey, payloadEncryptionKey: Buffer.from(encKeyHex, 'hex'),
    databaseUrl, defaultTtlSeconds,
  };
}

export function checkToken(incoming: string, storedHash: Buffer): boolean {
  const inHash = createHash('sha256').update(incoming).digest();
  return timingSafeEqual(inHash, storedHash);
}
