import { timingSafeEqual, createHash } from 'node:crypto';

// ---- Key ring ---------------------------------------------------------------

/** A set of named keys with one designated active key for new writes. */
export interface KeyRing<T> {
  keys: Map<string, T>;
  activeKeyId: string;
}

/** Creates a single-key ring. Convenience for tests that don't need key rotation. */
export function makeKeyRing<T>(key: T, id = 'k1'): KeyRing<T> {
  return { keys: new Map([[id, key]]), activeKeyId: id };
}

/** Active key for the ring; throws if the active ID is somehow absent (config bug). */
export function activeKey<T>(ring: KeyRing<T>): T {
  const k = ring.keys.get(ring.activeKeyId);
  if (k === undefined) throw new Error(`key ring: active key ID '${ring.activeKeyId}' not found`);
  return k;
}

const KEY_ID_RE = /^[A-Za-z0-9_-]{1,32}$/;

// ---- GatewayConfig ----------------------------------------------------------

export interface GatewayConfig {
  agentId: string;
  agentTokenHash: Buffer;
  approverId: string;
  approverTokenHash: Buffer;
  auditHmacKeys: KeyRing<string>;
  payloadKeys: KeyRing<Buffer>;
  databaseUrl: string;
  defaultTtlSeconds: number;
  /** Confidence threshold below which advisorySignalRule escalates. Default 0.8. */
  advisoryThreshold: number;
  /**
   * sha256 of the canonical validated catalog. Set by loadCatalog() at startup.
   * Undefined when tools are registered manually (e.g. in tests).
   */
  catalogVersion?: string;
  /** pg Pool max connections (DB_POOL_MAX, default 20). */
  dbPoolMax: number;
  /**
   * Max concurrent in-flight requests per actor (MAX_INFLIGHT_PER_ACTOR, default 5).
   * Validated at boot to be below half of dbPoolMax so a single actor cannot
   * saturate the connection pool.  Limits are per-process; DB caps remain the
   * global truth across all gateway instances.
   */
  maxInFlightPerActor: number;
  /** Token bucket capacity per actor (RATE_BUCKET_CAPACITY, default 20). */
  rateBucketCapacity: number;
  /** Token bucket refill rate in tokens/sec per actor (RATE_REFILL_PER_SEC, default 10). */
  rateBucketRefillPerSec: number;
  /** Expiry sweeper poll interval in ms (EXPIRY_SWEEP_INTERVAL_MS, default 5000, min 1000). */
  sweeperIntervalMs: number;
  /** Expiry sweeper batch size (EXPIRY_SWEEP_BATCH_SIZE, default 100, range 1..1000). */
  sweeperBatchSize: number;
  /** Seconds before an executing run is marked outcome_unknown (EXECUTING_STALE_SECONDS, default 300, min 30). */
  executingStaleSeconds: number;
  /** Days to retain terminal runs before purge (RETENTION_DAYS, default 30, min 1). */
  retentionDays: number;
  /** Number of trusted reverse-proxy hops for req.ip (TRUST_PROXY_HOPS, default 0 = off). */
  trustProxyHops: number;
  /** Max auth-failure tokens per IP before 429 (AUTH_FAIL_BURST, default 10). */
  authFailBurst: number;
  /** Auth-failure token refill rate per minute per IP (AUTH_FAIL_PER_MIN, default 30). */
  authFailPerMin: number;
  /** Send Strict-Transport-Security header (HSTS=on, default false). */
  hsts: boolean;
  /**
   * HMAC-SHA256 key for payload_redacted tokenization (REDACTION_HMAC_KEY, >= 32 chars).
   * Must differ from every AUDIT_HMAC_KEYS value. Rotating this key changes all tokens
   * — existing audit rows will not correlate with new ones after a rotation.
   */
  redactionHmacKey: string;
  /**
   * Identity source: 'env' (default) uses AGENT_TOKEN/APPROVER_TOKEN env vars;
   * 'db' uses the identities table with HMAC-SHA256(pepper, token) lookup.
   */
  identityMode: 'env' | 'db';
  /**
   * HMAC-SHA256 pepper for token hashing in db mode (TOKEN_HMAC_PEPPER, >= 32 chars).
   * Must differ from AUDIT_HMAC_KEYS and REDACTION_HMAC_KEY. Only set when identityMode='db'.
   * Rotation procedure: re-create all identities with manage-identity; old tokens are invalidated.
   */
  tokenHmacPepper?: string;
}

// ---- loadConfig -------------------------------------------------------------

function hashToken(token: string): Buffer {
  return createHash('sha256').update(token).digest();
}

function validateKeyId(id: string, varName: string): void {
  if (!KEY_ID_RE.test(id)) {
    throw new Error(`${varName}: ID '${id}' must match ^[A-Za-z0-9_-]{1,32}$`);
  }
}

function parseHmacKeyRing(keysStr: string, activeId: string): KeyRing<string> {
  validateKeyId(activeId, 'AUDIT_HMAC_ACTIVE_KEY_ID');
  const keys = new Map<string, string>();
  for (const entry of keysStr.split(',')) {
    const colonIdx = entry.indexOf(':');
    if (colonIdx === -1) throw new Error(`AUDIT_HMAC_KEYS: malformed entry (expected id:key)`);
    const id = entry.slice(0, colonIdx).trim();
    const raw = entry.slice(colonIdx + 1); // everything after first colon is the key
    validateKeyId(id, 'AUDIT_HMAC_KEYS');
    if (raw.length < 32) throw new Error(`AUDIT_HMAC_KEYS: key for ID '${id}' must be at least 32 characters`);
    keys.set(id, raw);
  }
  if (!keys.has(activeId)) {
    throw new Error(`AUDIT_HMAC_ACTIVE_KEY_ID '${activeId}' is not in AUDIT_HMAC_KEYS`);
  }
  return { keys, activeKeyId: activeId };
}

function parsePayloadKeyRing(keysStr: string, activeId: string): KeyRing<Buffer> {
  validateKeyId(activeId, 'PAYLOAD_ACTIVE_KEY_ID');
  const keys = new Map<string, Buffer>();
  for (const entry of keysStr.split(',')) {
    const colonIdx = entry.indexOf(':');
    if (colonIdx === -1) throw new Error(`PAYLOAD_KEYS: malformed entry (expected id:hex64)`);
    const id = entry.slice(0, colonIdx).trim();
    const raw = entry.slice(colonIdx + 1).trim();
    validateKeyId(id, 'PAYLOAD_KEYS');
    if (!/^[0-9a-fA-F]{64}$/.test(raw)) {
      throw new Error(`PAYLOAD_KEYS: key for ID '${id}' must be 64 hex chars (32 bytes)`);
    }
    keys.set(id, Buffer.from(raw, 'hex'));
  }
  if (!keys.has(activeId)) {
    throw new Error(`PAYLOAD_ACTIVE_KEY_ID '${activeId}' is not in PAYLOAD_KEYS`);
  }
  return { keys, activeKeyId: activeId };
}

/** Loads and validates all required env vars. Throws on any problem. */
export function loadConfig(): GatewayConfig {
  const get = (k: string): string => (process.env[k] ?? '').trim();

  const identityModeRaw = get('IDENTITY_TABLE_MODE');
  const identityMode: 'env' | 'db' = identityModeRaw === 'db' ? 'db' : 'env';

  if (identityMode === 'db') {
    // db mode: refuse env-token vars to prevent silent dual auth.
    const conflicts = ['AGENT_TOKEN', 'APPROVER_TOKEN', 'AGENT_ID', 'APPROVER_ID'].filter(k => get(k) !== '');
    if (conflicts.length > 0) {
      throw new Error(`IDENTITY_TABLE_MODE=db must not coexist with: ${conflicts.join(', ')}`);
    }
  }

  const baseRequired = [
    'AUDIT_HMAC_KEYS', 'AUDIT_HMAC_ACTIVE_KEY_ID',
    'PAYLOAD_KEYS', 'PAYLOAD_ACTIVE_KEY_ID',
    'DATABASE_URL',
  ] as const;

  const envModeRequired = identityMode === 'env'
    ? (['AGENT_ID', 'AGENT_TOKEN', 'APPROVER_ID', 'APPROVER_TOKEN'] as const)
    : ([] as const);

  const missing = ([...envModeRequired, ...baseRequired] as readonly string[]).filter(k => !get(k));
  if (missing.length) throw new Error(`Missing required env vars: ${missing.join(', ')}`);

  const databaseUrl = get('DATABASE_URL');

  // Identity-mode-specific identity fields
  let agentId = '';
  let agentTokenHash: Buffer = Buffer.alloc(32);
  let approverId = '';
  let approverTokenHash: Buffer = Buffer.alloc(32);

  if (identityMode === 'env') {
    agentId       = get('AGENT_ID');
    const agentToken    = get('AGENT_TOKEN');
    approverId    = get('APPROVER_ID');
    const approverToken = get('APPROVER_TOKEN');

    if (agentToken.length < 32) throw new Error('AGENT_TOKEN must be at least 32 characters');
    if (approverToken.length < 32) throw new Error('APPROVER_TOKEN must be at least 32 characters');
    if (agentToken === approverToken) throw new Error('AGENT_TOKEN and APPROVER_TOKEN must differ');
    if (agentId === approverId) throw new Error('AGENT_ID and APPROVER_ID must differ');
    if (agentId.length > 128) throw new Error('AGENT_ID must be at most 128 characters');
    if (approverId.length > 128) throw new Error('APPROVER_ID must be at most 128 characters');
    if (/[\x00-\x1f\x7f]/.test(agentId)) throw new Error('AGENT_ID must not contain control characters');
    if (/[\x00-\x1f\x7f]/.test(approverId)) throw new Error('APPROVER_ID must not contain control characters');

    agentTokenHash    = hashToken(agentToken);
    approverTokenHash = hashToken(approverToken);
  }

  const auditHmacKeys = parseHmacKeyRing(get('AUDIT_HMAC_KEYS'), get('AUDIT_HMAC_ACTIVE_KEY_ID'));
  const payloadKeys   = parsePayloadKeyRing(get('PAYLOAD_KEYS'), get('PAYLOAD_ACTIVE_KEY_ID'));

  const ttlRaw = get('TTL_DEFAULT_SECONDS');
  const defaultTtlSeconds = ttlRaw ? Number(ttlRaw) : 300;
  if (!Number.isInteger(defaultTtlSeconds) || defaultTtlSeconds < 1 || defaultTtlSeconds > 604800) {
    throw new Error('TTL_DEFAULT_SECONDS must be an integer in [1, 604800]');
  }

  const advRaw = get('ADVISORY_THRESHOLD');
  const advisoryThreshold = advRaw ? Number(advRaw) : 0.8;
  if (!Number.isFinite(advisoryThreshold) || advisoryThreshold < 0 || advisoryThreshold > 1) {
    throw new Error('ADVISORY_THRESHOLD must be a number in [0, 1]');
  }

  const dbPoolMaxRaw = get('DB_POOL_MAX');
  const dbPoolMax = dbPoolMaxRaw ? Number(dbPoolMaxRaw) : 20;
  if (!Number.isInteger(dbPoolMax) || dbPoolMax <= 0) {
    throw new Error('DB_POOL_MAX must be a positive integer');
  }

  const maxInFlightRaw = get('MAX_INFLIGHT_PER_ACTOR');
  const maxInFlightPerActor = maxInFlightRaw ? Number(maxInFlightRaw) : 5;
  if (!Number.isInteger(maxInFlightPerActor) || maxInFlightPerActor <= 0) {
    throw new Error('MAX_INFLIGHT_PER_ACTOR must be a positive integer');
  }
  if (maxInFlightPerActor >= dbPoolMax / 2) {
    throw new Error(
      `MAX_INFLIGHT_PER_ACTOR (${maxInFlightPerActor}) must be below half of DB_POOL_MAX (${dbPoolMax})`,
    );
  }

  const bucketCapRaw = get('RATE_BUCKET_CAPACITY');
  const rateBucketCapacity = bucketCapRaw ? Number(bucketCapRaw) : 20;
  if (!Number.isInteger(rateBucketCapacity) || rateBucketCapacity <= 0) {
    throw new Error('RATE_BUCKET_CAPACITY must be a positive integer');
  }

  const bucketRefillRaw = get('RATE_REFILL_PER_SEC');
  const rateBucketRefillPerSec = bucketRefillRaw ? Number(bucketRefillRaw) : 10;
  if (!Number.isFinite(rateBucketRefillPerSec) || rateBucketRefillPerSec <= 0) {
    throw new Error('RATE_REFILL_PER_SEC must be a positive number');
  }

  const sweepIntervalRaw = get('EXPIRY_SWEEP_INTERVAL_MS');
  const sweeperIntervalMs = sweepIntervalRaw ? Number(sweepIntervalRaw) : 5000;
  if (!Number.isInteger(sweeperIntervalMs) || sweeperIntervalMs < 1000) {
    throw new Error('EXPIRY_SWEEP_INTERVAL_MS must be an integer >= 1000');
  }

  const sweepBatchRaw = get('EXPIRY_SWEEP_BATCH_SIZE');
  const sweeperBatchSize = sweepBatchRaw ? Number(sweepBatchRaw) : 100;
  if (!Number.isInteger(sweeperBatchSize) || sweeperBatchSize < 1 || sweeperBatchSize > 1000) {
    throw new Error('EXPIRY_SWEEP_BATCH_SIZE must be an integer in [1, 1000]');
  }

  const staleSecsRaw = get('EXECUTING_STALE_SECONDS');
  const executingStaleSeconds = staleSecsRaw ? Number(staleSecsRaw) : 300;
  if (!Number.isInteger(executingStaleSeconds) || executingStaleSeconds < 30) {
    throw new Error('EXECUTING_STALE_SECONDS must be an integer >= 30');
  }

  const retentionRaw = get('RETENTION_DAYS');
  const retentionDays = retentionRaw ? Number(retentionRaw) : 30;
  if (!Number.isInteger(retentionDays) || retentionDays < 1) {
    throw new Error('RETENTION_DAYS must be an integer >= 1');
  }

  const trustProxyRaw = get('TRUST_PROXY_HOPS');
  const trustProxyHops = trustProxyRaw ? Number(trustProxyRaw) : 0;
  if (!Number.isInteger(trustProxyHops) || trustProxyHops < 0) {
    throw new Error('TRUST_PROXY_HOPS must be a non-negative integer');
  }

  const authFailBurstRaw = get('AUTH_FAIL_BURST');
  const authFailBurst = authFailBurstRaw ? Number(authFailBurstRaw) : 10;
  if (!Number.isInteger(authFailBurst) || authFailBurst < 1) {
    throw new Error('AUTH_FAIL_BURST must be a positive integer');
  }

  const authFailPerMinRaw = get('AUTH_FAIL_PER_MIN');
  const authFailPerMin = authFailPerMinRaw ? Number(authFailPerMinRaw) : 30;
  if (!Number.isInteger(authFailPerMin) || authFailPerMin < 1) {
    throw new Error('AUTH_FAIL_PER_MIN must be a positive integer');
  }

  const hsts = get('HSTS').toLowerCase() === 'on';

  const redactionHmacKey = get('REDACTION_HMAC_KEY');
  if (!redactionHmacKey) throw new Error('Missing required env vars: REDACTION_HMAC_KEY');
  if (redactionHmacKey.length < 32) throw new Error('REDACTION_HMAC_KEY must be at least 32 characters');
  for (const [id, v] of auditHmacKeys.keys) {
    if (v === redactionHmacKey) {
      throw new Error(`REDACTION_HMAC_KEY must differ from AUDIT_HMAC_KEYS entry '${id}'`);
    }
  }

  let tokenHmacPepper: string | undefined;
  if (identityMode === 'db') {
    const raw = get('TOKEN_HMAC_PEPPER');
    if (!raw) throw new Error('Missing required env vars: TOKEN_HMAC_PEPPER');
    if (raw.length < 32) throw new Error('TOKEN_HMAC_PEPPER must be at least 32 characters');
    for (const [id, v] of auditHmacKeys.keys) {
      if (v === raw) throw new Error(`TOKEN_HMAC_PEPPER must differ from AUDIT_HMAC_KEYS entry '${id}'`);
    }
    if (raw === redactionHmacKey) throw new Error('TOKEN_HMAC_PEPPER must differ from REDACTION_HMAC_KEY');
    tokenHmacPepper = raw;
  }

  return {
    agentId, agentTokenHash,
    approverId, approverTokenHash,
    auditHmacKeys, payloadKeys,
    databaseUrl, defaultTtlSeconds, advisoryThreshold,
    dbPoolMax, maxInFlightPerActor, rateBucketCapacity, rateBucketRefillPerSec,
    sweeperIntervalMs, sweeperBatchSize, executingStaleSeconds, retentionDays,
    trustProxyHops, authFailBurst, authFailPerMin, hsts, redactionHmacKey,
    identityMode, tokenHmacPepper,
  };
}

export function checkToken(incoming: string, storedHash: Buffer): boolean {
  const inHash = createHash('sha256').update(incoming).digest();
  return timingSafeEqual(inHash, storedHash);
}
