import { timingSafeEqual, createHash, createPrivateKey, createPublicKey } from 'node:crypto';
import { readFileSync } from 'node:fs';
import type { ReceiptKeyPair } from './receipt/signer';
import { parseApproverMap } from './connectors/slack/mapping';
import { SafeMessageError, loggedPath } from './logging/safeError';
import { registerSecretVar } from './logging/scrub';
import { LOG_LEVELS } from './logging/logger';

// ---- Key ring ---------------------------------------------------------------

/** A set of named keys with one designated active key for new writes. */
/** CIRCUIT_BREAKER_RESET_SECONDS' maximum: the database bound on circuit_breaker.reset_at (migration 030). */
export const BREAKER_RESET_MAX_SECONDS = 86_400;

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
  if (k === undefined) throw new SafeMessageError('key ring: the active key ID is not in the key ring', { keyId: ring.activeKeyId });
  return k;
}

const KEY_ID_RE = /^[A-Za-z0-9_-]{1,32}$/;

// ---- _FILE secret-mount helpers ---------------------------------------------

/**
 * Names of env vars that support a _FILE sibling variant for container secret mounts.
 * When VAR_FILE is set, the value is read from the named file instead of from VAR.
 * Both VAR and VAR_FILE being set simultaneously is a configuration error.
 */
const FILE_SUPPORTED_VARS = new Set([
  'AGENT_TOKEN', 'APPROVER_TOKEN', 'AUDIT_HMAC_KEYS', 'PAYLOAD_KEYS',
  'REDACTION_HMAC_KEY', 'TOKEN_HMAC_PEPPER', 'DATABASE_URL', 'DATABASE_URL_VERIFIER',
  'GITHUB_TOKEN', 'RECEIPT_SIGNING_KEYS',
  'SLACK_SIGNING_SECRET', 'SLACK_SIGNING_SECRET_PREV', 'SLACK_BOT_TOKEN',
]);

/**
 * Resolves a secret env var, supporting a _FILE sibling for container secret mounts.
 * - If both VAR and VAR_FILE are set → throws (conflict).
 * - If VAR_FILE is set → reads and trims the file content.
 * - Otherwise → returns process.env[name] (may be undefined).
 */
export function resolveSecret(name: string): string | undefined {
  const value = resolveSecretValue(name);
  // Every secret the gateway reads (also from *_FILE) is scrubbed from log lines.
  if (FILE_SUPPORTED_VARS.has(name)) registerSecretVar(name, value);
  return value;
}

function resolveSecretValue(name: string): string | undefined {
  if (!FILE_SUPPORTED_VARS.has(name)) {
    return (process.env[name] ?? '').trim() || undefined;
  }
  const direct = process.env[name];
  const filePath = process.env[`${name}_FILE`];
  if (direct !== undefined && direct.trim() !== '' && filePath !== undefined && filePath.trim() !== '') {
    throw new SafeMessageError(`${name} and ${name}_FILE are both set — use one or the other`);
  }
  if (filePath !== undefined && filePath.trim() !== '') {
    try {
      return readFileSync(filePath.trim(), 'utf8').trim();
    } catch (e) {
      const code = (e as { code?: unknown }).code;
      throw new SafeMessageError(`${name}_FILE: cannot read the file`, {
        path: loggedPath(filePath.trim()), ...(typeof code === 'string' ? { code } : {}),
      });
    }
  }
  return direct !== undefined ? direct.trim() || undefined : undefined;
}

// ---- SlackConfig ------------------------------------------------------------

export interface SlackConfig {
  signingSecret: string;
  signingSecretPrev?: string;
  botToken: string;
  notificationChannelId: string;
  /** Maps Slack user IDs to gateway identity IDs. Parsed from SLACK_APPROVER_MAP. */
  approverMap: Map<string, string>;
}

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
  /** Run index entries above which it warns (it never drops one) (RUN_INDEX_WARN_ENTRIES, default 100000, min 1). */
  runIndexWarnEntries: number;
  /** How often the run index re-reads its entries' rows, in ms (RUN_INDEX_REFRESH_MS, default 5000, min 1000). */
  runIndexRefreshMs: number;
  /** Hours the encrypted tool output stays readable by the agent (RESULT_RETENTION_HOURS, default 24, min 1). */
  resultRetentionHours: number;
  /** Base URL of the approver UI, used for links in Slack cards (PUBLIC_UI_URL, optional, http/https). */
  publicUiUrl?: string;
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
  /** GitHub personal access token (GITHUB_TOKEN / GITHUB_TOKEN_FILE). */
  githubToken?: string;
  /** Executor poll interval in ms (EXECUTOR_POLL_MS, default 2000, min 500). */
  executorPollMs: number;
  /** Executor batch size per poll cycle (EXECUTOR_BATCH_SIZE, default 5, min 1). */
  executorBatchSize: number;
  /** Circuit breaker auto-reset cooldown in seconds (CIRCUIT_BREAKER_RESET_SECONDS, default 300, at most 86400). */
  circuitBreakerResetSecs: number;
  /**
   * How long an authorisation stays executable, in seconds (EXECUTION_WINDOW_SECONDS,
   * default 900, range 60..86400): an approval, or a policy auto-allow. Measured with
   * database time from the HMAC'd approval or executing event; the executor refuses
   * an older one (EXECUTION_WINDOW_EXPIRED).
   */
  executionWindowSecs: number;
  /** Whether the executor is enabled (EXECUTOR_ENABLED, default true). */
  executorEnabled: boolean;
  /**
   * Ed25519 key ring for signing approval receipts (RECEIPT_SIGNING_KEYS / RECEIPT_SIGNING_ACTIVE_KEY_ID).
   * Optional — when undefined, receipts are not generated. Never remove old keys during rotation:
   * only change RECEIPT_SIGNING_ACTIVE_KEY_ID; old entries must stay in the ring so old receipts
   * remain verifiable via GET /receipt-keys.
   */
  receiptSigningKeys?: KeyRing<ReceiptKeyPair>;
  /**
   * Slack approval connector config (SLACK_CONNECTOR_ENABLED=true + required vars).
   * When undefined, the connector is disabled and the /slack route is not registered.
   */
  slack?: SlackConfig;
  /**
   * Minimum number of distinct approvers required for tier-3 runs (TIER3_APPROVAL_QUORUM).
   * Unset defaults to 1 (single-approver — today's exact behavior for every existing tool).
   * Set to 2 (or higher) to require a quorum of that many distinct approvers.
   * Recorded immutably on action_runs.quorum_threshold at propose time, so config changes
   * only affect future proposals.
   */
  tier3ApprovalQuorum: number;
}

// ---- loadConfig -------------------------------------------------------------

function hashToken(token: string): Buffer {
  return createHash('sha256').update(token).digest();
}

function validateKeyId(id: string, varName: string): void {
  if (!KEY_ID_RE.test(id)) {
    throw new SafeMessageError(`${varName}: every key ID must match ^[A-Za-z0-9_-]{1,32}$`);
  }
}

/**
 * Only the audit key ring (AUDIT_HMAC_KEYS / AUDIT_HMAC_ACTIVE_KEY_ID, or their
 * _FILE mounts), parsed and checked as loadConfig does. For the owner-run
 * commands that need nothing else (register-audit-keys, recover-runs).
 */
export function loadAuditKeyRing(): KeyRing<string> {
  return parseHmacKeyRing(resolveSecret('AUDIT_HMAC_KEYS') ?? '', resolveSecret('AUDIT_HMAC_ACTIVE_KEY_ID') ?? '');
}

function parseHmacKeyRing(keysStr: string, activeId: string): KeyRing<string> {
  validateKeyId(activeId, 'AUDIT_HMAC_ACTIVE_KEY_ID');
  const keys = new Map<string, string>();
  for (const entry of keysStr.split(',')) {
    const colonIdx = entry.indexOf(':');
    if (colonIdx === -1) throw new SafeMessageError(`AUDIT_HMAC_KEYS: malformed entry (expected id:key)`);
    const id = entry.slice(0, colonIdx).trim();
    const raw = entry.slice(colonIdx + 1); // everything after first colon is the key
    validateKeyId(id, 'AUDIT_HMAC_KEYS');
    if (raw.length < 32) throw new SafeMessageError('AUDIT_HMAC_KEYS: each key must be at least 32 characters', { keyId: id });
    keys.set(id, raw);
  }
  if (!keys.has(activeId)) {
    throw new SafeMessageError('AUDIT_HMAC_ACTIVE_KEY_ID is not in AUDIT_HMAC_KEYS', { keyId: activeId });
  }
  return { keys, activeKeyId: activeId };
}

function parsePayloadKeyRing(keysStr: string, activeId: string): KeyRing<Buffer> {
  validateKeyId(activeId, 'PAYLOAD_ACTIVE_KEY_ID');
  const keys = new Map<string, Buffer>();
  for (const entry of keysStr.split(',')) {
    const colonIdx = entry.indexOf(':');
    if (colonIdx === -1) throw new SafeMessageError(`PAYLOAD_KEYS: malformed entry (expected id:hex64)`);
    const id = entry.slice(0, colonIdx).trim();
    const raw = entry.slice(colonIdx + 1).trim();
    validateKeyId(id, 'PAYLOAD_KEYS');
    if (!/^[0-9a-fA-F]{64}$/.test(raw)) {
      throw new SafeMessageError('PAYLOAD_KEYS: each key must be 64 hex chars (32 bytes)', { keyId: id });
    }
    keys.set(id, Buffer.from(raw, 'hex'));
  }
  if (!keys.has(activeId)) {
    throw new SafeMessageError('PAYLOAD_ACTIVE_KEY_ID is not in PAYLOAD_KEYS', { keyId: activeId });
  }
  return { keys, activeKeyId: activeId };
}

function parseReceiptKeyRing(keysStr: string, activeId: string): KeyRing<ReceiptKeyPair> {
  validateKeyId(activeId, 'RECEIPT_SIGNING_ACTIVE_KEY_ID');
  const keys = new Map<string, ReceiptKeyPair>();
  for (const entry of keysStr.split(',')) {
    const colonIdx = entry.indexOf(':');
    if (colonIdx === -1) throw new SafeMessageError('RECEIPT_SIGNING_KEYS: malformed entry (expected id:base64url-pkcs8-private)');
    const id = entry.slice(0, colonIdx).trim();
    const raw = entry.slice(colonIdx + 1).trim();
    validateKeyId(id, 'RECEIPT_SIGNING_KEYS');
    let privateKeyBuf: Buffer;
    let publicKeyBuf: Buffer;
    try {
      privateKeyBuf = Buffer.from(raw, 'base64url');
      const privKey = createPrivateKey({ key: privateKeyBuf, format: 'der', type: 'pkcs8' });
      publicKeyBuf = createPublicKey(privKey).export({ type: 'spki', format: 'der' }) as Buffer;
    } catch (e) {
      const code = (e as { code?: unknown }).code;
      throw new SafeMessageError('RECEIPT_SIGNING_KEYS: each key must be a valid Ed25519 PKCS#8 DER private key', {
        keyId: id, ...(typeof code === 'string' ? { code } : {}),
      });
    }
    keys.set(id, { privateKey: privateKeyBuf, publicKey: publicKeyBuf });
  }
  if (!keys.has(activeId)) {
    throw new SafeMessageError('RECEIPT_SIGNING_ACTIVE_KEY_ID is not in RECEIPT_SIGNING_KEYS', { keyId: activeId });
  }
  return { keys, activeKeyId: activeId };
}

// ---- Production boot guards -------------------------------------------------

// The .env.example example PAYLOAD_KEYS value that is trivially weak.
const WEAK_PAYLOAD_HEX_VALUES = new Set([
  '0'.repeat(64),                          // pure 64 zeros
  '0'.repeat(63) + '1',                   // .env.example example value
]);

/**
 * Refuses to boot with unsafe configuration in production (NODE_ENV=production).
 * Only called at the end of loadConfig.
 */
function checkProductionGuards(
  raw: {
    agentToken: string | undefined;
    approverToken: string | undefined;
    auditHmacKeys: KeyRing<string>;
    redactionHmacKey: string;
    tokenHmacPepper: string | undefined;
    payloadKeysRaw: string;
    databaseUrl: string;
  },
): void {
  if (process.env['NODE_ENV'] !== 'production') return;

  const checkChangeme = (name: string, value: string | undefined): void => {
    if (value !== undefined && value.startsWith('change-me')) {
      throw new SafeMessageError(`${name}: refusing to boot in production with a placeholder value`);
    }
  };

  checkChangeme('AGENT_TOKEN', raw.agentToken);
  checkChangeme('APPROVER_TOKEN', raw.approverToken);
  checkChangeme('REDACTION_HMAC_KEY', raw.redactionHmacKey);
  checkChangeme('TOKEN_HMAC_PEPPER', raw.tokenHmacPepper);

  for (const [id, keyValue] of raw.auditHmacKeys.keys) {
    if (keyValue.startsWith('change-me')) {
      throw new SafeMessageError(
        'AUDIT_HMAC_KEYS: refusing to boot in production with a placeholder value', { keyId: id },
      );
    }
  }

  // Reject trivially weak PAYLOAD_KEYS hex values.
  for (const entry of raw.payloadKeysRaw.split(',')) {
    const colonIdx = entry.indexOf(':');
    if (colonIdx === -1) continue;
    const id = entry.slice(0, colonIdx).trim();
    const hexVal = entry.slice(colonIdx + 1).trim();
    if (WEAK_PAYLOAD_HEX_VALUES.has(hexVal)) {
      throw new SafeMessageError(
        'PAYLOAD_KEYS: refusing to boot in production with the example all-zero key', { keyId: id },
      );
    }
  }

  // Require TLS for DATABASE_URL in production.
  const hasTls = (
    raw.databaseUrl.includes('sslmode=require') ||
    raw.databaseUrl.includes('sslmode=verify-ca') ||
    raw.databaseUrl.includes('sslmode=verify-full')
  );
  if (!hasTls && (process.env['ALLOW_INSECURE_DB_TLS'] ?? '').toLowerCase() !== 'true') {
    throw new SafeMessageError(
      'DATABASE_URL: refusing to boot in production without TLS ' +
      '(sslmode=require/verify-ca/verify-full). ' +
      'Set ALLOW_INSECURE_DB_TLS=true if TLS is handled at the network layer.',
    );
  }
}

/** Loads and validates all required env vars. Throws on any problem. */
export function loadConfig(): GatewayConfig {
  const get = (k: string): string => (resolveSecret(k) ?? '');

  const logLevel = get('LOG_LEVEL');
  if (logLevel !== '' && !(LOG_LEVELS as readonly string[]).includes(logLevel)) {
    throw new SafeMessageError(`LOG_LEVEL has an invalid value. Accepted: ${LOG_LEVELS.join(' | ')}`);
  }

  const identityModeRaw = get('IDENTITY_TABLE_MODE');
  if (identityModeRaw !== '' && identityModeRaw !== 'env' && identityModeRaw !== 'db') {
    throw new SafeMessageError(
      'IDENTITY_TABLE_MODE has an invalid value. Accepted: env | db',
    );
  }
  const identityMode: 'env' | 'db' = identityModeRaw === 'db' ? 'db' : 'env';

  if (identityMode === 'db') {
    // db mode: refuse env-token vars to prevent silent dual auth.
    const conflicts = ['AGENT_TOKEN', 'APPROVER_TOKEN', 'AGENT_ID', 'APPROVER_ID'].filter(k => get(k) !== '');
    if (conflicts.length > 0) {
      throw new SafeMessageError(`IDENTITY_TABLE_MODE=db must not coexist with: ${conflicts.join(', ')}`);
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
  if (missing.length) throw new SafeMessageError(`Missing required env vars: ${missing.join(', ')}`);

  const databaseUrl = get('DATABASE_URL');

  // Identity-mode-specific identity fields
  let agentId = '';
  let agentTokenHash: Buffer = Buffer.alloc(32);
  let approverId = '';
  let approverTokenHash: Buffer = Buffer.alloc(32);

  // Capture raw token values for production guard checks before hashing.
  let rawAgentToken: string | undefined;
  let rawApproverToken: string | undefined;

  if (identityMode === 'env') {
    agentId       = get('AGENT_ID');
    rawAgentToken    = get('AGENT_TOKEN');
    approverId    = get('APPROVER_ID');
    rawApproverToken = get('APPROVER_TOKEN');

    if (rawAgentToken.length < 32) throw new SafeMessageError('AGENT_TOKEN must be at least 32 characters');
    if (rawApproverToken.length < 32) throw new SafeMessageError('APPROVER_TOKEN must be at least 32 characters');
    if (rawAgentToken === rawApproverToken) throw new SafeMessageError('AGENT_TOKEN and APPROVER_TOKEN must differ');
    if (agentId === approverId) throw new SafeMessageError('AGENT_ID and APPROVER_ID must differ');
    if (agentId.length > 128) throw new SafeMessageError('AGENT_ID must be at most 128 characters');
    if (approverId.length > 128) throw new SafeMessageError('APPROVER_ID must be at most 128 characters');
    if (/[\x00-\x1f\x7f]/.test(agentId)) throw new SafeMessageError('AGENT_ID must not contain control characters');
    if (/[\x00-\x1f\x7f]/.test(approverId)) throw new SafeMessageError('APPROVER_ID must not contain control characters');

    agentTokenHash    = hashToken(rawAgentToken);
    approverTokenHash = hashToken(rawApproverToken);
  }

  const payloadKeysRaw = get('PAYLOAD_KEYS');
  const auditHmacKeys = parseHmacKeyRing(get('AUDIT_HMAC_KEYS'), get('AUDIT_HMAC_ACTIVE_KEY_ID'));
  const payloadKeys   = parsePayloadKeyRing(payloadKeysRaw, get('PAYLOAD_ACTIVE_KEY_ID'));

  const ttlRaw = get('TTL_DEFAULT_SECONDS');
  const defaultTtlSeconds = ttlRaw ? Number(ttlRaw) : 300;
  if (!Number.isInteger(defaultTtlSeconds) || defaultTtlSeconds < 1 || defaultTtlSeconds > 604800) {
    throw new SafeMessageError('TTL_DEFAULT_SECONDS must be an integer in [1, 604800]');
  }

  const advRaw = get('ADVISORY_THRESHOLD');
  const advisoryThreshold = advRaw ? Number(advRaw) : 0.8;
  if (!Number.isFinite(advisoryThreshold) || advisoryThreshold < 0 || advisoryThreshold > 1) {
    throw new SafeMessageError('ADVISORY_THRESHOLD must be a number in [0, 1]');
  }

  const dbPoolMaxRaw = get('DB_POOL_MAX');
  const dbPoolMax = dbPoolMaxRaw ? Number(dbPoolMaxRaw) : 20;
  if (!Number.isInteger(dbPoolMax) || dbPoolMax <= 0) {
    throw new SafeMessageError('DB_POOL_MAX must be a positive integer');
  }

  const maxInFlightRaw = get('MAX_INFLIGHT_PER_ACTOR');
  const maxInFlightPerActor = maxInFlightRaw ? Number(maxInFlightRaw) : 5;
  if (!Number.isInteger(maxInFlightPerActor) || maxInFlightPerActor <= 0) {
    throw new SafeMessageError('MAX_INFLIGHT_PER_ACTOR must be a positive integer');
  }
  if (maxInFlightPerActor >= dbPoolMax / 2) {
    throw new SafeMessageError(
      'MAX_INFLIGHT_PER_ACTOR must be below half of DB_POOL_MAX', { maxInFlightPerActor, dbPoolMax },
    );
  }

  const bucketCapRaw = get('RATE_BUCKET_CAPACITY');
  const rateBucketCapacity = bucketCapRaw ? Number(bucketCapRaw) : 20;
  if (!Number.isInteger(rateBucketCapacity) || rateBucketCapacity <= 0) {
    throw new SafeMessageError('RATE_BUCKET_CAPACITY must be a positive integer');
  }

  const bucketRefillRaw = get('RATE_REFILL_PER_SEC');
  const rateBucketRefillPerSec = bucketRefillRaw ? Number(bucketRefillRaw) : 10;
  if (!Number.isFinite(rateBucketRefillPerSec) || rateBucketRefillPerSec <= 0) {
    throw new SafeMessageError('RATE_REFILL_PER_SEC must be a positive number');
  }

  const sweepIntervalRaw = get('EXPIRY_SWEEP_INTERVAL_MS');
  const sweeperIntervalMs = sweepIntervalRaw ? Number(sweepIntervalRaw) : 5000;
  if (!Number.isInteger(sweeperIntervalMs) || sweeperIntervalMs < 1000) {
    throw new SafeMessageError('EXPIRY_SWEEP_INTERVAL_MS must be an integer >= 1000');
  }

  const sweepBatchRaw = get('EXPIRY_SWEEP_BATCH_SIZE');
  const sweeperBatchSize = sweepBatchRaw ? Number(sweepBatchRaw) : 100;
  if (!Number.isInteger(sweeperBatchSize) || sweeperBatchSize < 1 || sweeperBatchSize > 1000) {
    throw new SafeMessageError('EXPIRY_SWEEP_BATCH_SIZE must be an integer in [1, 1000]');
  }

  const staleSecsRaw = get('EXECUTING_STALE_SECONDS');
  const executingStaleSeconds = staleSecsRaw ? Number(staleSecsRaw) : 300;
  if (!Number.isInteger(executingStaleSeconds) || executingStaleSeconds < 30) {
    throw new SafeMessageError('EXECUTING_STALE_SECONDS must be an integer >= 30');
  }

  const runIndexWarnRaw = get('RUN_INDEX_WARN_ENTRIES');
  const runIndexWarnEntries = runIndexWarnRaw ? Number(runIndexWarnRaw) : 100_000;
  if (!Number.isSafeInteger(runIndexWarnEntries) || runIndexWarnEntries < 1) {
    throw new SafeMessageError('RUN_INDEX_WARN_ENTRIES must be an integer >= 1');
  }

  const runIndexRefreshRaw = get('RUN_INDEX_REFRESH_MS');
  const runIndexRefreshMs = runIndexRefreshRaw ? Number(runIndexRefreshRaw) : 5000;
  if (!Number.isInteger(runIndexRefreshMs) || runIndexRefreshMs < 1000 || runIndexRefreshMs > 3_600_000) {
    throw new SafeMessageError('RUN_INDEX_REFRESH_MS must be an integer in [1000, 3600000]');
  }

  const retentionRaw = get('RETENTION_DAYS');
  const retentionDays = retentionRaw ? Number(retentionRaw) : 30;
  if (!Number.isInteger(retentionDays) || retentionDays < 1) {
    throw new SafeMessageError('RETENTION_DAYS must be an integer >= 1');
  }

  const resultRetentionRaw = get('RESULT_RETENTION_HOURS');
  const resultRetentionHours = resultRetentionRaw ? Number(resultRetentionRaw) : 24;
  if (!Number.isInteger(resultRetentionHours) || resultRetentionHours < 1) {
    throw new SafeMessageError('RESULT_RETENTION_HOURS must be an integer >= 1');
  }

  const publicUiUrlRaw = get('PUBLIC_UI_URL');
  let publicUiUrl: string | undefined;
  if (publicUiUrlRaw) {
    let parsed: URL;
    try {
      parsed = new URL(publicUiUrlRaw);
    } catch {
      throw new SafeMessageError('PUBLIC_UI_URL must be an absolute http(s) URL');
    }
    if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
      throw new SafeMessageError('PUBLIC_UI_URL must be an absolute http(s) URL');
    }
    publicUiUrl = parsed.origin + parsed.pathname.replace(/\/$/, '');
  }

  const trustProxyRaw = get('TRUST_PROXY_HOPS');
  const trustProxyHops = trustProxyRaw ? Number(trustProxyRaw) : 0;
  if (!Number.isInteger(trustProxyHops) || trustProxyHops < 0) {
    throw new SafeMessageError('TRUST_PROXY_HOPS must be a non-negative integer');
  }

  const authFailBurstRaw = get('AUTH_FAIL_BURST');
  const authFailBurst = authFailBurstRaw ? Number(authFailBurstRaw) : 10;
  if (!Number.isInteger(authFailBurst) || authFailBurst < 1) {
    throw new SafeMessageError('AUTH_FAIL_BURST must be a positive integer');
  }

  const authFailPerMinRaw = get('AUTH_FAIL_PER_MIN');
  const authFailPerMin = authFailPerMinRaw ? Number(authFailPerMinRaw) : 30;
  if (!Number.isInteger(authFailPerMin) || authFailPerMin < 1) {
    throw new SafeMessageError('AUTH_FAIL_PER_MIN must be a positive integer');
  }

  const hsts = get('HSTS').toLowerCase() === 'on';

  const redactionHmacKey = get('REDACTION_HMAC_KEY');
  if (!redactionHmacKey) throw new SafeMessageError('Missing required env vars: REDACTION_HMAC_KEY');
  if (redactionHmacKey.length < 32) throw new SafeMessageError('REDACTION_HMAC_KEY must be at least 32 characters');
  for (const [id, v] of auditHmacKeys.keys) {
    if (v === redactionHmacKey) {
      throw new SafeMessageError('REDACTION_HMAC_KEY must differ from every AUDIT_HMAC_KEYS entry', { keyId: id });
    }
  }

  let tokenHmacPepper: string | undefined;
  if (identityMode === 'db') {
    const raw = get('TOKEN_HMAC_PEPPER');
    if (!raw) throw new SafeMessageError('Missing required env vars: TOKEN_HMAC_PEPPER');
    if (raw.length < 32) throw new SafeMessageError('TOKEN_HMAC_PEPPER must be at least 32 characters');
    for (const [id, v] of auditHmacKeys.keys) {
      if (v === raw) throw new SafeMessageError('TOKEN_HMAC_PEPPER must differ from every AUDIT_HMAC_KEYS entry', { keyId: id });
    }
    if (raw === redactionHmacKey) throw new SafeMessageError('TOKEN_HMAC_PEPPER must differ from REDACTION_HMAC_KEY');
    tokenHmacPepper = raw;
  }

  const githubToken = resolveSecret('GITHUB_TOKEN');

  const executorPollRaw = get('EXECUTOR_POLL_MS');
  const executorPollMs = executorPollRaw ? Number(executorPollRaw) : 2000;
  if (!Number.isInteger(executorPollMs) || executorPollMs < 500) {
    throw new SafeMessageError('EXECUTOR_POLL_MS must be an integer >= 500');
  }

  const executorBatchRaw = get('EXECUTOR_BATCH_SIZE');
  const executorBatchSize = executorBatchRaw ? Number(executorBatchRaw) : 5;
  if (!Number.isInteger(executorBatchSize) || executorBatchSize < 1) {
    throw new SafeMessageError('EXECUTOR_BATCH_SIZE must be a positive integer');
  }

  const cbResetRaw = get('CIRCUIT_BREAKER_RESET_SECONDS');
  const circuitBreakerResetSecs = cbResetRaw ? Number(cbResetRaw) : 300;
  // At most one day: the database refuses a breaker reset_at further ahead (migration 030).
  if (!Number.isInteger(circuitBreakerResetSecs) || circuitBreakerResetSecs < 1 || circuitBreakerResetSecs > BREAKER_RESET_MAX_SECONDS) {
    throw new SafeMessageError(`CIRCUIT_BREAKER_RESET_SECONDS must be an integer in [1, ${BREAKER_RESET_MAX_SECONDS}]`);
  }

  // Renamed: it now covers policy auto-allows too. Fail closed rather than ignore a security setting.
  if (get('APPROVAL_EXECUTION_WINDOW_SECONDS') !== '') {
    throw new SafeMessageError('APPROVAL_EXECUTION_WINDOW_SECONDS was renamed to EXECUTION_WINDOW_SECONDS (it now also applies to auto-allowed runs)');
  }
  const windowRaw = get('EXECUTION_WINDOW_SECONDS');
  const executionWindowSecs = windowRaw ? Number(windowRaw) : 900;
  if (!Number.isInteger(executionWindowSecs) || executionWindowSecs < 60 || executionWindowSecs > 86400) {
    throw new SafeMessageError('EXECUTION_WINDOW_SECONDS must be an integer between 60 and 86400');
  }

  const executorEnabledRaw = get('EXECUTOR_ENABLED').toLowerCase();
  if (executorEnabledRaw !== '' && executorEnabledRaw !== 'true' && executorEnabledRaw !== 'false') {
    throw new SafeMessageError(
      'EXECUTOR_ENABLED has an invalid value. Accepted: true | false',
    );
  }
  const executorEnabled = executorEnabledRaw !== 'false';

  // Boot guard: executor enabled with no token → refuse to boot regardless of NODE_ENV.
  // A missing token means every approved run would get "Bearer undefined" sent to GitHub (401).
  if (executorEnabled && !githubToken) {
    throw new SafeMessageError(
      'GITHUB_TOKEN or GITHUB_TOKEN_FILE is required when EXECUTOR_ENABLED=true. ' +
      'Set EXECUTOR_ENABLED=false to disable the executor.',
    );
  }

  // Optional receipt signing key ring.
  let receiptSigningKeys: KeyRing<ReceiptKeyPair> | undefined;
  const receiptKeysRaw = resolveSecret('RECEIPT_SIGNING_KEYS');
  if (receiptKeysRaw) {
    const receiptActiveId = get('RECEIPT_SIGNING_ACTIVE_KEY_ID');
    if (!receiptActiveId) throw new SafeMessageError('RECEIPT_SIGNING_ACTIVE_KEY_ID must be set when RECEIPT_SIGNING_KEYS is set');
    receiptSigningKeys = parseReceiptKeyRing(receiptKeysRaw, receiptActiveId);
  }

  // Slack approval connector (optional, default disabled).
  let slack: SlackConfig | undefined;
  const slackEnabledRaw = get('SLACK_CONNECTOR_ENABLED').toLowerCase();
  if (slackEnabledRaw !== '' && slackEnabledRaw !== 'true' && slackEnabledRaw !== 'false') {
    throw new SafeMessageError(
      'SLACK_CONNECTOR_ENABLED has an invalid value. Accepted: true | false',
    );
  }
  if (slackEnabledRaw === 'true') {
    const slackSigningSecret = resolveSecret('SLACK_SIGNING_SECRET');
    const slackBotToken = resolveSecret('SLACK_BOT_TOKEN');
    const slackChannelId = get('SLACK_NOTIFICATION_CHANNEL_ID');
    const slackApproverMapRaw = get('SLACK_APPROVER_MAP');
    if (!slackSigningSecret) throw new SafeMessageError('SLACK_SIGNING_SECRET is required when SLACK_CONNECTOR_ENABLED=true');
    if (!slackBotToken) throw new SafeMessageError('SLACK_BOT_TOKEN is required when SLACK_CONNECTOR_ENABLED=true');
    if (!slackChannelId) throw new SafeMessageError('SLACK_NOTIFICATION_CHANNEL_ID is required when SLACK_CONNECTOR_ENABLED=true');
    if (!slackApproverMapRaw) throw new SafeMessageError('SLACK_APPROVER_MAP is required when SLACK_CONNECTOR_ENABLED=true');
    const slackSigningSecretPrev = resolveSecret('SLACK_SIGNING_SECRET_PREV');
    const approverMap = parseApproverMap(slackApproverMapRaw);
    slack = {
      signingSecret: slackSigningSecret,
      signingSecretPrev: slackSigningSecretPrev,
      botToken: slackBotToken,
      notificationChannelId: slackChannelId,
      approverMap,
    };
  }

  // Quorum threshold for tier-3 runs. Unset = 1 (preserves all current behavior).
  const tier3QuorumRaw = get('TIER3_APPROVAL_QUORUM');
  let tier3ApprovalQuorum = 1;
  if (tier3QuorumRaw !== '') {
    const parsed = Number(tier3QuorumRaw);
    if (!Number.isInteger(parsed) || parsed < 1) {
      throw new SafeMessageError(
        'TIER3_APPROVAL_QUORUM has an invalid value. Accepted: integer >= 1',
      );
    }
    tier3ApprovalQuorum = parsed;
  }

  // Fail-closed: env mode has exactly one approver identity, so quorum > 1 can never
  // be satisfied — every tier-3 run would wait until TTL expiry. Throw at boot
  // rather than silently dead-locking tier-3 runs at runtime.
  if (identityMode === 'env' && tier3ApprovalQuorum > 1) {
    throw new SafeMessageError(
      'TIER3_APPROVAL_QUORUM > 1 is incompatible with IDENTITY_TABLE_MODE=env, ' +
      'which has exactly one approver identity. Set IDENTITY_TABLE_MODE=db, or set TIER3_APPROVAL_QUORUM=1.',
      { tier3ApprovalQuorum },
    );
  }

  checkProductionGuards({
    agentToken: rawAgentToken,
    approverToken: rawApproverToken,
    auditHmacKeys,
    redactionHmacKey,
    tokenHmacPepper,
    payloadKeysRaw,
    databaseUrl,
  });

  return {
    agentId, agentTokenHash,
    approverId, approverTokenHash,
    auditHmacKeys, payloadKeys,
    databaseUrl, defaultTtlSeconds, advisoryThreshold,
    dbPoolMax, maxInFlightPerActor, rateBucketCapacity, rateBucketRefillPerSec,
    sweeperIntervalMs, sweeperBatchSize, executingStaleSeconds, retentionDays,
    runIndexWarnEntries, runIndexRefreshMs,
    resultRetentionHours, publicUiUrl,
    trustProxyHops, authFailBurst, authFailPerMin, hsts, redactionHmacKey,
    identityMode, tokenHmacPepper,
    githubToken, executorPollMs, executorBatchSize, circuitBreakerResetSecs, executionWindowSecs, executorEnabled,
    receiptSigningKeys, slack, tier3ApprovalQuorum,
  };
}

export function checkToken(incoming: string, storedHash: Buffer): boolean {
  const inHash = createHash('sha256').update(incoming).digest();
  return timingSafeEqual(inHash, storedHash);
}
