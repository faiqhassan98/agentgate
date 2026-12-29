/**
 * Last line of defence: every log line passes through scrub() just before it
 * is written (pino hooks.streamWrite). Structure comes first (no headers,
 * bodies or error messages are logged at all); this catches what slips past.
 *
 * - Configured secret values are replaced wherever they appear, raw or
 *   JSON-escaped. Plain string matching, no regex.
 * - `Bearer <token>` and the password in `scheme://user:password@host` are
 *   replaced by bounded patterns, run only when a cheap substring check hits.
 * - Values shorter than MIN_LITERAL_SECRET_LENGTH are never matched as
 *   literals, so a dev database password such as "postgres" doesn't blank that
 *   word in every line; it is still removed from connection strings.
 */

export const REDACTED = '[Redacted]';
export const MIN_LITERAL_SECRET_LENGTH = 16;

/** Env vars that hold a secret (each also accepts a _FILE variant in config.ts). */
export const SECRET_ENV_VARS: readonly string[] = [
  'AGENT_TOKEN', 'APPROVER_TOKEN', 'AUDIT_HMAC_KEYS', 'PAYLOAD_KEYS', 'REDACTION_HMAC_KEY',
  'TOKEN_HMAC_PEPPER', 'DATABASE_URL', 'DATABASE_ADMIN_URL', 'DATABASE_URL_VERIFIER',
  'GITHUB_TOKEN', 'RECEIPT_SIGNING_KEYS', 'SLACK_SIGNING_SECRET', 'SLACK_SIGNING_SECRET_PREV',
  'SLACK_BOT_TOKEN',
];
const KEY_RING_VARS = new Set(['AUDIT_HMAC_KEYS', 'PAYLOAD_KEYS', 'RECEIPT_SIGNING_KEYS']);
const URL_VARS = new Set(['DATABASE_URL', 'DATABASE_ADMIN_URL', 'DATABASE_URL_VERIFIER']);

const secrets = new Set<string>();
let ordered: string[] = [];

function addLiteral(value: string): void {
  if (value.length < MIN_LITERAL_SECRET_LENGTH || secrets.has(value)) return;
  secrets.add(value);
  const escaped = JSON.stringify(value).slice(1, -1);
  if (escaped !== value) secrets.add(escaped);
  // Longest first, so a key ring string is replaced before the keys inside it.
  ordered = [...secrets].sort((a, b) => b.length - a.length);
}

/** Registers one secret value (ignored when shorter than MIN_LITERAL_SECRET_LENGTH). */
export function registerSecret(value: string | undefined): void {
  if (typeof value !== 'string') return;
  const v = value.trim();
  if (v) addLiteral(v);
}

/**
 * Registers the secrets held by one variable: the whole value, plus each key of
 * a key ring (`id:key,id:key`) and the password of a connection string.
 */
export function registerSecretVar(name: string, value: string | undefined): void {
  if (typeof value !== 'string' || !value.trim()) return;
  const v = value.trim();
  if (URL_VARS.has(name)) {
    try {
      const pw = new URL(v).password;
      if (pw) {
        registerSecret(pw);
        try { registerSecret(decodeURIComponent(pw)); } catch { /* malformed escape: raw form only */ }
      }
    } catch { /* not a URL: the connection-string pattern still applies */ }
    return;
  }
  registerSecret(v);
  if (KEY_RING_VARS.has(name)) {
    for (const entry of v.split(',')) {
      const colon = entry.indexOf(':');
      registerSecret(colon === -1 ? entry : entry.slice(colon + 1));
    }
  }
}

export function registerSecretsFromEnv(env: NodeJS.ProcessEnv = process.env): void {
  for (const name of SECRET_ENV_VARS) registerSecretVar(name, env[name]);
}

/** Test helper: forget every registered value. */
export function clearSecretsForTests(): void {
  secrets.clear();
  ordered = [];
}

// scheme://user:password@ — bounded; stops at whitespace, quotes, backslashes and '/'.
const CONNECTION_STRING_RE = /([A-Za-z][A-Za-z0-9+.-]{0,31}:\/\/)([^\s:@/"'\\]{0,256}):([^\s@/"'\\]{1,256})@/g;
// Authorization: Bearer <token> — bounded token length.
const BEARER_RE = /\b(Bearer)[ \t]{1,8}[A-Za-z0-9._~+/=:-]{1,4096}/gi;

export function scrub(line: string): string {
  let out = line;
  for (const s of ordered) {
    if (out.includes(s)) out = out.split(s).join(REDACTED);
  }
  if (out.includes('://') && out.includes('@')) {
    out = out.replace(CONNECTION_STRING_RE, `$1$2:${REDACTED}@`);
  }
  if (out.includes('earer') || out.includes('EARER')) {
    out = out.replace(BEARER_RE, `$1 ${REDACTED}`);
  }
  return out;
}
