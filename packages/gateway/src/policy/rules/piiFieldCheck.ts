import { ReasonCode } from '../../errors/codes';
import type { PolicyVerdict } from '../types';

// Key-name normalisation: lowercase + strip underscores and hyphens
function normaliseKey(k: string): string {
  return k.toLowerCase().replace(/[_-]/g, '');
}

// Tokens that use substring match (appear anywhere in the normalised key)
const SUBSTRING_TOKENS = ['email', 'password', 'passwd', 'creditcard', 'socialsecurity'];

// Tokens that use exact or suffix match (key === token || key.endsWith(token))
// Excludes 'name' per spec; explicitly excludes 'iphone', 'ipaddress', 'macaddress'
const SUFFIX_TOKENS = ['dob', 'ssn', 'phone', 'address'];

// Explicit exclusions: normalised keys that must not be flagged.
// phone is a SUFFIX_TOKEN, so device/audio keys ending in 'phone' must be excluded explicitly.
const EXCLUSIONS = new Set([
  'iphone', 'ipaddress', 'macaddress',
  'microphone', 'earphone', 'headphone', 'saxophone',
]);

function isPiiKey(raw: string): boolean {
  const k = normaliseKey(raw);
  if (EXCLUSIONS.has(k)) return false;
  for (const token of SUBSTRING_TOKENS) {
    if (k.includes(token)) return true;
  }
  for (const token of SUFFIX_TOKENS) {
    if (k === token || k.endsWith(token)) return true;
  }
  return false;
}

// Free-text field names whose string values are pattern-scanned (normalised)
const FREE_TEXT_FIELDS = new Set(['description', 'body', 'message', 'comment', 'text', 'content', 'note', 'notes']);

// Patterns applied to free-text string values
const EMAIL_RE   = /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/;
// Only explicit phone formats — not bare digit strings
const PHONE_RE   = /(?:\+\d{1,3}[-.\s]?)?\(?\d{3}\)?[-.\s]\d{3}[-.\s]\d{4}\b/;
const SSN_RE     = /\b\d{3}-\d{2}-\d{4}\b/;

function hasPiiPattern(value: string): boolean {
  return EMAIL_RE.test(value) || PHONE_RE.test(value) || SSN_RE.test(value);
}

/**
 * Recursively walks the payload. Uses a WeakSet to guard against circular references.
 * Key-name scan on all object keys; pattern scan on string values in free-text fields.
 */
function scanValue(
  value: unknown,
  keyName: string | null,
  seen: WeakSet<object>,
): boolean {
  if (value === null || value === undefined) return false;

  if (typeof value === 'string') {
    if (keyName !== null && FREE_TEXT_FIELDS.has(normaliseKey(keyName))) {
      if (hasPiiPattern(value)) return true;
    }
    return false;
  }

  if (Array.isArray(value)) {
    if (seen.has(value)) return false;
    seen.add(value);
    for (const item of value) {
      if (scanValue(item, keyName, seen)) return true;
    }
    return false;
  }

  if (typeof value === 'object') {
    if (seen.has(value as object)) return false;
    seen.add(value as object);
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      if (isPiiKey(k)) return true;
      if (scanValue(v, k, seen)) return true;
    }
    return false;
  }

  return false;
}

export function piiFieldCheckRule(_toolName: string, payload: unknown, piiAllowed: boolean): PolicyVerdict {
  if (piiAllowed) {
    return { rule: 'piiFieldCheck', outcome: 'allow' };
  }
  const found = scanValue(payload, null, new WeakSet());
  if (found) {
    return { rule: 'piiFieldCheck', outcome: 'escalate', reason: ReasonCode.ESCALATED_PII_OUT_OF_SCOPE };
  }
  return { rule: 'piiFieldCheck', outcome: 'allow' };
}
