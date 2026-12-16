import { ReasonCode } from '@gateway/errors/codes';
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

// Bounded email regex: local part ≤64 chars (RFC 5321), each domain label ≤63 chars,
// up to 10 labels. Only tested when '@' is present to avoid scanning long strings.
const EMAIL_RE = /\b[A-Za-z0-9._%+-]{1,64}@(?:[A-Za-z0-9-]{1,63}\.){1,10}[A-Za-z]{2,63}\b/;
// Phone: bounded digit groups prevent backtracking on long digit strings.
const PHONE_RE = /(?:\+\d{1,3}[-.\s]?)?\(?\d{3}\)?[-.\s]\d{3}[-.\s]\d{4}\b/;
// SSN: fully anchored with \b, no ambiguous quantifiers.
const SSN_RE   = /\b\d{3}-\d{2}-\d{4}\b/;

export function hasPiiPattern(value: string): boolean {
  // Gate email regex on '@' presence to avoid scanning long strings without it.
  if (value.includes('@') && EMAIL_RE.test(value)) return true;
  return PHONE_RE.test(value) || SSN_RE.test(value);
}

/**
 * Recursively walks the payload. Uses a WeakSet to guard against circular references.
 * Key-name scan on all object keys; pattern scan on EVERY string value at any depth.
 */
function scanValue(
  value: unknown,
  seen: WeakSet<object>,
): boolean {
  if (value === null || value === undefined) return false;

  if (typeof value === 'string') {
    return hasPiiPattern(value);
  }

  if (Array.isArray(value)) {
    if (seen.has(value)) return false;
    seen.add(value);
    for (const item of value) {
      if (scanValue(item, seen)) return true;
    }
    return false;
  }

  if (typeof value === 'object') {
    if (seen.has(value as object)) return false;
    seen.add(value as object);
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      if (isPiiKey(k)) return true;
      if (scanValue(v, seen)) return true;
    }
    return false;
  }

  return false;
}

export function piiFieldCheckRule(_toolName: string, payload: unknown, piiAllowed: boolean): PolicyVerdict {
  if (piiAllowed) {
    return { rule: 'piiFieldCheck', outcome: 'allow' };
  }
  const found = scanValue(payload, new WeakSet());
  if (found) {
    return { rule: 'piiFieldCheck', outcome: 'escalate', reason: ReasonCode.ESCALATED_PII_OUT_OF_SCOPE };
  }
  return { rule: 'piiFieldCheck', outcome: 'allow' };
}
