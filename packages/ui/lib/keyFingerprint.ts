/** DER bytes from a PEM block (gateway-served SPKI public key). Lines are split, never regex-scanned. */
export function pemToDer(pem: string): Uint8Array<ArrayBuffer> {
  const b64 = pem.split('\n').map(l => l.trim()).filter(l => l.length > 0 && !l.startsWith('-----')).join('');
  const bin = atob(b64);
  const out = new Uint8Array(new ArrayBuffer(bin.length));
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

/**
 * SHA-256 of the key's DER (SPKI) bytes, hex in groups of 4, for comparing
 * against a fingerprint obtained some other way. null when WebCrypto's digest
 * isn't available (non-secure context).
 */
export async function keyFingerprint(pem: string, subtle: SubtleCrypto | undefined = globalThis.crypto?.subtle): Promise<string | null> {
  if (!subtle) return null;
  const digest = new Uint8Array(await subtle.digest('SHA-256', pemToDer(pem)));
  const hex = Array.from(digest, b => b.toString(16).padStart(2, '0')).join('');
  const groups: string[] = [];
  for (let i = 0; i < hex.length; i += 4) groups.push(hex.slice(i, i + 4));
  return groups.join(' ');
}
