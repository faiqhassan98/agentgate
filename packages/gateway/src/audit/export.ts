import { openSync, writeSync, closeSync, renameSync, fsyncSync, unlinkSync } from 'node:fs';
import { dirname } from 'node:path';
import type { Pool } from 'pg';
import type { KeyRing } from '../config';
import { canonicalize, hmacHex } from './canonical';
import { SafeMessageError } from '../logging/safeError';
import { eventKeyIdColumn } from '../db/sizeLimits';

export interface ChainHeadExport {
  seq_no: number;
  event_hash: string;
  hmac_key_id: string;
  signature_key_id: string;
  exported_at: string; // ISO-8601 from DB clock_timestamp()
  signature: string;
}

/**
 * Reads the current audit_chain_head + the matching event's hmac_key_id from the DB
 * (using clock_timestamp() for the timestamp), signs the canonical form with the active
 * audit key, writes the result atomically to `outputPath` with mode 0600, and returns
 * the signed export object.
 *
 * The temp file is opened with mode 0600 (wx flag — exclusive create) before data is
 * written. If a stale .tmp already exists it is unlinked and retried. fsync is called
 * before close, then the temp file is renamed into place so the final path is never
 * world-readable even transiently.
 */
export async function exportChainHead(
  pool: Pool,
  auditHmacKeys: KeyRing<string>,
  outputPath: string,
): Promise<ChainHeadExport> {
  const { rows } = await pool.query<{
    seq_no: string;
    event_hash: string;
    hmac_key_id: string;
    exported_at: Date;
  }>(
    `SELECT h.seq_no, h.event_hash, clock_timestamp() AS exported_at,
            ${eventKeyIdColumn('ae')}
     FROM audit_chain_head h
     LEFT JOIN audit_events ae ON ae.seq_no = h.seq_no
     WHERE h.id = 1`,
  );
  if (!rows[0]) throw new SafeMessageError('audit_chain_head missing — run migrations');

  const row = rows[0];
  const seqNo = Number(row.seq_no);
  const eventHash = row.event_hash;
  const hmacKeyId = row.hmac_key_id ?? '';
  const exportedAt = row.exported_at.toISOString();
  const signatureKeyId = auditHmacKeys.activeKeyId;

  const signKey = auditHmacKeys.keys.get(signatureKeyId);
  if (!signKey) throw new SafeMessageError('audit key ring: the active key ID is not in the key ring', { keyId: signatureKeyId });

  const canonical = canonicalize({
    event_hash: eventHash,
    exported_at: exportedAt,
    hmac_key_id: hmacKeyId,
    seq_no: seqNo,
    signature_key_id: signatureKeyId,
  });
  const signature = hmacHex(signKey, canonical);

  const exportObj: ChainHeadExport = {
    seq_no: seqNo,
    event_hash: eventHash,
    hmac_key_id: hmacKeyId,
    signature_key_id: signatureKeyId,
    exported_at: exportedAt,
    signature,
  };

  const tmpPath = `${outputPath}.tmp`;
  const json = JSON.stringify(exportObj, null, 2);
  let fd: number | null = null;
  try {
    try {
      fd = openSync(tmpPath, 'wx', 0o600);
    } catch (e) {
      if ((e as NodeJS.ErrnoException).code === 'EEXIST') {
        unlinkSync(tmpPath);
        fd = openSync(tmpPath, 'w', 0o600);
      } else {
        throw e;
      }
    }
    writeSync(fd, json, 0, 'utf8');
    fsyncSync(fd);
  } finally {
    if (fd !== null) closeSync(fd);
  }
  renameSync(tmpPath, outputPath);

  // fsync the containing directory so the rename (directory entry update) is durable.
  const dirFd = openSync(dirname(outputPath), 'r');
  try { fsyncSync(dirFd); } finally { closeSync(dirFd); }

  return exportObj;
}
