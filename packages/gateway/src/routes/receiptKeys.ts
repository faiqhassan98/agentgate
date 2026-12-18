import express from 'express';
import { createPublicKey } from 'node:crypto';
import type { KeyRing } from '../config';
import type { ReceiptKeyPair } from '../receipt/signer';

export function receiptKeysRouter(keyRing?: KeyRing<ReceiptKeyPair>): express.Router {
  const router = express.Router();

  router.get('/', (_req, res): void => {
    if (!keyRing) {
      res.json({ keys: [] });
      return;
    }
    const keys = Array.from(keyRing.keys.entries()).map(([id, pair]) => {
      const pubPem = createPublicKey({ key: pair.publicKey, format: 'der', type: 'spki' })
        .export({ type: 'spki', format: 'pem' }) as string;
      return { id, public_key_pem: pubPem, active: id === keyRing.activeKeyId };
    });
    res.setHeader('Cache-Control', 'no-store');
    res.json({ keys });
  });

  return router;
}
