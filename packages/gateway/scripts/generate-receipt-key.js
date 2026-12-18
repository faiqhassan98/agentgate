#!/usr/bin/env node
'use strict';
const { generateKeyPairSync, createPublicKey } = require('crypto');

const { privateKey } = generateKeyPairSync('ed25519', {
  privateKeyEncoding: { type: 'pkcs8', format: 'der' },
  publicKeyEncoding:  { type: 'spki',  format: 'der' },
});

const privB64 = Buffer.from(privateKey).toString('base64url');
const pubPem = createPublicKey({ key: Buffer.from(privateKey), format: 'der', type: 'pkcs8' })
  .export({ type: 'spki', format: 'pem' });

console.log('# Add to RECEIPT_SIGNING_KEYS env var (combine with RECEIPT_SIGNING_ACTIVE_KEY_ID=k1):');
console.log(`RECEIPT_SIGNING_KEYS=k1:${privB64}`);
console.log('RECEIPT_SIGNING_ACTIVE_KEY_ID=k1');
console.log('');
console.log('# Public key PEM (for verify-receipt CLI and GET /receipt-keys):');
console.log(pubPem);
