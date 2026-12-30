/**
 * Fixed throwaway values the legacy fixtures (test/fixtures/legacy/*.sql) were
 * generated with. Test-only: they protect nothing and must never be used
 * outside tests.
 */
export const LEGACY = {
  appPassword: 'legacy-fixture-app-pw-not-a-secret',
  agentId: 'legacy-agent',
  agentToken: 'legacy-agent-token-not-a-secret-000',
  approverId: 'legacy-approver',
  approverToken: 'legacy-approver-token-not-a-secret-0',
  auditKeyId: 'k1',
  auditKey: 'legacy-fixture-audit-key-not-a-secret!!',
  payloadKeyHex: 'ca1b7fe9756b91200c877a3565d1654415e831df9323d65ab3bea35ad5fe8c48',
  redactionKey: 'legacy-fixture-redaction-not-a-secret',
  receiptPrivB64url: 'MC4CAQAwBQYDK2VwBCIEIHJd3CZwUF28C4q7KMjPR1rUa1LBEBVV017uzKq3l_L0',
} as const;
