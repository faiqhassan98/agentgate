import type { PoolClient } from 'pg';
import type { ActionClass } from '../tools/registry';
import type { Event } from '../state-machine/machine';

export interface PolicyVerdict {
  rule: string;
  outcome: 'allow' | 'escalate' | 'block';
  reason?: string;
}

export interface PolicyParams {
  toolName: string;
  actionClass: ActionClass;
  riskTier: number;
  actorId: string;
  idempotencyKey: string;
  payload: unknown;
  advisorySignal?: { confidence: number };
  clockOverride: Date | null;
}

export interface PolicyOutput {
  event: Event;
  verdicts: PolicyVerdict[];
}

/** client is the caller's in-progress transaction; DB-touching rules join it */
export type PolicyFn = (params: PolicyParams, client: PoolClient) => Promise<PolicyOutput>;
