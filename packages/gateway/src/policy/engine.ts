import type { PoolClient } from 'pg';
import type { GatewayConfig } from '../config';
import type { ToolCatalog } from '../tools/registry';
import { ReasonCode } from '../errors/codes';
import type { Event } from '../state-machine/machine';
import { circuitBreakerRule } from './rules/circuitBreaker';
import { actionClassRule } from './rules/actionClass';
import { parameterSchemaRule } from './rules/parameterSchema';
import { resourceAllowlistRule } from './rules/resourceAllowlist';
import { escalationCapRule } from './rules/escalationCap';
import { rateCapRule } from './rules/rateCap';
import { piiFieldCheckRule } from './rules/piiFieldCheck';
import { advisorySignalRule } from './rules/advisorySignal';
import type { PolicyFn, PolicyOutput, PolicyParams, PolicyVerdict } from './types';
import { SafeMessageError } from '../logging/safeError';

/** Combines all verdicts: any block → block; else any escalate → escalate; else allow. */
export function combineVerdicts(verdicts: PolicyVerdict[]): Event {
  const blocks = verdicts.filter(v => v.outcome === 'block');
  if (blocks.length > 0) {
    const b = blocks[0]!;
    if (!b.reason) throw new SafeMessageError('a block verdict has no reason', { rule: b.rule });
    return { type: 'policy_block', reason: b.reason as ReasonCode };
  }
  const escalates = verdicts.filter(v => v.outcome === 'escalate');
  if (escalates.length > 0) {
    const e = escalates[0]!;
    if (!e.reason) throw new SafeMessageError('an escalate verdict has no reason', { rule: e.rule });
    return { type: 'policy_escalate', reason: e.reason as ReasonCode };
  }
  return { type: 'policy_allow' };
}

/**
 * Creates the full policy engine. The returned PolicyFn joins the caller's transaction.
 *
 * pg_advisory_xact_lock(hashtext(actorId)) is taken at the start to serialise concurrent
 * policy evaluations for the same actor. Without this lock, two parallel requests from the
 * same actor could both read an escalation count of 9, both pass the cap check, and both
 * add an escalated event — letting the count reach 11 before either is blocked. The lock
 * is transaction-scoped and released automatically on COMMIT/ROLLBACK.
 */
export function createPolicyEngine(config: GatewayConfig, catalog: ToolCatalog): PolicyFn {
  const threshold = config.advisoryThreshold;

  return async function policyEngine(params: PolicyParams, client: PoolClient): Promise<PolicyOutput> {
    const { toolName, actionClass, actorId, payload, advisorySignal, clockOverride } = params;

    // Serialise per-actor policy evaluation to make escalation/grind cap counts accurate
    // under concurrency. Lock is transaction-scoped — released on COMMIT/ROLLBACK.
    // Actor IDs come from config (AGENT_ID / APPROVER_ID), so the set of distinct IDs is small
    // and stable. hashtext() returns a 32-bit integer: in the rare event two different actor IDs
    // collide to the same hash, the only effect is that those two actors unnecessarily serialise
    // each other's requests — cap counts remain correct because the queries always use the string
    // actor_id, not the lock key. This does NOT allow one actor to bypass the other's caps.
    await client.query('SELECT pg_advisory_xact_lock(hashtext($1))', [actorId]);

    const verdicts: PolicyVerdict[] = [];

    // Rules run in order 1–8; all run regardless of earlier verdicts (do not short-circuit).
    // Order determines which block/escalate reason is reported first.
    verdicts.push(await circuitBreakerRule(client, toolName, clockOverride, config.circuitBreakerResetSecs));

    verdicts.push(actionClassRule(actionClass));

    verdicts.push(parameterSchemaRule(toolName, payload, catalog));

    verdicts.push(resourceAllowlistRule(toolName, payload, catalog));

    // Rule 5: escalation cap + grind cap (returns two verdicts)
    verdicts.push(...await escalationCapRule(client, actorId, actionClass, clockOverride));

    // rateCapRule increments the counter even when another rule has already returned a block.
    // This is intentional (all rules run per spec §6). A blocked call still consumes quota,
    // which is conservative and correct — the cap verdict is simply overridden by combineVerdicts.
    verdicts.push(await rateCapRule(client, actorId, toolName, actionClass, clockOverride));

    const piiAllowed = catalog.lookup(toolName)?.piiAllowed ?? false;
    verdicts.push(piiFieldCheckRule(toolName, payload, piiAllowed));

    verdicts.push(advisorySignalRule(advisorySignal, threshold));

    const event = combineVerdicts(verdicts);
    return { event, verdicts };
  };
}
