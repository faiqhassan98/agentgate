/**
 * Test only: the idempotency lookup as it was at 930e1b3, before it went by run row. It
 * walks every 'proposed' event under (actor, key), oldest first. Kept unchanged as the
 * reference the lookup in src/services/ActionService.ts is compared with.
 */
import type { PoolClient } from 'pg';
import type { GatewayConfig } from '@gateway/config';
import { logger } from '@gateway/logger';
import { metaOf, VIEW_ROW_COLUMNS, type EventRow, type ViewRow } from '@gateway/audit/proof';
import { chainedEventFromRow, eventHashProblem } from '@gateway/audit/chain';
import { UnverifiedAlerts } from '@gateway/audit/alerts';
import { forEachEventAt, locateEvents } from '@gateway/audit/eventReads';

/** Proposed events looked at per query (all of them are looked at: no row cap decides the result). */
const PROPOSED_PAGE = 1000;

/**
 * The run the gateway recorded under (actor, key): the oldest verified
 * 'proposed' event by this actor under this key (index audit_events_proposed_idem)
 * whose run row still exists. A run deleted by retention frees its key, as
 * before. Junk events under the key are skipped and reported (capped per read).
 *
 * 'key_missing': an event under the key is signed with an audit key id that is
 * registered (migration 029) but not in this instance's ring (an instance
 * started before a rotation registered it). It can't be checked here, so the
 * request is refused rather than risk a second run. A key id that was never
 * registered is junk.
 */
export async function findProposedRunByEvents(
  client: PoolClient, config: GatewayConfig, actorId: string, idempotencyKey: string,
): Promise<ViewRow | null | 'key_missing'> {
  for (let after = 0; ;) {
    // Located, then loaded in bounded queries (src/audit/eventReads.ts, migration 032).
    const locs = await locateEvents(client,
      `event_type = 'proposed' AND actor_id = $1 AND metadata->>'idempotency_key' = $2 AND seq_no > $3`,
      [actorId, idempotencyKey, after], PROPOSED_PAGE);
    if (locs.length === 0) return null;
    after = locs[locs.length - 1]!.seq;
    // Verified group by group; only the key ids and the runs of matching verified events are kept.
    const otherKeys = new Set<string>();
    const runs: string[] = [];
    const alerts = new UnverifiedAlerts('idempotent_replay');
    await forEachEventAt<EventRow>(client, locs, page => {
      for (const r of page) {
        const kid = r.hmac_key_id;
        // A registered key id has at most 32 characters (migration 029).
        if (typeof kid === 'string' && kid.length <= 32 && !config.auditHmacKeys.keys.has(kid)) otherKeys.add(kid);
        const e = chainedEventFromRow(r);
        const why = eventHashProblem(e, config.auditHmacKeys);
        if (why !== null) { alerts.add(e, why); continue; }
        if (e.actorId === actorId && metaOf(e)['idempotency_key'] === idempotencyKey && e.actionRunId !== null) runs.push(e.actionRunId);
      }
    });
    alerts.finish();
    const notInRing = [...otherKeys];
    if (notInRing.length > 0) {
      const { rows: reg } = await client.query<{ key_id: string }>(
        'SELECT key_id FROM audit_key_registry WHERE key_id = ANY($1::text[])', [notInRing]);
      if (reg.length > 0) {
        logger.error({ step: 'audit_key_missing', keyIds: reg.map(r => r.key_id) },
          'an audit key id registered in the database is not in this instance\'s AUDIT_HMAC_KEYS; idempotent request refused. Restart the instance with the full ring');
        return 'key_missing';
      }
    }
    for (const id of runs) {
      const { rows: run } = await client.query<ViewRow>(`SELECT ${VIEW_ROW_COLUMNS} FROM action_runs WHERE id = $1`, [id]);
      if (run[0]) return run[0];
    }
    if (locs.length < PROPOSED_PAGE) return null;
  }
}
