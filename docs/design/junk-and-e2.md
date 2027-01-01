# Junk events and streaming evidence: design

Status: item 2 is built. Items 1 and 3 are approved designs, not built. Base: `main` at 930e1b3.

It covers the three items that block a pilot (`docs/operations.md`, "Open before any pilot"):

1. Junk audit events on a genuine run.
2. Junk events under a genuine (actor, idempotency key).
3. E2: evidence format v2, written and verified as a stream.

Every claim carries one of these marks:

- **[M]** measured on a throwaway database (setup in the [appendix](#appendix-how-this-was-measured)). "Prototype" means a scratch copy of the gateway, not product code.
- **[R]** read from the code at 930e1b3.
- **[A]** assumed: reasoned or estimated, not tested. Each needs a test before it is relied on.

## Summary

| Item | Recommended design | Migration | Today, with 300k junk events | Prototype |
| --- | --- | --- | --- | --- |
| 1 | **Keyed event slots.** Every proof event gets a tag only the audit key can compute, unique in the database. Reads ask for the tags, so junk is never read. | Yes | Status 8.7 s, approval screen 9.6 s, evidence 8.1 s [M] | Status 2.2 ms, evidence 13–17 ms [M] |
| 2 | **Look up by run row.** Find the rows under (actor, key), then prove each one's proposal. **Built.** | No | 8.3 s per request [M] | 2.9 ms [M] |
| 3 | **NDJSON stream.** Other runs' events appear only as chain hashes; one signature at the end. | No | 1.1M-event window: the export fails, even with a 2 GB heap [M] | 73.8 MB in 5.6 s, 103 MB of process memory [M] |

Build order: **2, then 1, then 3** ([why](#how-the-three-affect-each-other-and-build-order)).

## Decisions

Made by the owner after the first version of this document:

| Decision | Terms |
| --- | --- |
| Keyed event slots (item 1, Design A) | Approved, if writes cost at most **0.5 ms more per transaction** and **10% of throughput** |
| Identity events | Approved: covered by [slots of their own](#identity-events) in item 1's migration |
| Other runs' events only as hashes in v2 | Approved |
| Junk from before the slot cutoff | Documented only. The repair command (Design C) isn't built. |

What follows from them:

- **The write cost is a condition, not an estimate.** The prototype measured about 0.7 ms with one writer, which is over the limit [M]. It made extra queries that the design below drops. If the build still misses either limit, it stops and reports where the time goes.
- **Junk from before the upgrade stays slow** for the runs it names. No more can be added to that part.
- **Auditors see less in v2.** Other runs' events become hashes. That is also a privacy gain: v1 bundles contain them in full.

## Threat model

The attacker has the gateway's database login (`agentgate_app`) and no keys. The design must prevent:

- unauthorised execution;
- forged records or receipts;
- loss of genuine data, including hiding it;
- damage that remains after the password is rotated and the attacker's sessions are ended.

Disruption that stops with the attacker's access is only documented.

What the login can do to `audit_events` today [R]:

- It can `SELECT` and `INSERT`. It has no `UPDATE`, `DELETE` or `TRUNCATE`.
- It can only append at the chain head plus one, with the right previous hash (migration 026). It can't insert behind existing events.
- It can't create or drop indexes, constraints, columns or triggers.
- It can name any run, actor, event type and registered key id. It can't produce a valid event HMAC.
- It can't add events to a run before the run exists: the run id is a random UUID, and a run row whose id already has events is refused (026). **So a genuine run's first event is always its genuine `proposed` event.**

---

## Item 1: junk events on a genuine run

### Today

`loadRunEvents` (`src/audit/proof.ts`) selects every event with the run's id and a type in `PROOF_EVENT_TYPES`, then checks each one's HMAC [R]. Status, result, approval detail, approve, reject, Slack, receipts, idempotent replay, `recover-runs` and the executor's check before a connector call all depend on it [R].

The evidence export (`locateWindows` in `src/services/EvidenceService.ts`) reads every event naming the run, of any type [R].

Median times [M]:

| Junk events on the run | 0 | 10k | 100k | 300k |
| --- | --- | --- | --- | --- |
| Status, junk of a proof type | 12.6 ms | 240 ms | 2.3 s | 8.7 s |
| Status, junk of another type | 2.0 ms | 1.7 ms | 5.5 ms | **300 ms** |
| Approval detail, junk of a proof type | 160 ms | 421 ms | 2.5 s | 9.6 s |
| Evidence, junk of a proof type after the run ended | 162 ms | 413 ms | 2.5 s | 8.1 s |
| Evidence, junk of another type after the run ended | 152 ms | 402 ms | 2.6 s | 7.6 s |

Two results differ from what the documentation suggests:

- **Junk of other types isn't free.** At 300k the planner gave up the index and scanned the whole log (2.2M events) [M].
- **The run index pays all the time, not only on request.** One run in `outcome_unknown` with 100k junk `failed` events kept an idle gateway at **83% of a CPU core** [M]. `removeFinished` re-reads them on each pass, scheduled every second, and such a run never leaves the index [R]. This also survives a password rotation.

### Every reader of `audit_events`

Found by searching the gateway's source for the table and for each function that reads it [R]. "Slots" says what the reader does after item 1.

**Readers that junk on a run or an identity slows down**

| Reader | Reads today | Slots |
| --- | --- | --- |
| `loadRunEvents` (`audit/proof.ts`): status, result, detail, approve, reject, Slack, idempotent replay, `recover-runs`, the executor's proof, receipt repair's proof | Every event of a proof type naming the run | **Yes** |
| `viewPage` (`routes/runs.ts`): the run lists | The same, for a page of runs | **Yes**, one query per page |
| `RunIndex.removeFinished` (`runIndex/index.ts`) | Finishing types of every entry, every second | **Yes** |
| `locateWindows` (`EvidenceService.ts`) | Every event naming the run, of any type | **Yes** for the proof events, then the 20 rows after the last one by `seq_no` |
| `checkApproversAllowed` (`audit/proof.ts`) | Every `identity_created` and `identity_disabled` event naming an approver; no index fits | **Yes**, [identity slots](#identity-events) |
| `findCandidates` (`receipt/repair.ts`) | The first decision event of each run, inside one SQL join | **Yes, after a change.** SQL can't compute a tag. Page over the runs first, then look up the `approved` and `rejected` slots of the page. |

**Readers that look at one event per run**

| Reader | Reads | Slots |
| --- | --- | --- |
| `firstProposed` (`audit/proposals.ts`): executor and sweeper walks, run lists, index build and follower, hidden count, `recover-runs`, agent export, idempotency lookup | The run's first `proposed` event | **No.** It is one index step whatever the junk, and a genuine run's first event is always its genuine proposal. It also has to judge junk runs, which have no slot, and `recover-runs` reports the key id their event names. Item 2 rewrote its query ([why](#two-planner-traps)). |
| `underUnknownKey` (`EvidenceService.ts`): why a run was left out of an agent export | The key id of the run's first `proposed` event | **No.** It asks about runs with no verifiable proposal, so there is no key to compute a slot with. One event per run. Its query still has the form that falls into the planner trap, so **item 1 must give it `firstProposed`'s form**. |

**Readers that go by position in the log**

| Reader | Reads | Slots |
| --- | --- | --- |
| `neighbours` (`audit/proof.ts`) | The event before and after each proven one | **No.** At most two per proven event. |
| `batchFlush` (`audit/writer.ts`) | The head event | **No.** One row. It also looks up slots for votes and strikes. |
| Evidence window (`EvidenceService.ts`) | Every event in the window | **No.** The window is the chain. Item 3 bounds its memory. |
| Run index follower, its watermark, and this instance's own events (`runIndex/index.ts`) | Each new event once | **No.** It has to see what was appended. Ends with the attacker. |
| Hidden count (`runIndex/hidden.ts`) | The watermark event, and the proposals of a bounded span | **No.** Bounded. |
| `verify-chain` | The whole chain | **No.** It checks everything by design, and will also recompute each tag. |
| `export-head` (`audit/export.ts`), and the head in `GET /audit` | The head event | **No.** One row. |
| `loadChain` (`audit/writer.ts`) | The whole chain | **No.** Loads all of it by design. |
| Insert and append triggers (026), `audit_lock_head()` | Whether a new run's id or correlation id already has events; the last event | **No.** Existence checks on an index. |

**Readers that aren't about one run**

| Reader | Reads | Slots |
| --- | --- | --- |
| `GET /audit` (`routes/audit.ts`) | A page of stored events | **No.** It shows what the table holds, junk included, and is documented as not a proof. |
| `reconcileSummary` (`verify-chain`) | Each run's latest event with a `to` field | **No.** It runs only after the whole chain has verified, so there is no junk left to read. |
| `register-audit-keys` | The earliest event under a key id | **No.** The question is about a key, not a run. Owner command; no index fits, so it can read the whole log once per new id. |
| `escalationCapRule`, and the mismatch caps in `ActionService.ts` | How many events of one type an agent has in the last 5 minutes | **No.** Slots have no place for "any run of this agent". Their own problem, reading old events, is [fixed](#other-findings-outside-the-three-items). |

`verify-evidence` reads files, not the table.

### Design A: keyed event slots (recommended)

Each proof event a run can have gets a fixed place, a *slot*, named by a tag. Only a holder of the audit key can compute the tag. The gateway asks for the tags it can compute, by equality on a unique index. Junk has no valid tag, so it is never returned.

It extends a pattern already used for receipts, execution claims and idempotency (`src/audit/tags.ts`, migration 028) [R].

**Schema**

- `audit_events.slot_tag TEXT`, nullable, no default.
- A unique index on `(slot_tag) WHERE slot_tag IS NOT NULL`.
- A `CHECK … NOT VALID`, so it applies to new rows only:
  - an event of a proof type, and `identity_created` and `identity_disabled`, must have a tag of 64 hex characters;
  - an event of any other type must have none.
  - The pattern test needs `COALESCE(…, false)`, because a `CHECK` whose result is NULL passes.
- A one-row table with the chain head at migration time, the *slot cutoff*. The owner writes it and the gateway only reads it, like `audit_binding_cutoff`.

**The tag**

```
HMAC-SHA256(audit key of the run's proposed event,
            "pactra:event_slot:v1\0" + length-prefixed (run id, event type, n, attempt))
```

- `n` and `attempt` are defined [below](#numbering-and-paging).
- All of a run's tags use the key that signed its proposal, so a key rotation during the run doesn't move its slots.

#### Numbering and paging

The first version said "read on while the last page is full". That could miss events. A run with four votes from before the cutoff would have given its next vote `n` = 5, slots 1 to 4 would have stayed empty, and the reader would have stopped after an empty first page. In a quorum approval that drops a genuine vote. For strikes it drops a strike.

Three rules close this:

1. **`n` counts slots, not events.** The first vote written *after the cutoff* gets `n` = 1, however many older ones exist. Older votes are found the old way ([below](#runs-from-before-the-migration)).
2. **Slots have no gaps.** A writer uses `n` only if slot `n` − 1 holds a verified event. It finds `n` with the reader's own function, while it holds the chain-head lock, so two writers can't pick the same one or skip one. Events are never deleted, so a gap can't appear later.
3. **A place is free only when it has no row at all.** Places are named by (`n`, `attempt`), starting at `attempt` 0:

| What the place holds | What it means |
| --- | --- |
| No row | Free. Slot `n` was never written, and by rule 2 nor was any later one. **Stop.** |
| A row that verifies for this run and type | Slot `n`. Go on to `n` + 1. |
| A row under a registered key missing from this ring | It may be genuine. **Refuse.** |
| Any other row | Junk. Look at the same `n` with `attempt` + 1. |

Types that occur once per run (the transitions and `execution_claimed`) have only `n` = 1, and the same table.

**Paging.** The first query asks for `attempt` 0 of every single type, and of votes and strikes 1 to 4. Afterwards, for each type:

- ask for the next `attempt` of every `n` that held junk;
- ask for the next four `n` if none of the four just read turned out to be free.

It ends when each type has reached a free place. What decides is the free place, not how full a page is. A junk row in slot 2 therefore can't make the reader stop before a genuine vote at (2, 1) or (3, 0).

**How far `attempt` can go.** A place can hold junk only if its tag was public before the gateway wrote it, and only a database restore makes that possible ([below](#what-an-attacker-with-the-login-can-do)). A tag for `attempt` 1 becomes public only once it is used, so junk at `attempt` 1 needs a second restore. The number of extra rounds is at most the number of restores [A].

**Writing.** `batchFlush` sets the tag while it holds the chain-head lock, in the same transaction as the event:

- **Single types** are written at `attempt` 0 with no lookup. If the unique index refuses, the transaction fails, and the retry looks the place up with the table above. A verified row there means a second genuine event, which is refused.
- **Votes and strikes** need one lookup, as above. They are rare.
- **The key id** comes from the caller, which has just proven the run. A caller that hasn't needs one more lookup [A].

The prototype looked up every event and found the key with another query, so its cost should be an upper bound [A].

If no proposal slot is found for a run that isn't a legacy one, the gateway compares the key registry with its ring, and names a missing key id in the log. That reads no junk.

#### Runs from before the migration

Events up to the cutoff have no tags. A *legacy run* is one whose proposal is at or before the cutoff.

**Recognising one.** Read the `seq_no` of the run's first `proposed` event with `firstProposed`, one index step. In a genuine run that event is the genuine proposal (026), so junk can't change the answer:

- at or before the cutoff: legacy;
- after it: slots only. The old way is never used, even if no slot is found. The run is then unproven.

The slot query goes first, so runs with a verified proposal slot skip this step.

**Reading one.** Two parts, joined in `seq_no` order:

1. Events up to the cutoff, by run and type.
2. Slots, for everything after it. Their key is the one that signed the legacy proposal.

Part 1 must not walk the junk after the cutoff, and both obvious queries do worse than they look. On a log of 500,000 events where one run owns 300,000, with right statistics [M]:

| Query for events up to the cutoff | What PostgreSQL read | Time |
| --- | --- | --- |
| `run = … AND type = ANY(…) AND seq_no <= cutoff` | The whole log up to the cutoff, by primary key | 53 ms |
| `(run, type, seq) > (…, 0) AND (run, type, seq) <= (…, cutoff)` | The run's junk after the cutoff too: PostgreSQL 16 doesn't stop at such an upper bound | 81 ms |
| `(run, type, seq) > (…, last)` in order, a page at a time, cutoff checked outside the `LIMIT` | One page for each type | **0.24 ms** |

The third is the design. It stops at the first event past the cutoff, so it reads at most one page of later junk for each type. It read the same rows with no column statistics [M]. Junk from *before* the cutoff is still read, as decided.

#### Identity events

With identities in the database, a decision counts only if the approver had an `identity_created` event with role `approver` before it, and no `identity_disabled` event before it [R]. `checkApproversAllowed` reads every such event naming the approver: 2.8 s with 100k junk events, and 404 ms with none on a 6.5M-event log, because no index fits [M].

**Which events.** `identity_created` and `identity_disabled`. `identity_rotated` and `identity_committed` aren't read by any proof [R], so they get no slot, and the `CHECK` refuses a tag on them.

**The tag**

```
HMAC-SHA256(audit key of the identity's identity_created event,
            "pactra:identity_slot:v1\0" + length-prefixed (identity id, event type, attempt))
```

- **Numbering.** None. Each event happens at most once per identity: an id is a primary key, a row can't be deleted, and a disabled identity can't be enabled again [R]. `attempt` works as for runs.
- **Separate domain.** An identity could be named like a run id. The different prefix keeps the two sets of tags apart.
- **Who writes.** Only `manage-identity`, run by the owner, through the same `batchFlush` [R].

**Rotation.** Both events use the key that signed `identity_created`. The reader doesn't know which that is, so it tries each key in the ring, as for runs.

- If the disabling event were tagged with its own key, a gateway without that key couldn't compute the tag. It wouldn't see that the approver was disabled. With the creation key it finds the row, can't verify it, and refuses.
- If the creation key has left the ring, `identity_created` can't be verified and the approver is refused already, as today [R]. `manage-identity disable` then uses the active key, so that disabling always works.

**Legacy.** Every approver that exists today was created before the cutoff, so this path matters from the first day. Two lookups:

1. Slots for both types, always. An approver created before the cutoff can be disabled after it.
2. If there is no `identity_created` slot: events up to the cutoff, in pages from a lower bound, as for runs. This needs a small new index on `((metadata->>'identity_id'), seq_no)` for these two types only. With 100k junk events after the cutoff naming the same identity: **0.11 ms** [M, on a table of the same shape]. The index took 3.1 MB for 100k events [M].

**What an attacker with the login can do**

| Attempt | Result |
| --- | --- |
| Junk `identity_disabled` for an approver, to block their decisions | Without a tag: refused by the `CHECK`. With a made-up tag: accepted, never read [A] |
| Junk `identity_created` with role `approver`, for an identity of the attacker's | The same. The `identities` row is also needed, and the login can only read that table [R] |
| A copy of a genuine event's tag | Refused (unique index) [M for run events, same index] |
| Blocking the slot of a future `identity_disabled` | Needs its tag, which is public only once the event is written [A] |
| A tag on `identity_rotated` or `identity_committed` | Refused (`CHECK`) [A] |
| Changing or deleting a genuine identity event | Refused (permission) [M] |
| After a restore: junk in a slot whose tag was public | Accepted, doesn't verify; the reader and `manage-identity` go on to `attempt` 1 [M for run events, A here] |
| Many junk identity events | Disk only. The legacy read takes at most one page of them [M] |

**Evidence export**

- Proof events come from slots.
- The window ends at the last proof event, or at an event naming the run within the next 20 sequence numbers, as today. Read those 20 rows by sequence number and filter them in the gateway.
- Events naming the run after the window are no longer read, so `unverified_events` covers the window only. Each run in the bundle says so in a new field inside the signed part.
- Junk *inside* the window is still read, because the chain can't be checked without it. That is item 3.

**What it trusts**

| Trusted for | What |
| --- | --- |
| Finding an event | The audit keys, and PostgreSQL's unique index and permissions |
| Believing an event | The event's own HMAC, as today. A tag alone proves nothing. |
| The cutoff | The database owner, as with the existing cutoffs |

The tag isn't covered by the event's HMAC, so `verify-chain` must recompute it for every verified proof event after the cutoff.

#### What an attacker with the login can do

Tried against the prototype, connected as `agentgate_app` [M]:

| Attempt | Result |
| --- | --- |
| Proof-type junk with no tag | Refused (`CHECK`) |
| Junk with a copy of a genuine event's tag | Refused (unique index) |
| Another event type carrying a tag | Refused (`CHECK`) |
| Proof-type junk with a made-up tag | **Accepted, never read.** Costs disk only. |
| `UPDATE` or `DELETE` of a genuine event | Refused (permission) |
| Dropping the index or the `CHECK`, creating an index, turning triggers off | Refused (permission) |
| Reading a tag from another session in `pg_stat_activity` | Not shown: the query has `$1`, not the value |

Why none of this hides or removes a genuine event, object by object:

- **Column.** The login can set it only on rows it inserts. It can't change a genuine row's tag.
- **Index.** To block a slot, the attacker must know its tag before the gateway writes it. Tags become visible only when the event commits, and then the slot is taken. Guessing one means guessing a 256-bit HMAC.
- **`CHECK`.** Owner only. It can only refuse rows.
- **Cutoff table.** Read-only for the login. A wrong cutoff would matter, which is why only the owner writes it.

**After a restore from backup**, the log is shorter, and tags of events written after the backup may already be known. The attacker could then fill those slots. In the prototype such a row was accepted; the read ignored it, and the genuine rejection was written at `attempt` 1 and read back correctly [M].

One case is left: a row in such a slot that names a registered key missing from the ring makes the run refuse until the gateway has the full ring. That fails closed, and adding the key clears it [A]. Advice for `operations.md`: rotate the login as part of any restore.

#### Two planner traps

The first prototype found the proposal with "first event of the run, ordered by `seq_no`, limit 1". Once statistics showed one run owning many events, PostgreSQL walked the primary key instead and discarded 2.9M rows. An approval then took 3.6 s and hit the 5 s statement timeout [M]. This is why `proposed` has a slot too and every lookup is an equality on a unique index. With that change, and 100k junk events [M]:

(`orderedScan`'s settings don't prevent this, contrary to the first version of this document: the primary key gives the order of `seq_no` too [M]. What does is asking for an order only the right index has: `(run, type, seq_no) > (…)` ordered by all three columns. Item 2 rewrote `firstProposed` that way. The second trap is the upper bound on [legacy reads](#runs-from-before-the-migration).)

| Statistics | Status, median (max) | Detail, median | Reject |
| --- | --- | --- | --- |
| Stale | 5.2 ms (14.6) | 7.1 ms | 20.6 ms |
| Fresh | 4.1 ms (32) | 5.8 ms | 12.5 ms |
| Missing | 1.5 ms (13.8) | 5.3 ms | 12.0 ms |

### Design B: signed checkpoint per run

The gateway keeps a signed list of a run's genuine event numbers, in a row it updates or in an append-only table. Reads load the list and then those events.

- **Trusts** the signature, and that the newest list is the one being read. The second part fails.
- **If the row can be updated**, the attacker can put back an older list with a valid signature. An old list without `execution_claimed` hides the claim: a path to a second execution.
- **If the table is append-only**, the attacker floods it with junk lists, and the original problem has moved.
- Anchoring the list in the chain would mean finding the newest anchor among junk, which needs slots anyway.

Rejected: it can hide a genuine event.

### Design C: owner-written checkpoint

An owner command reads each affected run once, with the full key ring, and stores the verified event numbers in a table the login can only read. Later reads use the stored numbers plus events after the checkpoint.

- **Trusts** the owner, and the key ring at the moment the command runs. A missing or wrong key would leave out genuine events for good, so the command must refuse unless every registered key is present and matches its check value (migration 031).
- **The login** can read the table and nothing else, so it can't hide anything.
- **For:** no write cost, and it handles junk that already exists.
- **Against:** an operator has to act after every attack. Until then reads stay slow, and junk added after the checkpoint is slow again.

Not built. Junk from before the cutoff is documented only, by the owner's decision.

### Variants considered

- **Tag inside `metadata`**, like the existing claim tag. The index builds equally fast (655 ms against 603 ms [M]), but it changes signed content and what bundles show. A column is cleaner.
- **One tag per run.** The attacker copies it from any committed event onto junk. Rejected.
- **Slots for every event type.** Each detail view would pay for a slot, and those events prove nothing about the run. Rejected.

### Cost of Design A

**Writes.** Alternating rounds of 150 runs, three transactions each [M]:

| | Today | Slots |
| --- | --- | --- |
| One writer, median per transaction | 4.8–5.8 ms | 5.5–6.5 ms |
| One writer, without waiting for the disk | 3.5–3.7 ms | 4.2–4.3 ms |
| Eight writers, events/s | 125, 133, 157, 334 | 152, 154, 173, 207 |
| Eight writers, without waiting for the disk, events/s | 286, 446, 506, 512 | 282, 376, 386, 390 |

One writer pays about 0.7 ms. The eight-writer ranges overlap, so no firm conclusion is possible. The last row's medians are about 20% apart, which is plausible, because the extra queries run while the gateway holds the lock that every write waits for.

**Reads**, with 0 to 300k junk events:

| | Time |
| --- | --- |
| Status, median | 1.9–2.6 ms, max 132 ms [M] |
| Evidence, 300k proof-type junk events after the end | 13–17 ms; first read 39–66 ms [M] |
| The same, right after writing the junk | 176 ms, max 458 ms; the run with no junk took 108 ms in that state [M] |
| Slots of 50 runs (a list page), 1 key / 3 keys | 15 ms / 32 ms; first read 0.5–0.8 s [M] |
| Slots of 500 runs (largest agent export), 1 key / 3 keys | 101 ms / 292 ms; first read about 3 s [M] |

The first page reads are slow because the index pages come from disk. Each key in the ring adds tags, so retired keys should be tried only for runs not found under the current one [A].

**Disk.** About 124 bytes of index per proof event [M], plus 65 bytes in the row [A]. An automatically approved run has 4 proof events, so about 0.75 kB per run.

**Memory.** At most 19 tags per run and key for a read, and only genuine events are loaded [R, prototype]. Nothing grows with junk.

**Migration.**

| Step | 2.2M events, in memory | Lock |
| --- | --- | --- |
| Add the column | 1 ms [M] | Exclusive, blocks reads |
| Add the `CHECK`, not validated | 3 ms [M] | Exclusive, blocks reads |
| Build the unique index | 603 ms [M] | Blocks writes, not reads |
| Build the legacy identity index | Not measured; one more scan of the table [A] | Blocks writes, not reads |

- On 6.5M events (3 GB table) after a database restart with a cold cache, a full scan took 11.2 s, and the index build straight after it took 7.8 s [M].
- The cost is one scan of the table, because no old row has a tag. At the same disk speed, 100 GB would take about 6 minutes [A].
- **Use two migration files.** The runner gives each file one transaction [R]. In a single file, the column's exclusive lock would last through the index build and block reads too.

### Upgrade and rollback

**Upgrade.** Gateways are stopped for the migration, as for 026–033. The cutoff and the `CHECK` go in the same transaction, so no untagged proof event can land after the cutoff.

**Mixed versions fail closed.** An old gateway's proof events are refused by the `CHECK` [M]. This is deliberate: an untagged genuine `execution_claimed` would be invisible to new gateways. The unique index on execution claims stays as a second line.

**Rollback.** The owner drops the `CHECK`, index, column and cutoff together, then starts the old version. No event is lost, since tags aren't part of any event's content. A later upgrade sets a new cutoff, and everything before it is read the old way. Dropping only the `CHECK` is not a valid rollback: untagged events would land after the cutoff.

**v1 bundles** still verify: event content, hashes and signatures don't change [R]. Auditors see one new field per run, saying that events naming the run after the window weren't examined. Today's verifier accepts extra fields inside a run [R]; a test must confirm it for this one.

### Tests that fail today

All with 300k junk events on one run unless stated, database capped at 2 CPUs and 3 GB.

| Test | Today | Must meet |
| --- | --- | --- |
| Status, p95, proof-type junk | 8.7 s | 50 ms |
| Status, p95, other junk | 300 ms | 50 ms |
| Approval detail, p95 | 9.6 s | 50 ms |
| Approve, reject, and the executor's proof | grows with junk | 100 ms |
| Evidence, junk after the end, either kind | 7.6–8.1 s | 200 ms |
| The five rows above with stale, fresh and missing statistics | – | same limits |
| Rows read by any lookup (`scanPlans.integration.test.ts`) | grows with junk | independent of junk |
| Runs list page with one such run | grows with junk | 100 ms |
| Idle gateway, one `outcome_unknown` run, 100k junk `failed` | 83% of a core | under 5% |
| Approver check, 300k junk identity events naming the approver, created before or after the cutoff | 2.8 s with 100k | 50 ms |
| A legacy run with 300k junk events after the cutoff | grows with junk | 50 ms |

Tests that must also pass:

- Every row of the attack table, run as `agentgate_app`, including the restore case.
- A property test: for random lifecycles with junk mixed in, the slot reader returns exactly the events today's reader verifies.
- A slot holding an event under a registered key missing from the ring refuses; the run is not executed.
- A legacy run with 4 or more votes before the cutoff and more after it: every vote is found. The same for strikes, and for 4, 5, 8 and 9 events after it.
- A property test for paging: for any mix of verified rows and junk over (`n`, `attempt`) that the writer's rules allow, the reader returns every verified event.
- After a restore, junk in slots 1 to 4: the next genuine votes are written and read back.
- An identity created before the cutoff and disabled after it is refused; so is one whose disabling event is under a registered key missing from the ring.
- `underUnknownKey` and the legacy reads, in `scanPlans`, with one run owning most events.
- A key rotation between proposal and execution.
- A run that crosses the cutoff, with junk on both sides.
- An old gateway's write is refused.
- `verify-chain` reports a verified proof event with a wrong or missing tag.
- Write cost (a condition of the approval): median with one writer at most 0.5 ms over today, and throughput with eight writers at most 10% lower, over enough rounds to separate the two.

---

## Item 2: junk under an agent's idempotency key

### Today

`findProposedRun` (`src/services/ActionService.ts`) walks every `proposed` event under (actor, key), oldest first, until it finds a verified one whose run row exists [R]. With no genuine run to stop it, it reads them all:

| Junk `proposed` events under the key | 0 | 10k | 100k | 300k |
| --- | --- | --- | --- | --- |
| Lookup, no genuine run [M] | 1.8 ms (67 ms first) | 290 ms | 3.0 s | 8.3 s |

**A worse case than the documentation describes:** one junk event is enough to block a key for good. If it names an audit key id that is registered but no longer in the ring, requests under that (actor, key) get a `409` [M]. (If a genuine run exists, this happens only when the junk event is in the same page of 1,000 as the genuine one, or earlier [R].) The event can't be deleted, so the block survives a rotation of the login. The attacker needs a retired key id, which the login can read in the registry, and has to guess or know the idempotency key.

### Design A: look up by row (built)

1. Read the first rows under (actor, key), at most 101, on the existing index `action_runs_idempotency`. Normally there is one or none.
2. Check each row's first `proposed` event with the existing `checkProposals`. The run proposed first is the answer.
3. Only if there are more than 100 rows, which takes an attacker: try the row with this gateway's `idem_tag` first, then all rows, in pages.
4. If none verifies, the key is free.

Junk events under the key are never read. The result matches today's, because an event counts today only if its run row still exists [R].

**Changed from the first version of this design:**

- The tag is tried first only for large numbers of rows. That way two genuine rows under one key (possible from versions before migration 029) still give the older one on every gateway, as before.
- The first version relied on `orderedScan` for finding a run's first event. That [doesn't work](#two-planner-traps), so `firstProposed`'s query was rewritten. All its other callers benefit.

**What it trusts.** The row only says where to look; the HMAC'd event decides. It relies on the row's id, actor and key being immutable, and on rows being deletable only when finished and past retention. The database enforces both today [R]. It doesn't depend on the tag's key: if `REDACTION_HMAC_KEY` changed, step 2 still finds the run.

**The `409` for a missing key** stays, but only when the first proposal of an existing *row*, older than any that verifies, names a registered key missing from the ring. A junk row can still cause it, but `recover-runs` can remove a row. Don't cache this verdict.

**What an attacker with the login can do.** No new table, column, index or checkpoint is added.

- **Add junk events under the key:** never read.
- **Add junk rows under the key:** each costs one check, until `recover-runs` removes them.
- **Hide the genuine row:** not possible. It can't be changed, or deleted before retention. Junk rows can't take its place, because every row is checked until a genuine one is found.
- **Reuse the gateway's tag on a junk row:** only after the genuine row is purged, when the tag is known and free. New requests under that key are then refused until `recover-runs` removes the row. The code already behaves this way [R].

| Case | First | Again |
| --- | --- | --- |
| 300k junk events, no row [M] | 2.9 ms | 2.4 ms |
| Genuine run, no junk [M] | 4.2 ms | 1.0 ms |
| Genuine run and 100k junk rows [M] | 2.1 ms | 1.0 ms |
| 10k junk rows, no genuine run [M] | 439 ms | 67 ms |
| 100k junk rows, no genuine run [M] | 3.6 s | 641 ms |

These are from the prototype. The figures of the built version are in `docs/operations.md`.

The last two rows remain until `recover-runs` removes the junk rows. That is damage that outlives the rotation but has an existing repair; item 2 today has none.

### Design B: keyed slots per (actor, key)

Tag the `proposed` event with an HMAC of (actor, key, n) and look that up.

- **Trusts** a key that must never change. Audit keys rotate, and retired ones may leave the ring. Losing the key means not finding the earlier run, and so **running an action twice**.
- **The login** couldn't copy or block a tag, for the same reasons as in item 1.
- It would need a permanent extra key and another unique index on the write path.

Rejected: it adds a way to run twice, to solve what the row lookup solves without a migration.

### Cost, upgrade and rollback

- **Write path:** the lookup runs on every proposal, and replaces one index read with another. No extra disk.
- **Memory:** pages of fixed size, and existing verdict caching.
- **Migration:** none. The index `audit_events_proposed_idem` is then unused. Dropping it in a later migration, once rollback is no longer needed, would offset part of item 1's index.
- **Mixed versions and rollback:** safe in both directions. Both versions take the same lock per (actor, key) and give the same answer. Rolling back brings back the slowness and the one-event block.
- **Bundles and auditors:** no change.

### Tests that fail today

| Test | Today | Must meet |
| --- | --- | --- |
| Proposal under a key with 300k junk events, no run, p95 | 8.3 s | 50 ms |
| One junk event naming a retired registered key id | `409` for good | proposal accepted |
| The same key, genuine row purged, 300k junk events | grows with junk | 50 ms |

Tests that must also pass:

- Two gateways with different `REDACTION_HMAC_KEY`s, proposing the same key at the same time, create one run.
- The genuine run is found among 100k junk rows.
- A genuine row whose key is missing from the ring still gives `409`, and gives the run once the key is added.
- After `recover-runs`, 100k junk rows cost nothing.

---

## Item 3: streaming evidence (format v2)

### Today

A v1 bundle is one JSON document, signed as a whole. It contains every event between a run's first and last proof event, in full, including other runs' events [R]. An attacker who writes events while a run is open makes that run's bundle larger for good.

| Events in the window | Time | Size | Process memory |
| --- | --- | --- | --- |
| 10k | 0.9 s | 5 MB | 120 MB |
| 100k | 4.9 s | 49 MB | 310 MB |
| 300k | 14.6 s | 148 MB | 719 MB |
| 1.1M, 384 MB heap | **fails**, out of memory | – | – |
| 1.1M, 2 GB heap | **fails** after 59.5 s, `Invalid string length` | – | 1.9 GB |

All [M]. The last row means more memory doesn't help: the document exceeds the longest string Node can build.

Three other limits [R]:

- An agent export repeats events that lie in several runs' windows, and is refused above 100,000 events.
- The UI route reads the whole bundle and parses it before passing it on.
- An auditor can't check event HMACs offline. They check chain links and the gateway's signature.

### Design A: stream of full events

One JSON object per line (NDJSON), every event in full as in v1, signature at the end.

- **Trusts** the same as v1.
- **For:** the smallest change for auditors.
- **Against:** about 0.5 kB per junk event, and other runs' contents still go to whoever receives the bundle.

### Design B: stream with link-only foreign events (recommended)

The same stream, but events that don't name an exported run appear only as their hash.

| Line | Contents |
| --- | --- |
| `head` | version 2, kind, export time, key id, public keys |
| `run` | one per run: window, proof event numbers, state, receipt, result |
| `event` | an event naming an exported run, in full; `unverified: true` if its HMAC fails |
| `segment` | first and last sequence number of a stretch of the chain; overlapping windows are one segment |
| `links` | first sequence number, the **previous hash** stored in that first event, and up to 1,000 hashes of consecutive other events |
| `summary` | unverified counts and `excluded_runs`, known only after the walk |
| `end` | line count, SHA-256 of everything before it, and the signature |

The signature is Ed25519 over `"pactra:evidence:v2\0"` plus the digest. The prefix stops a v2 signature from being used for anything else.

**Writing**

- Read the chain in pages, check each link in the gateway, write, and release the page. Wait when the client is slow.
- Release the shared byte budget before waiting on a client, so a slow download can't hold up the executor.
- Limit concurrent exports, and drop clients that stop reading.
- Write overlapping windows once. The 100,000-event limit then goes away.
- Include unverified events' contents up to 1 MiB in total per export, as v1 does for their `meta` [R]. After that, write them as hashes, count them in `summary` and name the first 20.
- Record `evidence_exported` **before the first byte**, and export nothing if that fails. An interrupted export is then recorded although it wasn't completed, never the reverse.
- If anything fails midway, close the connection without an `end` line.

**Verifying**

One pass, with a limit on line length. Nothing is reported as valid until the `end` signature has been checked. A file without it is `INCOMPLETE`. A gateway with no signing key writes `end` with no signature, and the verifier refuses the file unless `--allow-unsigned` is given, as for v1 [R].

**Which links are checked**

The prototype's `links` lines had no previous hash, so nothing tied them to the record before: only the signature did. With it, the verifier keeps the last hash and the next expected number, and checks every boundary:

| Boundary | v2 verifier checks | v1 verifier checks [R] |
| --- | --- | --- |
| First record of a segment | Its number is the segment's first. Its previous hash can't be compared, because that event isn't in the file. Exception: at number 1 it must be the genesis value. | Nothing, not even at number 1 |
| `event` → `event` | Number is one more; previous hash equals the last hash | The same |
| `event` → `links` | The same, with the line's previous hash | The same (all are full events) |
| `links` → `links` | The same | The same |
| `links` → `event` | The same, against the line's last hash | The same |
| Between two hashes **inside** a `links` line | **Nothing to compare.** The gateway checked each stored previous hash before it put the two on one line, and signs for it. | Previous hash equals the last hash |
| Last record of a segment | Its number is the segment's last | Nothing: the window has no stated end |
| Segment → segment | The next one starts later, and doesn't touch or overlap | Not applicable: each run carries its own window |
| A run's proof events | Each one is an `event` line inside the run's window, naming that run, and not marked `unverified` | The run's own numbers appear in its window |
| End of file | Line count, digest, signature | Signature over the whole document |

Only the row in the middle is weaker than v1. There v1 compares two values that both come from the same gateway and the same signature, so it can only catch a fault in the stored chain, not a dishonest gateway. v2 keeps that ability in another way:

**A fault in the stored chain is shown, not hidden.** If a stored previous hash doesn't match, or a number is missing, the gateway ends the line there and starts a new one with the stored values. The verifier then reports `CHAIN_BREAK` or `CHAIN_GAP`, as it does for v1. The gateway doesn't refuse the export.

**What it trusts.** The gateway's signing key, as in v1. Two differences to document:

- The auditor can't see what the other events were, only that they exist and in what order.
- For those events the gateway checks the chain links, not the HMACs. An auditor can still compare any hash with another bundle or an exported chain head.

**What an attacker with the login can do.** No new table, column, index or checkpoint is added.

- **Add events during a run:** the bundle grows by about 67 bytes for each event not naming the run [M]. Time grows too; memory doesn't.
- **Add events naming the run during its window:** each has to be read and checked. 100k of them gave 54 MB in 3.6 s in the prototype, which had no content limit [M]. With the 1 MiB limit it would be about 8 MB [A].
- **Hide or remove an event:** not possible. The login can't delete events, and a gap would show as `CHAIN_GAP`. Proof event numbers come from item 1's slots and must all be present.
- **Change a bundle:** the login has no signing key.

### Designs considered and rejected

- **Signing each chunk, or a hash tree.** Lets an auditor trust part of a file, which nobody has asked for, and partial files are easier to misread as complete.
- **One digest for each gap between the run's own events.** The smallest file, but an auditor couldn't compare a hash inside the gap with anything.
- **Archive with a separate signed manifest.** Two parts to keep together, and no gain in memory.

### Cost

No change to writes, disk or schema. Prototype, heap limited to 96 MB [M]:

| Window | Size | Export | Export memory | Verify | Verify memory |
| --- | --- | --- | --- | --- | --- |
| 4 events | 2 kB | 184 ms | 62 MB | 9 ms | 46 MB |
| 100k junk events naming the run | 54.2 MB | 3.6 s | 120 MB | 440 ms | 56 MB |
| 1.1M other events | 73.8 MB | 5.6 s | 103 MB | 383 ms | 57 MB |

Memory is for the whole process, and doesn't grow with the window. **Time still does**, which can't be avoided while the chain itself is the proof.

Altered copies were all refused [M]:

| Change to the file | Verifier's answer |
| --- | --- |
| One hash replaced in a `links` line | `BUNDLE_SIG_INVALID` |
| A `links` line removed | `CHAIN_GAP` |
| Two `links` lines swapped | `CHAIN_GAP` |
| Actor changed on an event | `BUNDLE_SIG_INVALID` |
| File cut short | `INCOMPLETE` |
| A line added after the end | refused, data after the end |

In the prototype, the replaced hash was caught by the signature only. With the previous hash on each line, the verifier reports `CHAIN_BREAK` when it is the last hash on a line; inside a line the signature still catches it. The extra field adds about 80 bytes for each 1,000 events [A].

Not measured: 16 MiB events in the window, a 500-run agent export, and slow clients.

### Upgrade and rollback

- **v1 bundles keep verifying.** `verify-evidence` keeps the v1 code path and picks by format.
- **An old verifier rejects a v2 file.** It reads the file as one JSON document and stops with `invalid JSON` (exit code 2) [R]. It doesn't report a version problem, so the release notes must say which version to use.
- **Serving both.** Recommended: v1 stays the default for one release, and v2 is requested explicitly. Then v2 becomes the default. v1 keeps its limits.
- **The UI** must pass the stream through without parsing it, and name the file `.ndjson`. Browsers may show an interrupted download as finished, so the page should tell people to run the verifier.
- **Rollback:** nothing is stored in the new format. v2 files already handed out need a verifier that knows v2.

**What auditors see differently**

| | v1 | v2 |
| --- | --- | --- |
| File | one JSON document | NDJSON, one record per line |
| Other runs' events | full contents | hashes only |
| Overlapping windows | repeated | once |
| Events naming the run after the window | counted | not examined, and the file says so |
| Cut-off file | invalid JSON | `INCOMPLETE` |

### Tests that fail today

| Test | Today | Must meet |
| --- | --- | --- |
| Export of a 1.1M-event window, 128 MB heap | fails | succeeds, process memory under 200 MB |
| Verify the same file, 96 MB heap | no such file | succeeds, process memory under 100 MB |
| Memory at 1.1M events against 100k | grows with the window | within 20% |
| 100k junk events naming the run in the window | about 49 MB | under 10 MB |
| Agent export whose windows hold over 100,000 events | `EXPORT_TOO_LARGE` | succeeds, each event once |

Tests that must also pass:

- Every change in the table above is refused, and so is every possible cut of a small file.
- For each boundary in the table of links: a file with a wrong previous hash there, **signed correctly**, is refused with `CHAIN_BREAK`; one with a wrong number with `CHAIN_GAP`.
- A stored chain with a broken link inside what would be one `links` line: the export succeeds and the verifier reports `CHAIN_BREAK` at that event.
- v1 fixture bundles verify exactly as before.
- No file is produced if `evidence_exported` can't be recorded.
- A stalled client doesn't delay the executor, and is dropped.
- Six 16 MiB junk events in the window, with the 384 MB heap `operations.md` requires. The small heaps above apply to small events only.
- No content from another run appears anywhere in a v2 file.

---

## How the three affect each other, and build order

- **Item 1 makes item 3 simpler.** v2 has to know the proof event numbers before it streams. Without slots, finding them means reading all the junk first.
- **Item 1 doesn't finish the evidence problem.** With 100k to 300k junk events inside the window, evidence with slots still took 3.6 to 13.5 s [M]. Only item 3 bounds its memory.
- **Item 3 doesn't help items 1 or 2.** It changes only exports.
- **Item 2 doesn't need the others.** With item 1 in place, the check of each row's proposal can use its slot, which is a small simplification.
- **Shared index budget.** Item 1 adds an index to `audit_events`. Item 2 makes one unused.

Order:

1. **Item 2 (built).** Smallest, no migration, can be rolled back freely, and it removes the one-event permanent block.
2. **Item 1**, with the identity slots. The largest gain. It has a migration and touches the executor's check, so it should be a round of its own with a full review.
3. **Item 3.** Uses item 1's slots, and is the only one that changes what outsiders receive.

## Other findings, outside the three items

1. **Junk identity events naming an approver.** Now part of item 1 ([identity events](#identity-events)).
2. **Per-agent rate limits read an agent's whole history.** Each proposal counts the agent's `escalated` events of the last 5 minutes and its runs of the last 10. The time condition used `clock_timestamp()` in a form no index can use, so PostgreSQL went through all of the agent's rows, however old [M]:
   - 100k old rows under one agent added about 45 ms to each request.
   - 300k old `escalated` events took 25 ms to count, and 0.06 ms with the time in a subquery, on a table of the same shape.
   - Genuine rows count too, so a busy agent gets slower by itself. Junk `escalated` events can't be deleted, so that part outlives a password rotation.
   - **Fixed, with no migration.** The start of the window is now a scalar subquery, evaluated once and used as an index condition. That alone was not enough: for an agent with most of the rows, PostgreSQL still read the whole table once it had fresh statistics. So each count also stops at the number that decides, newest first.
   - Junk dated inside the window still counts towards the limits, for 5 or 10 minutes ([operations.md](../operations.md#junk-and-the-per-agent-limits)).

## Appendix: how this was measured

- **Database:** `postgres:16` in a throwaway container limited to **2 CPUs and 3 GB** with no extra swap, `shared_buffers` 512 MB, on a disk volume. The limits affect every timing here.
- **Host:** 4-core laptop with 8 GB. The gateway code ran outside the container, built from 930e1b3.
- **Data:** 2.2M events at the start (936 MB table, 600 MB of indexes), growing to 6.5M.
- **Junk:** small events, added in bulk by the owner skipping the append checks for speed. The attack table was run through the real login, with the checks on.
- **Plan probes** for legacy reads, identities and rate limits ran later, on small tables with the same columns and indexes (300k to 500k rows), in a second container with the same limits.
- **Timings** are medians of 3 to 30 calls to the service functions, without HTTP.
- **Variance:** the laptop was in use and the disk shared. Single maxima and the eight-writer results are noisy.

Not measured, and to be done during the build:

- the migration on a table much larger than 3 GB;
- the executor end to end with slots;
- the full runs-list request with slots (only its tag query was timed);
- a legacy run crossing the cutoff;
- v2 with 16 MiB events, 500 runs, or slow clients.
