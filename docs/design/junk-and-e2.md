# Junk events and streaming evidence: design

Status: proposal, not built. Base: `main` at 930e1b3.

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
| 2 | **Look up by run row.** Find the rows under (actor, key), then prove each one's proposal. | No | 8.3 s per request [M] | 2.9 ms [M] |
| 3 | **NDJSON stream.** Other runs' events appear only as chain hashes; one signature at the end. | No | 1.1M-event window: the export fails, even with a 2 GB heap [M] | 73.8 MB in 5.6 s, 103 MB of process memory [M] |

Build order: **2, then 1, then 3** ([why](#how-the-three-affect-each-other-and-build-order)).

Four things to know before approving:

- **Junk from before the upgrade stays slow.** Slots protect events written after the migration. A run that already has junk on it keeps today's cost for that junk, and no more can be added. An optional owner-run repair is described as [Design C](#design-c-owner-written-checkpoint).
- **Slots cost writes.** One writer took about 0.7 ms more per transaction [M]. With eight writers the results were too noisy to settle it, but they don't rule out a loss of about 20% [M]. The build has a target for this.
- **Auditors see less in v2.** Other runs' events become hashes. That is also a privacy gain: v1 bundles contain them in full.
- **The same kind of damage exists in a fourth place**, outside these three items: junk identity events naming an approver ([other findings](#other-findings-outside-the-three-items)).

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

### Where the junk is read

Fixing `loadRunEvents` alone isn't enough. All of these must change [R]:

| Reader | Reads |
| --- | --- |
| `loadRunEvents` (`audit/proof.ts`) | proof types of one run |
| `viewPage` (`routes/runs.ts`) | events of every run on a list page |
| `RunIndex.removeFinished` (`runIndex/index.ts`) | finishing types of every entry |
| `findCandidates` (`receipt/repair.ts`) | decision events |
| `locateWindows` (`EvidenceService.ts`) | every type |

### Design A: keyed event slots (recommended)

Each proof event a run can have gets a fixed place, a *slot*, named by a tag. Only a holder of the audit key can compute the tag. The gateway asks for the tags it can compute, by equality on a unique index. Junk has no valid tag, so it is never returned.

It extends a pattern already used for receipts, execution claims and idempotency (`src/audit/tags.ts`, migration 028) [R].

**Schema**

- `audit_events.slot_tag TEXT`, nullable, no default.
- A unique index on `(slot_tag) WHERE slot_tag IS NOT NULL`.
- A `CHECK … NOT VALID`, so it applies to new rows only:
  - an event of a proof type must have a tag of 64 hex characters;
  - an event of any other type must have none.
  - The pattern test needs `COALESCE(…, false)`, because a `CHECK` whose result is NULL passes.
- A one-row table with the chain head at migration time, the *slot cutoff*. The owner writes it and the gateway only reads it, like `audit_binding_cutoff`.

**The tag**

```
HMAC-SHA256(audit key of the run's proposed event,
            "pactra:event_slot:v1\0" + length-prefixed (run id, event type, n, attempt))
```

- `n` is 1 for types that occur once per run: the transitions and `execution_claimed`. Votes and binding-hash strikes count 1, 2, 3…
- `attempt` is 0. It moves on only when the slot holds a row that doesn't verify, which needs a database restore first ([below](#what-an-attacker-with-the-login-can-do)).
- All of a run's tags use the key that signed its proposal, so a key rotation during the run doesn't move its slots.

**Reading**

1. Compute the tags for every proof type, for each key in the ring. That is 19 tags per key: 11 single types, and the first 4 votes and strikes.
2. Fetch them in one query. Read further votes and strikes in pages of 4 while the last page is full.
3. Check each row as today: HMAC, run id, type. The lifecycle rules don't change.
4. A missing slot means the event was never written. Nobody can delete it or take its place.

If a slot holds an event signed with a key that is registered but absent from this gateway's ring, the read must **refuse**. The event may be a genuine `execution_claimed`, and skipping it could allow a second execution. If no proposal slot is found, compare the key registry with the ring, and name the missing key id in the log. That takes no junk read.

**Writing**

`batchFlush` sets the tag while it holds the chain-head lock, in the same transaction as the event.

- Single types need no lookup: `n` is 1, and a second genuine event of the type fails on the unique index.
- For votes and strikes, `n` comes from the run's verified events, which the caller has loaded under the run's row lock.
- The prototype did extra queries instead, so its write cost should be an upper bound [A].

**Runs from before the migration**

Events up to the cutoff have no tags. For a run whose proposal is at or before it, read `seq_no <= cutoff` the old way and everything later through slots. New junk can't make such a run slower.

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

#### A planner trap to avoid

The first prototype found the proposal with "first event of the run, ordered by `seq_no`, limit 1". Once statistics showed one run owning many events, PostgreSQL walked the primary key instead and discarded 2.9M rows. An approval then took 3.6 s and hit the 5 s statement timeout [M]. This is why `proposed` has a slot too and every lookup is an equality on a unique index. With that change, and 100k junk events [M]:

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

Not recommended as the main fix. Keep it as an optional repair for junk from before the slot cutoff, built only if a real database needs it.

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

Tests that must also pass:

- Every row of the attack table, run as `agentgate_app`, including the restore case.
- A property test: for random lifecycles with junk mixed in, the slot reader returns exactly the events today's reader verifies.
- A slot holding an event under a registered key missing from the ring refuses; the run is not executed.
- More than 4 votes and more than 4 strikes are all found.
- A key rotation between proposal and execution.
- A run that crosses the cutoff, with junk on both sides.
- An old gateway's write is refused.
- `verify-chain` reports a verified proof event with a wrong or missing tag.
- Write cost: median with one writer at most 0.5 ms over today, and throughput with eight writers at most 10% lower, over enough rounds to separate the two.

---

## Item 2: junk under an agent's idempotency key

### Today

`findProposedRun` (`src/services/ActionService.ts`) walks every `proposed` event under (actor, key), oldest first, until it finds a verified one whose run row exists [R]. With no genuine run to stop it, it reads them all:

| Junk `proposed` events under the key | 0 | 10k | 100k | 300k |
| --- | --- | --- | --- | --- |
| Lookup, no genuine run [M] | 1.8 ms (67 ms first) | 290 ms | 3.0 s | 8.3 s |

**A worse case than the documentation describes:** one junk event is enough to block a key for good. If it names an audit key id that is registered but no longer in the ring, requests under that (actor, key) get a `409` [M]. (If a genuine run exists, this happens only when the junk event is in the same page of 1,000 as the genuine one, or earlier [R].) The event can't be deleted, so the block survives a rotation of the login. The attacker needs a retired key id, which the login can read in the registry, and has to guess or know the idempotency key.

### Design A: look up by row (recommended)

1. Read the row under (actor, key) carrying this gateway's `idem_tag`. If its first `proposed` event verifies for this actor and key, that is the run.
2. Otherwise read all rows under (actor, key), page by page, on the existing index `action_runs_idempotency`. Check each row's first `proposed` event with the existing `checkProposals`.
3. If none verifies, the key is free.

The existing check finds the first event with `ORDER BY seq_no LIMIT 1` [R], the shape behind item 1's planner trap. It must run with the ordered-scan settings (`src/db/orderedScan.ts`) and get a test in `scanPlans.integration.test.ts`; I didn't see it go wrong here, and didn't try to provoke it.

Junk events without a row are never read. The result matches today's, because an event counts today only if its run row still exists [R].

**What it trusts.** The row only says where to look; the HMAC'd event decides. It relies on the row's id, actor and key being immutable, and on rows being deletable only when finished and past retention. The database enforces both today [R]. It doesn't depend on the tag's key: if `REDACTION_HMAC_KEY` changed, step 2 still finds the run.

**The `409` for a missing key** stays, but only when the first proposal of an existing *row* names a registered key missing from the ring. A junk row can still cause it, but `recover-runs` can remove a row. Don't cache this verdict.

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
| `links` | first sequence number and up to 1,000 hashes of consecutive other events |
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

**What it trusts.** The gateway's signing key, as in v1. Two differences to document:

- The auditor can't see what the other events were, only that they exist and in what order.
- For those events the gateway checks the chain links, not the HMACs. An auditor can still compare any hash with another bundle or an exported chain head.

**What an attacker with the login can do.** No new table, column, index or checkpoint is added.

- **Add events during a run:** the bundle grows by about 67 bytes for each event not naming the run [M]. Time grows too; memory doesn't.
- **Add events naming the run during its window:** each has to be read and checked. 100k of them gave 54 MB in 3.6 s in the prototype, which had no content limit [M]. With the 1 MiB limit it would be about 8 MB [A].
- **Hide or remove an event:** not possible. The chain would have a gap, and the gateway refuses to sign. Proof event numbers come from item 1's slots and must all be present.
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

1. **Item 2.** Smallest, no migration, can be rolled back freely, and it removes the one-event permanent block.
2. **Item 1.** The largest gain. It has a migration and touches the executor's check, so it should be a round of its own with a full review.
3. **Item 3.** Uses item 1's slots, and is the only one that changes what outsiders receive.

If only one can be done before a pilot, do item 1: its damage reaches approvals and execution.

## Other findings, outside the three items

These came up while measuring. None is part of the designs above, and each needs a decision.

1. **Junk identity events naming an approver.** With identities stored in the database, `checkApproversAllowed` reads every `identity_created` and `identity_disabled` event naming the approver [R]. 100k junk events made that check take **2.8 s** [M]. It runs whenever a decision by that person is proven [R], and the cost stays after a rotation. Even with no junk for the approver it took 404 ms on a 6.5M-event log [M], because no index covers it [R]. Slots could cover identity events too. I recommend closing this before a pilot, as an addition to item 1's migration.
2. **Documentation to correct.** `operations.md` describes junk under an idempotency key only as a slowdown; the retired-key case is a permanent refusal. It should also mention the idle CPU cost in the run index.

## Decisions needed

1. Approve slots (item 1, Design A), including the write cost and its target?
2. Should identity events be covered in the same migration?
3. Is it acceptable that v2 shows other runs' events only as hashes?
4. Should junk from before the cutoff get the optional repair (Design C), or only be documented?

## Appendix: how this was measured

- **Database:** `postgres:16` in a throwaway container limited to **2 CPUs and 3 GB** with no extra swap, `shared_buffers` 512 MB, on a disk volume. The limits affect every timing here.
- **Host:** 4-core laptop with 8 GB. The gateway code ran outside the container, built from 930e1b3.
- **Data:** 2.2M events at the start (936 MB table, 600 MB of indexes), growing to 6.5M.
- **Junk:** small events, added in bulk by the owner skipping the append checks for speed. The attack table was run through the real login, with the checks on.
- **Timings** are medians of 3 to 30 calls to the service functions, without HTTP.
- **Variance:** the laptop was in use and the disk shared. Single maxima and the eight-writer results are noisy.

Not measured, and to be done during the build:

- the migration on a table much larger than 3 GB;
- the executor end to end with slots;
- the full runs-list request with slots (only its tag query was timed);
- a legacy run crossing the cutoff;
- v2 with 16 MiB events, 500 runs, or slow clients.
