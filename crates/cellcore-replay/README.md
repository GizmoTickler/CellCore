# CellCore host replay

Run `cargo run --locked -p cellcore-replay -- check tests/fixtures/v7` from
the workspace root. The daemon and host use the same `Transport` state
machine, including probe receipts and incident transitions. The replay
tool has no device, network or command executor.
It records a synthetic dispatch, not actual data usage or an applied action.

## Diagnosis evaluation

Run `cargo run --locked -p cellcore-replay -- diagnose tests/fixtures/v7/diagnosis.ndjson`.
Each schema 1 row is one isolated opening snapshot, not a time series.
Use a nonzero incident id, origin (synthetic or field), scope (transport,
downstream, dns, tcp, tls or http), fresh co-temporal signals and a label.
Signal spellings match the model enum. Unsupported signals fail the run.
Use one row per incident per origin and independently audit timing, scope,
labels and the held-out split before interpreting field counts. The tool
cannot verify origin or recover expired facts from a snapshot.

The reference label is scored after ranking. Unknown labels outside the
vocabulary are grouped as unrecognized, not echoed. Per-origin, per-class
rows give counts for total, top-one, top-three, abstentions and predicted
primary classes. Missing and contradictory evidence can cause abstention;
an unknown result never earns a hit. The bundled controls are synthetic
and not a qualification dataset. See CAPACITY.md for forecast scoring.

## Trace schema 1

Each UTF-8 JSONL line starts with an object. Use the following fields once
each and no others. See `tests/fixtures/v7/dual-stack.jsonl` for an example.

| Field | Meaning |
| --- | --- |
| schema | Integer 1 |
| sequence | Consecutive event number starting at 1, even across boots |
| boot | Positive monotonic boot ordinal. A change retires both families. |
| generation | Positive per-family epoch. Advance on link or path changes, including a SIM or mode change affecting that family. |
| family | Integer 4 or 6. Both represent gateway transport, not downstream service. |
| elapsedMs | Unsigned milliseconds since boot. May tie but never regress within a boot, including across families. |
| event | Tagged payload described below |
| label | Optional independent path reference, either `"healthy"` or `"outage"`. Omit if unknown. Never inferred from a reply. |

- `{"type":"link","connected":true}` opens a new family epoch. Use false for a disconnected path.
- `{"type":"dispatch","cadence":10,"timeout":5}` captures an inert request. Both timing values are positive milliseconds. The request ID is its event sequence.
- `{"type":"reply","request":2,"ok":true}` delivers a result. Only the matching pending dispatch can accept it. A failed observation uses false. Timeout equality is late.
- `{"type":"missing"}` advances the clock without inventing a failure or refreshing a sample.
- `{"type":"dnsDispatch"}` requests a synthetic DNS ticket. Only the fixed replay profile is available. No address, hostname or credential is accepted.
- `{"type":"dnsReply","request":5,"result":"negative"}` closes a matching ticket. Results are `positive`, `negative` or `missing` (no usable answer). These are typed inputs after parsing, not packets. A missing result releases the ticket but cannot prove an outage.

### DNS fixture accounting

Replay uses the shared service ledger with an in-memory journal, one
outstanding check across both families, a 1,000 ms deadline and two
32,768-byte reservations per accounting window. These are fixture values,
not production defaults. A cold journal grants no credit. The fixture
advances virtual time to 86,400,000 ms to cross the ledger window without
waiting. Reboot reloads unused credit, not in-flight tickets. A family
change retires only its own ticket, without a refund.

The DNS result appears in the decision column. The final verdict, labels,
coverage and first failure still refer to gateway transport. A negative
answer does not reset a bearer or imply a transport outage. No packet
budget enforcement, scheduler activation or network access is simulated
by recording a result.

## Checks and interpretation

Pair every `.jsonl` with a reviewed `.golden` of the same stem. Limits:
128 pairs per directory, 4,096 events per trace, 4,096 bytes per line
including the line ending. Unpaired records, malformed events and output
changes fail the check. CI also compares two runs byte for byte.

Each output row shows sequence, family, dispatch or receipt outcome, and the
verdict at that instant. Coverage counts event rows with a fresh successful
or failed observation, divided by all rows. Reusing a fresh observation may
count multiple rows. This is not uptime, independent sample count, or an
accuracy measure. First failure is the first event sequence whose verdict
was Failed, not an incident declaration. No result here proves that a
hypothetical recovery would have worked.

Only the row that changes incident state carries `Opened`, `Recovered`
or `Retired`. Three consecutive misses must span at least 10 seconds.
Recovery needs two successes at least one cadence apart. A family epoch
change retires an open incident without claiming recovery. Reboot drops
both streams without fabricating a final observation. A missing row is a
clock tick only; superseding an unanswered dispatch breaks a streak.
An independent label appears last as `label=Healthy` or `label=Outage`.
It is not an input to the state machine or the coverage count.
After each decision, the checker rejects a `Verified` verdict on an
independently labeled outage, even on a cached row and even if the
golden output agrees. It reports the first contradictory sequence.
Unlabeled traces cannot establish accuracy against independent truth.
