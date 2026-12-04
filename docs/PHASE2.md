# Phase 2 operation and evidence

The default start scripts now run the complete collector and witness. The
Phase 1 implementation remains available with `--phase1`; use its old data
only in that mode. A Phase 1 database is rejected by the Phase 2 service, without
resetting it. Provision a fresh Phase 2 lab using the checker below, or configure
fresh directories and independent keys using `scripts/generate_keys.py`.

```sh
.venv/bin/python scripts/check_phase2.py --seed 20261115 --data-root var/phase2-recheck --output-dir var/phase2-recheck-output
```

Choose fresh destinations. The script owns and stops its child processes. Ports
9200/9300 must be available, or choose `--log-port`/`--witness-port`. It uses real
2-second heartbeats, 3 missed heartbeats, a 6-second initial deadline and stall
threshold, 0.3-second grace, 0.1-second monitoring, and 2 additional evidence
retries. Checkpoints are submitted explicitly to demonstrate both stall cases.
This is one fault demonstration, not the Phase 3 attack matrix or a rate estimate.
No private keys or SQLite files are copied into results.

For normal operation, copy the local example configs to ignored custom TOML
files, point them to the fresh Phase 2 keys/data/registry, then run these in
separate terminals:

```sh
.venv/bin/python scripts/start_log.py --config config/phase2-log.toml
.venv/bin/python scripts/start_witness.py --config config/phase2-witness.toml
.venv/bin/python scripts/source_agent.py --config config/phase2-source.toml --source-id login-quiet --heartbeat-loop --deliver
```

Use `config/local-source.example.toml` as the source template. Event commands
can run through a second source CLI with the same source key and database.
Every source registered in `sources.json` is monitored, including those never
started. Start the intended sources or expect initial-silence records. Adding a
registry entry requires a service restart; its first registration time persists.
Removing a source or replacing its key is refused by the witness rather than
silently discarding a deadline. Explicit key rotation is outside this phase.

With `automatic_checkpoints=true`, the log makes checkpoints periodically and
publishes them independently. `checkpoint_interval_s`, `delivery_retry_s`,
`request_timeout_s`, `monitor_interval_s` and all detection/reorder/grace settings
are configurable through TOML or `SECURETRACE_...` environment variables. In
`evidence_retry_count=N`, the witness makes one initial request plus N retries;
zero means one attempt. Retries occur for both lookup and inclusion endpoints.
The renamed setting replaces the unused Phase 0 `evidence_retry_attempts` name.

## API and persistence

The log implements `/ingest`, `/checkpoint`, `/lookup`, `/proof/inclusion` and
`/proof/consistency`. Lookup accepts a required witness-side snapshot `size` in
addition to `src` and `seq`; responses repeat all three. Inclusion responses
contain `index`, `size`, base64 `event_bytes`, base64 `leaf_hash`, and a base64
`path`. The leaf covers the exact returned bytes, which contain the signed
source message. Collection metadata stays in SQLite beside those source bytes.
The witness recomputes both leaf and signed-event hashes itself.

The collector commits high-water marks, accepted hashes, reorder buffers and
signed conflict/gap records durably. Exact duplicates are ignored; conflicting
accepted/expired sequences are `replay_or_rollback`. Buffered conflicts retain
the first message. Time expiry runs without new input, as well as the sequence
window check. After a recorded gap the next retained event is a new anchor;
continuity across the missing range is explicitly unknown. Witness coverage
still refuses that missing range if a signed heartbeat reports it.

`collected_at` is the log's receipt time. `clock_delta_ms` is receipt time minus
the signed source timestamp and includes network delay. By the user's decision,
true `clock_offset_ms` is NULL (not measured); this is not a clock-sync estimate.
Collection metadata is an observation by the log, not a source-signed timestamp.
Clock synchronization is an operating assumption. Persistent wall-clock receive
times support restart; clock adjustments can alter timeout behavior.

The witness implements direct `/heartbeat`, `/add-checkpoint`, `/checkpoint`,
`/records?from=`, `/coverage` and `/health`. Heartbeat counters must increase;
replays return 409 without refreshing timers. A matching replay response may
acknowledge an already delivered outbox item, but is never a new receipt.
Initial deadlines, receipts, silence/stall state, checkpoint, coverage, verified
event evidence and record chain persist. Recovery records include `skipped_count`,
`counters_skipped` and `only_time_elapsed` for heartbeat counters.

Coverage checks every required sequence and every eligible heartbeat anchor.
It verifies raw leaf binding, proof, source signature, ID, sequence and previous
event hash. Heartbeats younger than the grace period remain pending. Proof
fetching and retries happen outside database write transactions. Coverage and
checkpoint acceptance commit together after all checks; a refusal retains its
signed observation and leaves both unchanged. Concurrent acceptance retries if
the retained checkpoint changed. A repeated checkpoint of the same size does
not reset the progress timer. Stalls require a signed report of pending events,
including before the first checkpoint; quiet sources with no pending events
are not stalled merely because no new checkpoint arrives.

Source delivery has separate log and witness workers. Emission commits without
waiting on HTTP. Failed bytes remain queued. Log delivery preserves outbox order;
witness delivery sends the latest queued heartbeat and marks earlier queued
ones superseded, retaining their bytes. This prevents stale queued heartbeats
from being replayed as fresh receipt activity. Finite CLI runs can exit with
pending bytes; restart retries them. Delivery status is retained in SQLite.

## Raw observations and verification

`results/phase2/live-local/witness-records.jsonl` contains the actual signed
records. `witness-records-response.json` preserves the complete API response;
`witness-head.json` is its signed chain head. `timings.json`, checkpoint exchanges,
heartbeat receipts, source stdout, service stdout and before/after restart state
are adjacent. `run.json` records the seed label, configuration, one run, process
IDs, environment and actual elapsed time. The schedule has no random sampling.
The sandbox binding failure is retained separately in `sandbox-startup/` and is
not counted as a detection result.

The six reasons are `silent_source`, `source_resumed`, `log_stalled`,
`inconsistent_checkpoint`, `unlogged_events`, and `evidence_unavailable`.
Unavailable evidence is recorded only after retries for unreachable, timed-out,
errored or malformed responses. It remains `unknown cause`, even when repeated.
`unlogged_events` needs a valid checkpoint-bound answer plus an eligible signed
heartbeat: valid absence or invalid event evidence gives `probable suppression`.
An absence answer is a claim by the log, not a cryptographic non-inclusion proof.
An inconsistent proof/checkpoint is refused and recorded with the received and
prior checkpoints; its general record classification remains `unknown cause`
until evidence establishes the cause. Silence/stall establishes a `definite
reporting gap`. Records do not infer attacker intent.

Verify the raw chain using the original retained key outside the bundle:

```sh
.venv/bin/python scripts/verify_records.py --records results/phase2/live-local/witness-records.jsonl --head results/phase2/live-local/witness-head.json --public-key var/phase2-live/public_keys/witness.pem --authority securetrace.example/witness
```

Each record signs its canonical body, monotonic sequence and previous hash. The
verifier requires the full chain from genesis. Retain its signed head off-host:
a chain alone reveals edits and middle deletions, but cannot reveal a deleted
suffix without a retained reference. Keys supplied by an untrusted bundle do
not authenticate its owner. A partial `/records?from=` response is incremental
retrieval, not a complete input for this genesis-to-head verifier.

A C2SP cosignature attests checkpoint consistency; source coverage is a separate
custom witness statement and retained verification state. The healthy accepted
responses here also say `coverage_checked=true`; the cosignature format itself
has not been extended. Same-Mac directories share an administrator. Windows
execution, Phase 3 rates/latencies and the Phase 6 evidence package are not measured.
