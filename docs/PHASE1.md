# Phase 1 operation and boundaries

This page describes the retained minimal Phase 1 mode. Current full services and
delivery behavior are documented in `PHASE2.md`. Use `--phase1` with old databases.

The log and witness are separate FastAPI/uvicorn processes. Each opens its own
configured SQLite file and private key. The log verifies source signatures and
appends messages in arrival order. The witness verifies the pinned log signature
and consistency from its persisted previous checkpoint before cosigning. It
also saves direct heartbeat receipts with its receive time. Its cosignature
attests checkpoint consistency; source coverage is a separate custom witness
statement, which this retained minimal mode does not implement.

This phase does not perform collector continuity, reorder buffering, replay
rejection, coverage checks, independent silence/stall timers or signed refusal
records. Those remain Phase 2. Heartbeat receipt here is not a claim of complete
source coverage. Same-Mac processes also share an administrator.

## Start the local services

After the Phase 0 local keys have been provisioned, run these from the repository
root in separate terminals:

```sh
.venv/bin/python scripts/start_log.py --phase1 --config config/local-log.example.toml
```

```sh
.venv/bin/python scripts/start_witness.py --phase1 --config config/local-witness.example.toml
```

The defaults bind the log to port 9000 and witness to port 9100. All paths, names,
URLs and bind addresses come from TOML/environment settings. Copy the examples
to custom ignored TOML files to change them. Stop the processes with Ctrl+C;
keep their data directories and keys across restarts.

The agent's JSON-line command mode accepts `event` and `heartbeat` actions. It
commits each signed message and its counter/hash update together before printing
the message. `--deliver` drains the persistent outbox to the configured endpoints.
For a quiet source that must keep emitting heartbeats:

```sh
.venv/bin/python scripts/source_agent.py --config config/local-source.example.toml --source-id login-quiet --heartbeat-loop --deliver
```

Use `--heartbeat-count N` for a bounded check. Heartbeat-loop timing comes from
`heartbeat_interval_s`; source state is shared safely through SQLite transactions
with another process creating events for the same registered source/key.
The event counter advances only for events. Heartbeat creation advances only its
own counter. Every committed message remains in the outbox until delivered;
delivery can be repeated after a crash, so Phase 2 must enforce replay policy.
Deleting the source database or compromising its key is outside restart durability.

The original Phase 1 sender propagated HTTP delivery errors and stopped; it retains its
outbox for retry. Healthy direct delivery is demonstrated here. Isolation of
continued heartbeat emission from log-channel failures belongs to the Phase 2
delivery/retry work and is not established by this healthy check.

## Reproduce the measured healthy check

The checker starts/stops both services itself, so stop manually started services
on those ports first. Pick fresh data/output directories:

```sh
.venv/bin/python scripts/check_phase1.py --seed 20261115 --data-root var/phase1-recheck --output-dir var/phase1-recheck-output
```

Ports can be changed with `--log-port` and `--witness-port`. The checker refuses
existing destinations. It uses unsigned fixture records as synthetic inputs,
creates actual signatures, sends heartbeats directly, and records the actual
process IDs. It force-kills the source, restarts both services against their
existing state, checks the retained prefix/checkpoint and continues the source's
counters and previous hash. It then verifies every saved inclusion proof and
all checkpoint signatures, cosignatures and consistency paths.

The successful captured run is `results/phase1/healthy-local/healthy.json` with
adjacent signed messages, checkpoints, inclusion proofs, public keys, direct
heartbeat receipts and process output. Private keys/databases stay in ignored
`var/phase1-local/`. Initial sandbox binding failure output is retained separately;
it is not counted as a healthy run or an attack result.

These are custodian-side validation artifacts, including original synthetic
records. Do not copy this directory into an analyst export. Role-enforced export
access and allowlisted minimized bundles remain Phase 4.

The healthy checker uses explicit heartbeat commands rather than measuring a
periodic network schedule. Its elapsed time is an execution observation, not
detection latency. The configured production/lab timeout values are not enforced
by a witness timer in Phase 1. Source periodic emission is tested separately.

## Merkle validation

```sh
.venv/bin/python -m tests.test_merkle --result var/merkle-recheck.json
```

The saved run uses distinct seeds 0, 7 and 20261115. For each seed it compares
roots with pymerkle for sizes 1–64, 100, 257 and 1000. Every inclusion index for
each size 1–64 and every consistency pair `0 <= m <= n <= 64` is checked. Larger
trees have seeded sampled proofs and boundary cases. Every sibling in a tested
proof is individually corrupted, and wrong roots, missing/extra nodes and invalid
indices are rejected. Separate tests cover empty trees and malformed/negative
inputs. Saved counts and roots are in `results/phase1/merkle.json`.

From an empty prefix, a consistency path cannot authenticate the later root;
the later signed checkpoint is the required independent trust anchor. The
verifier therefore checks the empty root and an empty path, but does not claim
to derive an arbitrary nonempty root from zero leaves.

## Reference formats and unmeasured work

`docs/C2SP_REFERENCE.md` lists the exact external examples and the limits of their
comparison. Windows execution, source-coverage behaviour and attack detection
are not measured in Phase 1.

## Verify the saved run without starting services

Use the original public-key copies retained outside the bundle as trust anchors:

```sh
.venv/bin/python scripts/verify_phase1.py --bundle results/phase1/healthy-local --log-public-key var/phase1-local/public_keys/log-server.pem --witness-public-key var/phase1-local/public_keys/witness.pem --source-public-key var/phase1-local/public_keys/sources/login-quiet.pem
```

The verifier checks the exact entry bytes, source signatures/counters/chains,
all inclusion paths and the checkpoint/cosignature/consistency chain. It ignores
the summary's claimed `verified` flag. A modified row or changed JSON spacing
fails the entry-to-leaf binding. The captured verification and public-key file
fingerprints are in `results/phase1/offline-verification.json`. Bundled public
keys can be used only after their identity is established through a trusted
copy; accepting replacement keys from an untrusted bundle proves nothing about
the original signer. This is Phase 1 verification, not the Phase 6 evidence package.
