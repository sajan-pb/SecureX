# SecureTrace — complete project brief for report writing

Updated 3 December 2026 from the implemented repository, saved measurements
and the student's actual Windows output. This document explains the project
as a system and an evaluation, rather than as a sequence of development phases.
It can be supplied to another AI as the factual basis for the report.

## Instructions to the report writer

Write about the implemented and measured project described here. Distinguish
features from demonstrated guarantees, observed results from expectations, and
completed Mac evaluation from the separate native Windows functionality check. Do not invent missing
outputs, names, approvals, timings, deployment experience or performance claims.
Keep `HUMAN_FILL:` markers for information only the student can supply.

The existing [REPORT_DRAFT.md](REPORT_DRAFT.md) and
[SLIDES_OUTLINE.md](SLIDES_OUTLINE.md) are useful starting materials. Their
original Windows placeholders have now been replaced with reviewed native
Windows evidence. The current status below supersedes older pending-Windows
statements. Human decisions and timings remain to be supplied.

All repository paths below are evidence references, not claims that the other
AI has access to their contents. If it receives only this brief, it must not say
it independently inspected or reproduced those files. Ask for the referenced
file when additional detail is needed. Older result versions remain preserved;
use the canonical versions identified here.

## Project identity

**Title:** SecureTrace: Verifiable Incident Logs with Limited Disclosure of
Personal Data.

**Context:** MSc cybersecurity course project aligned with NPTEL/SWAYAM Cyber
Security and Privacy. It is a practical prototype with controlled experimental
evaluation using synthetic records. It is not a production monitoring platform,
a claim to invent Merkle trees or digital signatures, or a legal certification.

**One-sentence description:** SecureTrace uses source-signed events, direct
signed heartbeats and a separately stored witness to check incident-log
integrity and reporting coverage, while giving analysts a minimized view of
the evidence with controlled escalation for identity questions.

**Student/submission details:** HUMAN_FILL.

## Problem and motivation

An attacker with control of a log server may change entries, remove events,
truncate the end, rebuild the database, sign a rewritten history using a stolen
log key, serve different histories to different readers, drop new events or
stop publishing checkpoints. A checksum stored on that same server is also
under the attacker's control. A reporting source can disappear even when the
remaining log looks internally consistent.

An investigator needs evidence about which history was retained, which signed
events were checked, and when reporting visibility was lost. A first-line
analyst usually needs service, activity and timing information rather than
every account's email and client address. Distributing full originals to every
analyst creates a separate disclosure risk.

The motivating scenario is a fictional campus login service. The incident lead
needs to establish a reporting gap and recovery. A custodian retains originals
and verification material. An analyst receives a named case's minimized view
and requests a specific identity only when the case justifies it.

## Questions investigated

1. Which changes and reporting gaps can an independent witness establish after
   a trusted source signs an event?
2. How does that behavior compare with whole-file hashing, retained-prefix
   hashing and a signed Merkle log without a witness?
3. How do heartbeat thresholds affect measured source-silence latency and
   operational false alarms under healthy traffic and delay?
4. Which investigation questions remain answerable after minimizing personal
   information, and which require controlled identity escalation?

## What has actually been completed

The Mac implementation, structural and live comparison, privacy export/access
evaluation, utility scoring, actual recovery drill, verified evidence package,
viva/setup notes and report draft are complete. Their measurements are saved.
The last saved full report-checkpoint suite passed **394 tests**, with one
dependency deprecation warning, in **17.31 seconds**:
[results/phase8/pytest.txt](results/phase8/pytest.txt).
This is a historical saved run, not a new test run performed for this brief.

Native Windows acceptance is now complete. Windows Python **3.12.10** passed
**85 tests in 9.90 seconds**, exit code **0**, after explicit UTF-8 corrected the
fixture-loading failure. The original **84 passed, 1 failed in 8.23 seconds**
attempt remains preserved. The manifest command verified the exact case-outage
bundle with the independently checked custodian public-key fingerprint.

The Windows witness ran with its own key, database and directory at
192.168.1.34:9100 against the Mac source/log at 192.168.1.36:9000. Returned captures
include private-directory ACLs, scoped Private-profile firewall, health/coverage,
signed checkpoints and records, restart logs and the original transcript.
Mac-verified checkpoint sizes advanced **749 to 856**; event coverage stayed at
**1** and signed records advanced **2 to 4**, retaining the setup and planned-
restart silence/resumption pairs. The public audit rechecks **856** exact signed
log entries and roots, signatures, inclusion/consistency and record chains.
Source: [verification.json](results/phase7/windows/20261203-native/verification.json)
and its [raw cohort](results/phase7/windows/20261203-native/).

This is one manual native functionality/restart check, not another seeded attack
cohort or calibrated Windows latency measurement. The earlier background-session
connection failure was resolved by running the same Mac services in the user's
Terminal; the precise OS/session restriction was not independently established.
The gaps are not erased or described as an uninterrupted healthy run.

The fixture correction and a regression were integrated into the Mac repository.
The current complete Mac suite passed **395 tests, 1 warning in 17.83 seconds**:
[pytest-mac.txt](results/phase7/windows/20261203-native/pytest-mac.txt).
The previously cited November suite remains a historical saved result.

**Accurate completion statement:** “The core implementation, Mac evaluation and
native Windows functionality/restart acceptance are complete. Actual human
submission details, approvals, triage/closure and risk judgments remain pending.”
[WINDOWS_RESUME_GUIDE.md](WINDOWS_RESUME_GUIDE.md) is retained as a historical
procedure; do not repeat provisioning or tests merely because its steps exist.

## System architecture and data flow

```text
Trusted source agent, with its own signing key and persistent state
  |-- signed events --------------------------> Log server
  |-- signed heartbeat copy ------------------> Log server
  `-- direct signed heartbeats ---------------> Independent witness

Log server: collector + SQLite + Merkle tree + checkpoint signer
  |-- checkpoint and consistency proof -------> Witness
  `-- exact signed bytes and inclusion proofs -> Witness / verifier

Witness: separate key, SQLite database, receipt timers and retained references
  |-- accepted checkpoint with cosignature ---> Verifier
  `-- signed, hash-chained observations ------> Verifier / incident timeline

Evidence custodian
  |-- verifies original evidence
  |-- retains originals and private case mappings
  `-- signs exact minimized export -----------> Case-authorized analyst
                                                `-- targeted identity request
```

Ordinary deployment uses one witness. The services have separate keys, data
directories and ports. The local measured deployment uses separate Mac
processes. The Windows deployment is designed to move the same witness service
to another machine through configuration; native Windows acceptance is complete.

Separate processes on one Mac share an administrator and hardware. They model
the intended trust boundaries but do not demonstrate independent host control.

## Technology and implementation

| Need | Implementation |
|---|---|
| Language | Python; project targets 3.11 or later |
| HTTP services | FastAPI and uvicorn |
| HTTP clients | httpx |
| Signatures | Ed25519 through `cryptography` |
| Hashes | SHA-256 through Python `hashlib` |
| Durable storage | SQLite, separate state for each service/source |
| Configuration | Validated TOML and environment overrides; `pathlib` paths |
| Tests | pytest; pymerkle used only as a root oracle in tests |
| Statistics and charts | NumPy and Matplotlib |
| Other declared dependency | Jinja2; optional formal HTML certificate generation is not implemented |

No Docker or `make` is required to start the Windows witness. No production
dashboard, external timestamp service or real-log adapter was built.

## Feature: two independently numbered source streams

Each event contains a source identity, event sequence, previous-event hash,
event time, structured payload, event hash and signature. Sequence and previous
hash are bound into the signed body. Verification recomputes the event hash;
an attacker cannot repair a source signature merely by changing a supplied hash.

Each heartbeat contains source identity, its own increasing heartbeat counter,
the last event sequence/hash and a signed send time. It goes directly to the
witness as well as to the log. Heartbeats do not consume event sequence numbers.

SQLite persists counters, previous hashes and an outbox of exact signed bytes.
Crash/restart tests check that committed sequences and hash continuity survive.
Independent delivery workers prevent an unreachable witness from stalling
event generation or the log delivery channel. Delivery is at least once;
receivers make duplicate/replay decisions.

## Feature: collector continuity and collection metadata

The collector verifies messages against a public-key source registry and keeps
a durable per-source high-water mark. An identical sequence/hash duplicate is
ignored. Conflicting older sequences are rejected and recorded as
`replay_or_rollback`. Conflicts in the reorder buffer preserve the first bytes
and are recorded instead of silently overwriting them.

A persistent reorder buffer has both a size limit and a time expiry. Missing
ranges are recorded when waiting expires. Previous-hash continuity is checked;
a collector gap record does not reconstruct the missing event or establish why
it is missing.

Collection time and `clock_delta_ms` are stored alongside the signed bytes.
The delta is receipt time minus source time, including network delay. True
clock offset is **not measured** and is not used to correct detection latency.

## Feature: Merkle proofs and signed checkpoints

The tree follows RFC 9162 domain separation:

```text
leaf = SHA-256(0x00 || exact entry bytes)
node = SHA-256(0x01 || left hash || right hash)
empty root = SHA-256(empty bytes)
```

An inclusion proof checks that specific bytes occupy an index under a given
root and size. A consistency proof checks that a newer tree extends the
retained earlier tree. It cannot establish whether an event that never entered
that history should have been collected.

The log signs a C2SP signed note containing origin, size and base64 root.
The witness adds a C2SP `cosignature/v1` signature using its own key and timestamp.
Trusted origin, signer name and key identity are pinned. Malformed encodings,
wrong signatures, duplicate signature identities and unsupported checkpoint
extensions are rejected.

Tests compare roots against pymerkle for every tree size from **1 through 64**,
plus **100, 257 and 1000**; verify every inclusion index at small sizes and every
consistency pair up to size **64**; and exercise tampering, wrong roots, bounds,
empty trees and negative inputs. These are test configurations, documented in
[tests/test_merkle.py](tests/test_merkle.py) and
[results/phase1/merkle.json](results/phase1/merkle.json).

Reference comparison is deliberately limited. The signed-note test verifies
the published C2SP example. Cosignature tests compare serialized input and a
published timestamp envelope, with reference-source review. The independent
Go implementation was not executed; full external cosignature interoperability
is **not measured**. See [docs/C2SP_REFERENCE.md](docs/C2SP_REFERENCE.md) and
[results/phase1/c2sp.json](results/phase1/c2sp.json). The Windows fixture-decoding
failure was corrected with explicit UTF-8 and the native subset passed; the
original failure and correction hashes remain in the native evidence cohort.

## Feature: independent witness and complete sequence coverage

Every registered source has an initial heartbeat deadline, including a source
that never sends a first heartbeat. Received heartbeat counters must increase;
replays do not refresh the receipt deadline. The witness runs its own timer
using its receipt times, independently of source timestamps.

Before accepting a candidate checkpoint, the witness checks consistency from
its retained checkpoint and every newly eligible sequence claimed in signed
heartbeats. The grace period permits collection/delivery to catch up. It fetches
checkpoint-bound lookup/proof responses, decodes the exact signed event bytes,
recomputes the leaf hash, checks inclusion, source signature, source identity,
sequence, previous-hash continuity and the heartbeat's event anchor.

**Atomic progress rule:** verified coverage and checkpoint acceptance commit
together. If any source/check refuses the candidate, no source's verified
coverage advances. The next candidate must recheck those same sequences.
The regression is
`test_refused_checkpoint_preserves_all_source_coverage_and_retry_reverifies_same_sequences`
in [tests/test_witness.py](tests/test_witness.py), parameterized over the refusal
reasons. This prevents partially checked history from being silently skipped.

The witness also detects pending-event checkpoint stalls before the first
checkpoint and afterward. Repeated same-size checkpoints do not reset progress.
Its registered deadlines, heartbeat state, checkpoints, coverage and record
chain survive real kill/restart tests.

### Witness observations

| Signed record | What supports it | What it does not establish |
|---|---|---|
| `silent_source` | A registered source exceeded its receipt deadline | Whether attack, crash, delay or network failure caused it |
| `source_resumed` | A valid increasing heartbeat follows an open gap | That all activity during the gap was observed |
| `log_stalled` | Signed pending events exist without checkpoint progress past the stall deadline | A malicious reason for the stall |
| `inconsistent_checkpoint` | A candidate fails retained-history/consistency checks | A particular cause from a malformed proof alone |
| `unlogged_events` | Eligible signed source claim plus a valid checkpoint-bound absence or invalid event evidence | Cryptographic non-inclusion from a mere lookup response, or attacker intent |
| `evidence_unavailable` | Requests remain unavailable after configured retries | Suppression or tampering by itself |

Recovery records distinguish skipped heartbeat counters from elapsed time only;
skipped heartbeat counters are not automatically missing event sequences.

Unavailable means unreachable server, timeout, error or malformed response.
`evidence_retry_count=N` means the first request plus **N additional retries**.
Persistent unavailability stays **unknown cause**. A valid response that lacks
a claimed sequence, or supplies event evidence failing the required checks,
can support `unlogged_events`; it is classified as probable suppression rather
than proof of a malicious cause.

Records have a sequence, previous-record hash, signed body and detected time.
The verifier walks genesis to a retained signed chain head. Editing or middle
deletion breaks verification; detecting suffix deletion requires the retained
head. An unanchored chain alone cannot reveal that its last record was removed.

### API surfaces

| Service | Endpoints |
|---|---|
| Log | `POST /ingest`, `GET /checkpoint`, `GET /lookup?src=&seq=&size=`, `GET /proof/inclusion?index=&size=`, `GET /proof/consistency?first=&second=`, `GET /health` |
| Witness | `POST /heartbeat`, `POST /add-checkpoint`, `GET /checkpoint`, `GET /records?from=`, `GET /coverage`, `GET /health` |

Proof responses include the exact signed event bytes and binding fields. This
is an approved extension to the initial sketch so the verifier need not trust
a supplied leaf hash. Default lab service ports are log **9000** and witness
**9100**, configurable rather than hardcoded deployment paths.

## Threat model and detection boundary

The main attacker has full write access to the log-server host, its files,
database, collector state and log-signing key. They may rebuild trees and sign
replacement checkpoints. They cannot access source private keys, the witness
key/storage or the verifier's retained references. Public-key registration and
pins are trusted configuration. Cryptographic forgery/collision attacks are
outside the evaluation.

Protection starts at trusted source signing. Deletion before the agent reads
input has no signed gap to expose. A compromised source can sign false content
with valid sequences and hashes. Signatures authenticate bytes and provenance,
not whether the described event really happened. A compromised witness or
compromised verifier references are outside the promised attacker model.

## Compared designs and fairness

| Design | Retained reference outside the log host | Checks and limitations |
|---|---|---|
| N1a | Last whole-file SHA-256 only | Weak by design: ordinary growth changes the digest, so `changed` is inconclusive in the growing-log experiment. No retained-length or snapshot help. |
| N1b | Last `(SHA-256, byte length L)` only | Rehash the first L current bytes. Detects retained-prefix changes or a shorter file; no source timers, signatures, expected-count oracle or completeness check for a new suffix. |
| N2 | Last accepted log-signed checkpoint | Verify signature, inclusion and consistency from the retained root. No witness, direct heartbeats, source-coverage evidence or cross-verifier gossip. |
| H | Last cosigned checkpoint and signed witness-record head; witness keeps its independent state | Adds pinned witness comparison, receipt timers and complete eligible source coverage to the retained-prefix protections. |

Baseline verifiers are not given witness observations, truth files, source
outboxes or hidden expected event counts. Harness truth is used for scoring
after verifier outputs are sealed. In-process capability checks limit accidental
reads; they are not an operating-system sandbox against hostile native code.

N1b, N2 and H all protect the retained prefix under this experiment. Merkle
proofs add compact third-party verification rather than unique detection of
prefix changes. The witness's additional measured contribution is split-view
comparison and source-reporting observations. Do not describe every detected
rewrite as an advantage available only to H.

## Attack procedures and observed comparison

The design and expectations were fixed before execution in
[docs/EXPERIMENT_DESIGN.md](docs/EXPERIMENT_DESIGN.md). D means supported
detection, ND means no supported detection, and P means ingress prevention.
Matching an expected ND is a successful boundary test, not attack detection.

| Case | Procedure | N1a | N1b | N2 | H |
|---|---|---|---|---|---|
| T1 | Change a retained event payload without the source key | ND | D | D | D |
| T2 | Delete a retained event | ND | D | D | D |
| T3 | Delete a range and renumber surviving source events | ND | D | D | D |
| T4 | Swap a seeded adjacent pair in stored order | ND | D | D | D |
| T5 | Truncate at a seeded cut point, then allow genuine control appends | ND | D | D | D |
| T6 | Rewrite stored history and re-sign using the stolen log key | ND | D | D | D |
| T7 | Serve two different same-size extensions to isolated verifiers; one witness cosigns only one | ND | ND | ND | D |
| T8 | Force-kill the target source while control traffic continues | ND | ND | ND | D |
| T9 | Acknowledge and drop new target events while direct heartbeats continue | ND | ND | ND | D |
| T10 | Freeze checkpoint creation/publication while new events are reported | ND | ND | ND | D |
| T11a | Replay signed events/heartbeats through normal ingress | ND | ND | ND | P |
| T11b | Bypass ingress and directly append a valid old signed event as another leaf | ND | ND | ND | ND |
| T12 | Delete unsigned input before the agent observes it | ND | ND | ND | ND |
| T13 | Deliberately compromised source signs false content correctly | ND | ND | ND | ND |

Every listed structural design/case observation matched the expected outcome
in **30/30** valid repetitions. For live T8–T10, each H threshold configuration
detected **30/30**; every baseline configuration remained ND in **30/30**.
Sources: [results/phase3/complete-v2/attacks.md](results/phase3/complete-v2/attacks.md),
[attacks.csv](results/phase3/complete-v2/attacks.csv) and
[summary.json](results/phase3/complete-v2/summary.json).
These conditional laboratory observations do not promise detection of every
possible implementation of an attack.

## Experimental method and controls

### Structural evaluation

There are **330 valid matched structural attack runs**, covering T1–T7, T11a,
T11b, T12 and T13, with **30 per case**. Each run compares all four designs.
There are also **330 paired no-attack controls**, replaying the same reference
and four genuine post-reference control events without attacker action.
Each cohort therefore has **1,320 design observations**. See
[results/phase3/validation/stage-a-checks.json](results/phase3/validation/stage-a-checks.json)
and [results/phase3/controls/summary.json](results/phase3/controls/summary.json).

Structural execution is in-process using production cryptography/verification,
isolated databases, controlled transport and a simulated protocol clock. It
does not measure network/process latency. Seeds vary payloads and positions,
including first/last target positions. The actual target, deleted range,
swap and truncation cut are recorded. Replacement seeds preserve the original
mod-224 position stratum while changing the workload seed.

All paired controls were ND with no failed check; N1a reported benign `changed`
in all **330**. No control detection was hidden. Source:
[results/phase3/controls/controls.csv](results/phase3/controls/controls.csv).
Structural repetitions demonstrate behavior across varied attack positions;
they are **not probability estimates** and should not be reported as statistical
proof of universal detection reliability.

### Live evaluation

The full matrix has **180 valid matched runs**: **30 each** for T8, T9, T10,
bursty, quiet and jitter. A separate **18-run dry run** is retained and is not
pooled with the full matrix. Sources:
[results/phase3/live-full/suite-v2.json](results/phase3/live-full/suite-v2.json),
[results/phase3/complete-v2/summary.json](results/phase3/complete-v2/summary.json)
and [results/phase3/live-dryrun/report-v3/](results/phase3/live-dryrun/report-v3/).

Sources, log services, witnesses and verifiers run as real separate processes
with HTTP and SQLite. Each matched run has three independent ordinary witness
instances with missed-heartbeat k = **2, 3 and 4**, separate keys/databases/ports,
and byte-identical signed heartbeat/checkpoint candidate inputs. They are
evaluation instances of a single-witness design, **not a quorum**. T7 uses one
witness. A slow/refusing instance cannot stall the others. The three matched
thresholds are not three independent repetitions of the workload.

Timing settings from the saved configs/design:

| Setting | Evaluated value |
|---|---|
| Heartbeat send interval | 2 seconds |
| Receipt timeout | k × 2 seconds: 4, 6 or 8 seconds |
| Baseline heartbeat delay | 2 seconds |
| Healthy jitter delay | 2 seconds + independent uniform [-2, +2] seconds; total [0, 4] |
| Checkpoint interval / stall deadline | 1 second / 6 seconds |
| Grace period / monitor interval | 1 second / 0.1 second |
| Initial registered-source deadline | 12 seconds |
| Reorder window | 50 events or 2 seconds |
| Evidence timeout and retry policy | 0.5 seconds; 2 additional retries, 0.1 seconds apart |
| Healthy observation window | Full 60 seconds from source registration |
| Attack observation | At least 12-second warmup; up to 20 seconds after dispatch |

The defaults documented for normal use are a **30-second** heartbeat and
**90-second** silence timeout. They were not calibrated as production settings.
Source: [src/securetrace/config.py](src/securetrace/config.py).

Bursty sources send groups of **10 events** at **6-second** intervals through
the defined window. Quiet sources continue heartbeats without new events after
initialization. Jitter sources send an event per second while heartbeats receive
independent scheduled delays. Attacks use constant heartbeat delay, so attack
latency under jitter is not measured. See the approved design and
[results/phase3/complete-v2/configs.json](results/phase3/complete-v2/configs.json).

An attack run may stop once every witness decision and the baseline audits are
complete; a first alert alone cannot end it. Healthy runs retain the complete
window, including after a false alarm. Detection requires a verifier to cite
specific saved evidence, not the harness truth label.

### Timing and statistics

Latency is the first qualifying signed witness record's `detected_at` minus
the harness wall time immediately before attack dispatch. Both are `time.time()`
on the guarded same-Mac deployment. Scheduling and extra durations also retain
monotonic timestamps. The source's asserted time is not a correction. In-flight
heartbeats may arrive after the source is killed and extend the receipt deadline.

T8 uses the k-dependent silence timer. T9 uses eligible-heartbeat coverage
evidence; T10 has its separate stall-progress timer. Their latency need not
increase with k, and scheduling may let a larger-k instance alert first.

Live rates use two-sided **95% Wilson intervals** with actual denominators.
Conditional median detection latency uses a **10,000-resample percentile
bootstrap**, with recorded deterministic bootstrap seeds. Censored counts are
reported; no latency is imputed for a non-detection. These analysis settings are
in the approved design and saved summary.

### Invalid attempts and host limitations

Full live results preserve **7 invalid attempts**: **1** AC-power loss under the
then-strict policy, **1** lost external sleep-prevention process/assertion, and
**5** T9 harness timing races in which the drop filter was enabled after a target
event had already been signed. The procedure defect was fixed and regression
tested; replacements followed the seed rule. All five invalid T9 attempts had
detected the attack, so exclusion was procedural rather than outcome selection.
Sources: [results/phase3/complete-v2/summary.json](results/phase3/complete-v2/summary.json)
and [results/phase3/live-full/protocol-review-v1.json](results/phase3/live-full/protocol-review-v1.json).

The user later explicitly allowed battery operation; per-attempt policy and
power/assertion/clock evidence are saved. Sleep/wake, missing monitoring and
clock jumps still invalidated runs. Earlier invalid attempts were not upgraded.
The report must disclose that waiver, same-Mac resources and shared
administration, and uncontrolled desktop scheduling. Do not attribute every
observed service delay solely to injected heartbeat jitter.

The combined comparison has **62 cells with zero expected/observed mismatches**.
That includes expected limitations and prevention outcomes, not 62 successful
attack detections. Source:
[results/phase3/complete-v2/summary.json](results/phase3/complete-v2/summary.json).

## Measured detection latency and false alarms

The table is copied from
[results/phase3/complete-v2/attacks.md](results/phase3/complete-v2/attacks.md).
Run-level evidence is in [latencies.csv](results/phase3/complete-v2/latencies.csv).

| Attack | k | Detected | Censored | Conditional median seconds | Bootstrap 95% interval, seconds |
|---|---:|---:|---:|---:|---|
| T8 | 2 | 30/30 | 0 | 6.041252970695496 | [6.008421540260315, 6.054118633270264] |
| T8 | 3 | 30/30 | 0 | 8.024900794029236 | [8.015109062194824, 8.049229979515076] |
| T8 | 4 | 30/30 | 0 | 10.039127111434937 | [10.019906401634216, 10.044390559196472] |
| T9 | 2 | 30/30 | 0 | 5.616589069366455 | [4.701732635498047, 5.6442718505859375] |
| T9 | 3 | 30/30 | 0 | 5.6154913902282715 | [4.700805187225342, 5.644974708557129] |
| T9 | 4 | 30/30 | 0 | 5.616515874862671 | [4.700904607772827, 5.644432783126831] |
| T10 | 2 | 30/30 | 0 | 5.6934638023376465 | [5.661968231201172, 5.704295039176941] |
| T10 | 3 | 30/30 | 0 | 5.69848895072937 | [5.6480491161346436, 5.713995695114136] |
| T10 | 4 | 30/30 | 0 | 5.661892533302307 | [5.635021805763245, 5.695374131202698] |

Each 30/30 live detection cell has Wilson interval
**[0.8864866068260312, 1.0]** in that same source. All baseline T8–T10 outcomes
are ND; baseline detection latency is not measured.

| Healthy profile | k | Runs with a record | Raw record count |
|---|---:|---:|---:|
| Bursty | 2 | 0/30 | 0 |
| Bursty | 3 | 0/30 | 0 |
| Bursty | 4 | 0/30 | 0 |
| Quiet | 2 | 0/30 | 0 |
| Quiet | 3 | 0/30 | 0 |
| Quiet | 4 | 0/30 | 0 |
| Jitter | 2 | 30/30 | 293 |
| Jitter | 3 | 0/30 | 0 |
| Jitter | 4 | 0/30 | 0 |

Source: [false_positives.csv](results/phase3/complete-v2/false_positives.csv) and
the combined `attacks.md`. The Wilson interval for a 0/30 cell is
**[0.0, 0.11351339317396876]**; for 30/30 it is
**[0.8864866068260312, 1.0]**. Zero observed alarms is not a proof that the
population false-alarm rate is zero. Raw records, resolved warning episodes and
heartbeat replay refusals are different counts; do not describe 293 records as
293 independently affected runs.

These results expose a real trade-off: the shortest tested silence threshold
detects source loss sooner but triggers operational warnings in every healthy
jitter repetition. The larger tested thresholds avoid those observed warnings
in this workload. A healthy timeout can describe temporary reporting loss while
still being an operational false alarm relative to the no-attack workload.

Use the actual saved charts:

- [latency-by-k.png](results/phase3/complete-v2/charts/latency-by-k.png)
- [false-alarm-by-k.png](results/phase3/complete-v2/charts/false-alarm-by-k.png)

## Privacy export features and trust model

Three seeded synthetic cases cover quiet healthy operation, an outage with
recovery, and omission of a signed event while direct heartbeats continue.
Accounts, emails and client addresses are fictional. A separate answer sheet
is never included in either export. Marked accounts vary rather than being
discoverable from row order.

| View | Intended user | Contents |
|---|---|---|
| Restricted | Evidence custodian handling justified detailed questions | Original synthetic records, precise times, direct identifiers, witness references and verification material |
| Minimized | Analyst assigned to a named case | Case ID, service alias, event category, sequence, minute-rounded time, witness status and case-local account alias |

Minimization is built from an allowlist. Free text, raw accounts, emails, client
addresses and proof attachments containing original bytes are excluded. Fresh
random account/service aliases are generated per case; an account's alias
remains stable inside that case. The private alias map stays with the custodian.
Aliases are pseudonyms, not a claim of anonymous data: timing and activity still
permit linkage and outside inference.

Original evidence is verified before transformation. The custodian signs a
manifest binding the exact minimized-file digest, case, policy version and
checkpoint reference, plus the question-sheet digest. The analyst pins the
custodian public key and verifies that signature and those exact file bytes.
An original inclusion proof does not apply to redacted bytes. The analyst still
trusts the custodian to apply the policy correctly; the saved private mapping
allows the custodian to reproduce the transformation.

An authenticated local server enforces bearer-token roles and assigned cases;
restrictive filesystem permissions supplement server authorization. Changing
a CLI flag does not change the authenticated role. Analysts are denied raw
files, mappings and other cases. Custodian access provides positive controls.
The local service is a lab interface; a production network would need protected
transport, credential management and separately controlled accounts.

An identity request names a case, event and reason. A custodian can approve or
refuse it. Approval releases only the requested email rather than the alias map
or entire original. Signed, chained disclosure records retain requester, case,
reason, approver, time and released fields. A repeated approval cannot create
a second release from the same request. Both software paths were exercised as
scripted demonstrations; real human decisions/minutes are not supplied.

See [docs/PRIVACY.md](docs/PRIVACY.md), [tests/test_privacy.py](tests/test_privacy.py)
and [tests/test_privacy_scan.py](tests/test_privacy_scan.py).

## Privacy experiment and actual results

Both views use the same frozen window, witness observations and questions:

1. Which service is involved?
2. Is there a reporting gap, and in which minute does it begin?
3. Do direct witness observations establish a discrepancy with the collected log?
4. Do the two marked events belong to the same account within this case?
5. Which fictional email belongs to the marked event?

Questions 1–4 produce routine utility out of **12** across the three cases.
Exact email identification is scored separately out of **3**; “requires
escalation” is distinct from a correct identity answer. An answer-generating
process sees only its assigned view. A separate grader reads the private answer
sheet. “Insufficient evidence” is permitted when grounded.

| Measurement across the cases | Restricted | Minimized |
|---|---:|---:|
| Correct routine answers | 12/12 | 12/12 |
| Exact identity answers before approval | 3/3 | 0/3 |
| Email: distinct values / occurrences | 6 / 35 | 0 / 0 |
| Raw account ID: distinct values / occurrences | 6 / 35 | 0 / 0 |
| Client address: distinct values / occurrences | 6 / 35 | 0 / 0 |
| Distinct case account aliases | 0 | 6 |

Sources: [results/phase5/scoring/scoring.json](results/phase5/scoring/scoring.json)
and [scoring.md](results/phase5/scoring/scoring.md). Counts cover the whole
visible bundle, including manifests and decoded original attachments where
present. Every lost minimized answer was the exact email question; the smallest
restoring escalation is that requested identity, not full original access.

Measured authorization checks recorded **15 denials**, **6 authorized controls**
and **1 modified-bundle rejection**. The initial raw stdout incorrectly labelled
all checks as denials; it is preserved and corrected by
[results/phase4/review-measurements.json](results/phase4/review-measurements.json).
All **3** minimized manifests verified, and the whole minimized bundle contained
**0** planted direct identifiers. Sources: that file and
[results/phase4/summary.json](results/phase4/summary.json).

The declared policy chooses the view revealing fewer direct identifiers if it
preserves the required routine answers. The measured recommendation is therefore
the **minimized view for routine triage**, with case-specific identity escalation.
This conclusion is limited to these tasks and fixtures, not all investigations.

Privacy fixture protocol time is explicitly simulated; real signatures and
actual separate-process HTTP/CLI access tests were used. Human approval timings
remain unmeasured. This is not a human-subject usability study.

## Incident response and recovery demonstration

A real separate-process outage reenactment, distinct from the simulated
privacy fixture schedule, retained last healthy receipt, the first signed gap
alert, restoration dispatch, checkpoint acceptance and observed verification.
The saved timeline is:

| Milestone | Clock owner | Actual saved time |
|---|---|---|
| Last healthy heartbeat receipt | Witness wall clock | 2026-11-17T08:04:11.478298+05:30 |
| First gap alert | Witness wall clock | 2026-11-17T08:04:17.515333+05:30 |
| Restoration dispatch | Harness wall clock | 2026-11-17T08:04:47.469242+05:30 |
| Post-recovery checkpoint acceptance | Witness wall clock | 2026-11-17T08:04:49.443483+05:30 |
| Checkpoint verification observed | Harness wall clock | 2026-11-17T08:04:49.474680+05:30 |

Sources: [results/phase5/recovery/drill.md](results/phase5/recovery/drill.md) and
[summary.json](results/phase5/recovery/summary.json). The gap alert occurred
**6.03703498840332 seconds** after the last healthy receipt. Reconciliation
accounts for source sequences **1–6** with verified inclusion and continuity;
the retained final checkpoint size is **79**. See
[reconciliation-v2.json](results/phase5/recovery/reconciliation-v2.json).
The quiet healthy control produced **0** records in the saved summary.

Recovered signed events do not reconstruct unsigned/unobserved activity during
the gap. Recovery closure must state that uncertainty. The actual person's
triage acknowledgment, closure judgment and decision time remain HUMAN_FILL.

## Evidence package and timeline classifications

The prepared package contains the exact `export.jsonl`, its SHA-256, inclusion
proofs, log checkpoint, witness cosignature, witness observations, signed hash
report, chain of custody and incident timeline. The primary record hash is
the hash of the exact export bytes, not a substitute Merkle root.

The public-artifact verifier reported **63 source events** and **1 witness
record** verified. Export SHA-256:

```text
887ff69ead7cadd22eba04b9c71e09ab06cac762b5a7c03e5e720650f5877105
```

Source: [results/phase6/verification.json](results/phase6/verification.json).
The selected package uses a real saved T8 run, seed **20208000**, H instance
**k=3**, with only its retained verified ranges. It does not fabricate evidence
for incident classes absent from that package.

| Timeline class | Required interpretation |
|---|---|
| Definite reporting gap | Authenticated receipt/timer evidence establishes lost reporting visibility |
| Probable suppression | Signed production claim plus checkpoint-bound absence/bad evidence; malicious cause is not proven |
| Confirmed tampering | Independently verified contradictory authenticated evidence, rather than an unsupported label |
| Unknown cause | Evidence unavailable or otherwise insufficient to attribute the issue |

Part B remains blank. The package footer is exactly:
**“Draft — preparation package, not a legal certificate”.**
There is no expert attestation or legal conclusion. Verification from an isolated
source copy also succeeded, but reused installed dependencies. It must not be
described as a fresh Git checkout or an independent fresh dependency install.
See [results/phase6/clean-source.json](results/phase6/clean-source.json) and
[clean-source-verification.json](results/phase6/clean-source-verification.json).

## Governance, course relevance and risk

| Topic | Project evidence or proposed rule |
|---|---|
| Confidentiality | Scoped exports, restricted originals and controlled identity disclosure |
| Integrity | Source signatures, retained references, consistency and inclusion verification |
| Availability/monitoring | Independent receipt timers, reporting-gap and stalled-log observations |
| Enterprise policy, ESSP | Assign monitoring and evidence responsibilities; named people remain HUMAN_FILL |
| Issue-specific policy, ISSP | Open a case; require and record a justified custodian identity decision |
| System-specific policy, SysSP | Enforce case/role checks and deny raw/map/other-case access |
| Incident response | Saved reporting-gap/recovery timeline and signed-sequence reconciliation |
| Privacy measurement | Paired task utility, direct identifier counts and remaining linkability |
| Risk management | Proposed before/after likelihood and impact for history change, over-disclosure and source interruption |

The risk register is qualitative and assumption-based, not measured attack
probability. It proposes controls and residual risk for collector history
changes, routine identity exposure and stopped reporting. Actual owners and
acceptance/revision of ratings remain HUMAN_FILL. See
[docs/RISK_REGISTER.md](docs/RISK_REGISTER.md).

The report includes educational mappings to GDPR data minimization/security,
DPDP safeguards as forward-looking in the approved project design, CERT-In
logging/reporting workflows, and BSA section 63 preparation. These are mappings,
not legal advice or a finding that an organization meets every obligation.
Retention duration, storage residency and legal sufficiency were not measured.
Before final submission, verify current statutory text and commencement details
against official sources; do not copy unverified legal/news claims from a broad
background sketch as established project findings.

See [REPORT_NOTES.md](REPORT_NOTES.md) for the policy mapping and source-review
limits. The course discussion spans security foundations, GRC, incident response,
policy, risk, defense technologies, privacy, breaches and privacy strategy.
The report should connect these topics to implemented controls and measured
evidence rather than claiming to build a full continuity plan or SIEM.

## Test evidence and useful code references

| Concern | Relevant files |
|---|---|
| Durable separate source counters and real restart | `tests/test_sources.py` |
| Merkle oracle/exhaustive/bounds checks | `tests/test_merkle.py` |
| Signed notes, cosignatures and published examples | `tests/test_checkpoint.py`, `tests/vectors/c2sp.json` |
| High-water mark, conflicting buffers, time expiry and metadata | `tests/test_collector.py` |
| Missing middle/last events, renumbering, replay, silence, stalls, unavailable evidence, record edits/deletion, atomic refusal | `tests/test_witness.py`, `tests/test_phase2_integration.py` |
| Kill/restart persistence and independent delivery | `tests/test_phase2_restart_delivery.py` |
| Baseline fairness, truth isolation, seeded positions and boundary non-detection | `tests/test_structural_harness.py` |
| Paired no-attack controls | `tests/test_structural_controls.py` |
| Matched live schedules, early stop, invalidity and statistics | `tests/test_live_harness.py`, `tests/test_live_statistics.py`, `tests/test_live_audit.py` |
| Manifest, allowlist, aliasing, denial, targeted identity and scanner | `tests/test_privacy.py`, `tests/test_privacy_scan.py` |
| Package verification | `tests/test_evidence_package.py` |

Implementation is under `src/securetrace/`: `sources/`, `collector/`, `merkle/`,
`checkpoint/`, `log_server/`, `witness/`, `privacy/`, `evidence/`, `experiments/`,
plus configuration, crypto, database, keys, registry and signed-record helpers.
Start/verification scripts live under `scripts/`. The plain-language module
explanations and viva answers are in [docs/EXPLAIN.md](docs/EXPLAIN.md).

Mac Python **3.12.13** compatibility also passed **394 tests**, one warning, in
**20.27 seconds**, saved in
[results/phase7/python312-pytest.txt](results/phase7/python312-pytest.txt).
The original primary Mac environment used Python **3.14.8**; environment records
and version lists are saved. Neither Mac run establishes native Windows success.

## Important limitations and excluded features

- Pre-observation deletion and false statements signed by a compromised source
  remain undetected, deliberately demonstrated by T12/T13.
- A valid duplicate leaf inserted by a host attacker can bypass normal ingress
  prevention without violating source coverage: T11b remains ND.
- Silence, stalled progress and unavailable evidence do not by themselves reveal
  the cause. A valid absence response is not a Merkle non-inclusion proof.
- Source and witness key security, trusted registration and retained off-host
  references are assumptions. Witness compromise is not evaluated.
- Same-Mac separate processes do not demonstrate independent administration;
  Native Windows functionality is now verified, but independent administration is not.
- Synthetic workloads and short lab thresholds do not establish production
  throughput, real-world task utility or production false-alarm behavior.
- Pseudonyms and minute-level times remain linkable; original stores and maps
  are sensitive. The analyst trusts custodian policy application.
- True source clock offset, cross-machine clock error, production timeout
  calibration and attack latency under jitter are not measured.
- Full independent C2SP cosignature interoperability is not measured.
- Retention simulation was explicitly skipped; no measured retention duration
  or Indian storage-residency result exists.
- RFC 3161/FreeTSA timestamps, formal legal HTML forms, incident-report generators,
  real-log ingestion adapters, dashboard, large performance benchmarks,
  forward-secure keys and production witness quorum were not implemented.
- Human identity judgments/timings and operational closure remain pending;
  scripted approval/refusal demonstrations are not human measurements.

## Safe conclusions the report can make

SecureTrace demonstrates retained-history verification and independently signed
source-reporting observations under a defined trust model. Retained-prefix
hashing, signed Merkle checkpoints and the witnessed design all detect the
tested retained-prefix changes; the witness adds the tested split-view and
source-reporting capabilities. A shorter receipt timeout trades faster silence
detection for more healthy-jitter warnings in the evaluated workload.

For the fixed synthetic privacy tasks, minimized exports preserved all measured
routine answers while withholding direct identifiers and exact email answers
before approval. This supports minimized routine triage with targeted escalation,
subject to remaining linkability and trust in the custodian.

Use the specification's wording: **“Tamper-evident and suppression-evident from
the point of signing.”** **“C2SP cosignature attests checkpoint consistency;
source coverage is a separate custom witness statement.”** **“Definite reporting
gap; cause may be attack, crash or network failure.”** Do not claim signatures
establish content truth, total original completeness or a legal outcome.

## Inputs still needed from the student

- HUMAN_FILL: student name, register number, institution, supervisor and submission details.
- HUMAN_FILL: actual service owner, incident lead and evidence custodian.
- HUMAN_FILL: actual justified approval and refusal decisions, reasons, approver and minutes.
- HUMAN_FILL: actual triage acknowledgment/time and recovery closure judgment/owner.
- HUMAN_FILL: accepted remaining uncertainty and acceptance/revision of qualitative risk ratings.

Without these, a complete factual **draft** is possible, but a claim that every
acceptance/human task is finished is not supported.

## Canonical evidence map for the report-writing AI

| Report content | Source to use |
|---|---|
| Scope and claim boundaries | `SPEC.md`, with approved changes in `DEVIATIONS.md` and `DECISIONS.md` |
| Preregistered attacker, baselines, procedures, timing/statistics | `docs/EXPERIMENT_DESIGN.md` |
| Complete attack comparison and counts | `results/phase3/complete-v2/attacks.md`, `attacks.csv`, `summary.json` |
| Live run index and individual raw evidence | `results/phase3/live-full/suite-v2.json` and its run paths |
| Structural positions and controls | `results/phase3/validation/stage-a-checks.json`, `results/phase3/controls/` |
| Full live latency and healthy outputs | `results/phase3/complete-v2/latencies.csv`, `false_positives.csv`, `heartbeat_replays.csv` |
| Charts | `results/phase3/complete-v2/charts/` |
| Privacy access checks and corrected labels | `results/phase4/summary.json`, `review-measurements.json` |
| Utility and identifier comparison | `results/phase5/scoring/scoring.json`, `scoring.md` |
| Actual recovery and reconciliation | `results/phase5/recovery/summary.json`, `drill.md`, `reconciliation-v2.json` |
| Evidence package verification | `results/phase6/verification.json`, `package/` |
| Mac compatibility | `results/phase7/python312-pytest.txt`, `compatibility-environment.json` |
| Native Windows tests/manifest/LAN/restart | `results/phase7/windows/20261203-native/verification.json`, returned ZIP, raw captures and offline audit |
| Saved full report-checkpoint tests/audits | `results/phase8/pytest.txt`, `report-audit-v2.json`, `recomputed-v2.json` |
| Results inventory | `results/README.md`, `results/artifact-index-v3.csv` and descriptor |
| Human work still pending | This brief's current-status section, `HUMAN_NEEDED.md`, `WINDOWS_RESUME_GUIDE.md` |

Do not treat the historical root `results/attacks.csv` as the final combined
structural-plus-live comparison. The canonical combined version is
`results/phase3/complete-v2/`; a separate compatibility copy is
`results/attacks-full-v1.csv`. Keep the separate dry-run cohort and all invalid
attempts distinct. Do not overwrite existing results to make a report look final.

## Suggested report structure

Use title/abstract, problem and campus use case, objectives, related standards,
architecture and data flow, threat/trust model, implementation features,
experimental method, integrity/reporting results, privacy utility/disclosure,
incident recovery and evidence, governance/risk mapping, limitations, conclusion,
future work and references. Include completed native Windows acceptance and pending human fields explicitly.
The story should follow the system and findings, not development-phase history.

Future work can propose independent administration, broader Windows deployment testing,
cross-machine clock assessment, broader traffic/tasks, key evolution, narrower
collection boundaries, verified retention and additional integrations. Label
these proposals clearly as future work rather than completed features.

## Reference starting points

- [RFC 9162, Certificate Transparency Version 2.0](https://datatracker.ietf.org/doc/html/rfc9162)
- [C2SP signed-note](https://github.com/C2SP/C2SP/blob/main/signed-note.md)
- [C2SP tlog-cosignature](https://github.com/C2SP/C2SP/blob/main/tlog-cosignature.md)
- [Project's actual C2SP comparison scope](docs/C2SP_REFERENCE.md)
- [GDPR official text](https://eur-lex.europa.eu/eli/reg/2016/679/oj/eng)
- [DPDP Act, official India Code text](https://www.indiacode.nic.in/bitstream/123456789/22037/1/a2023-22.pdf)
- [CERT-In Directions, official document](https://www.cert-in.org.in/PDF/CERT-In_Directions_70B_28.04.2022.pdf)
- [BSA, official India Code text](https://www.indiacode.nic.in/indiacode/bitstream/123456789/20063/1/aa202347.pdf)
- [Project report notes and policy/source qualifications](REPORT_NOTES.md)

Reference links identify source material. This brief does not newly validate
every legal source or imply that an external implementation was executed.
