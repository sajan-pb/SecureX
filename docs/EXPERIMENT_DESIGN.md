# Phase 3 experiment design — version 2.1 structural controls

Version 2.1, 15 November 2026. Version 2 was approved and Stage A is partially
executed. This amendment records the user's additional NO-ATTACK CONTROL
expectations BEFORE implementing or running controls. Every existing attack
expectation and procedure below remains unchanged. Observations are stored
separately. Stage B and live experiments remain deferred until further approval.
SPEC.md remains unchanged. TSA and a production witness quorum remain excluded.
Three independent timing-evaluation instances are planned as described below.

## 1. Attacker and trust boundary

The attacker has full write access to the log server host: files, SQLite,
collector state, proof responses, checkpoint publication and the log private key.
They may rebuild trees, recompute local hashes and re-sign checkpoints. A local
checksum, collector rejection or log signature alone is not an independent
reference against this attacker. SHA-256 collisions and signature forgery with
uncompromised keys are outside the model.

The attacker has NO access to source keys, the witness key/storage/process, or
verifiers' retained off-host references. Source registration and public-key pins
are trusted configuration. T8 permits stopping the target agent without reading
its key. T12 and T13 are explicit boundary demonstrations: T12 removes unsigned
input; T13 deliberately relaxes source trust so a compromised source signs a
false statement. Neither extends the guarantees of the main model.

Separate processes, keys and directories on this Mac model these access
boundaries; they do not demonstrate independent administration. T7 and structural
runs use one witness. Live runs use three independent evaluation instances,
without a quorum, shared state or cross-instance trust. The harness may know
the attack truth for scoring, but seals verifier
outputs before consulting it. Verifiers receive no original-file backup, source
outbox, expected event count, attack flag, schedule or answer sheet as extra help.

## 2. Designs and retained references

| Design | Off-host retained state | Checks | Cannot check |
|---|---|---|---|
| N1a: spec-literal whole-file SHA-256, weak by design | Only the last whole-file digest; the checksum beside the log is attacker-controlled. | Compute the current whole-file digest and report unchanged/changed against that reference. | A changed digest cannot distinguish legitimate append from rewrite during growth. No authenticated prefix proof, source liveness, signed coverage, replay state or equivocation comparison. |
| N1b: plain JSONL + retained prefix length | Only the last (whole-file SHA-256, byte length L) pair from reference time. | Require the current file to contain at least L bytes; hash exactly its first L bytes and compare with the retained digest. Replace the pair only after that prefix check passes. | No source liveness, new-event completeness, source-signature semantics, replay prevention or equivocation comparison. Changes confined to the suffix after L need not be detected. |
| N2: Merkle tree + log-signed checkpoints | Only the last accepted signed checkpoint (origin, size, root). Pinned log public key is configuration. | Check log signature/origin, inclusion of returned bytes, and consistency from the retained checkpoint. Replace the reference only after verification. | No direct heartbeats, source timers, independent coverage or cross-verifier gossip. A consistent history may omit new events or repeat old ones. A valid stale checkpoint alone does not prove a stall. |
| H: Phase 2 full design | Verifier: last accepted cosigned checkpoint and retained signed witness-record head. Independent witness: registered keys/deadlines, direct heartbeat receipts/counters, accepted checkpoint, verified source progress/evidence and signed record chain. | N2 checks plus pinned witness cosignature/exact checkpoint comparison, record-chain verification and the witness's complete eligible source-sequence checks. | No truth-of-content or pre-signing completeness guarantee; no cause attribution from silence; no generic detection of arbitrary duplicated leaves inserted by a malicious host. Witness compromise is excluded. |

N1a is explicitly weak by design: whole-file hashing only, without retained
length, prefix scanning, authenticated append proofs or a snapshot archive.
N1b gets exactly one additional retained value, L, measured in BYTES including
JSONL newline bytes. It gets the same input bytes and audit schedule as N1a,
and no original file, source keys, heartbeats, expected counts, attack schedule
or other oracle. Hash a binary byte prefix, not parsed/re-serialized JSON.
N2 does not gain source-coverage checks from H. Collector checks on the
compromised host are not independent baseline evidence. Report N1a, N1b, N2
and H side by side; N1b must not be folded into N1a or omitted from charts.

The approved primary comparison is a growing log with ordinary appends between
reference retention and audit. N1a reports a changed digest as `changed`, not
automatically as an attack. A frozen-file comparison could detect a rewrite,
but no freeze oracle is supplied. Report benign N1a hash-change frequency.
N1b can check that the retained prefix survived ordinary append: changed prefix
bytes or a file shorter than L are supported detections, even after log-side
checksums are recomputed. It cannot establish completeness of an appended suffix.
These are design properties, not experimental discoveries.

N2 can detect a rewrite of its retained prefix even with a stolen log key,
provided it insists on consistency from its retained checkpoint. That protection
is a design property, not an advantage unique to H. H's additional contribution
is independently observed reporting coverage and liveness.

## 3. Expected outcomes, before runs

`D` = supported detection; `ND` = no supported detection; `P` = ingress prevention.
`DP` marks an outcome following from the design under the stated procedure,
not a discovery from repetitions. All cells are expectations; none are results.
N1a/N1b cells use the growing-log regime above. T1–T6 modify the retained prefix.

| Attack | N1a expected outcome and reason | N1b expected outcome and reason | N2 expected outcome and reason | H expected outcome and reason |
|---|---|---|---|---|
| T1 edit | ND (DP): changed hash is also normal during growth. | D (DP): edited retained bytes change the first-L-byte digest. | D (DP): retained root cannot authenticate the changed prefix. | D (DP): inconsistent prefix; source signature also fails for changed content. |
| T2 delete one | ND (DP): no authenticated append relation. | D (DP): deletion changes the retained byte prefix or makes it shorter than L. | D (DP): deletion changes retained prefix. | D (DP): consistency failure; retained source evidence adds context. |
| T3 delete range, renumber | ND (DP): hashing authenticates no sequence semantics. | D (DP): deletion/renumbering changes retained bytes, without needing sequence semantics. | D (DP): retained prefix changes. | D (DP): prefix failure; renumbering also invalidates source signatures. |
| T4 reorder | ND (DP): changed digest alone is inconclusive. | D (DP): ordered retained byte prefix changes. | D (DP): ordered prefix root changes. | D (DP): ordered root changes; per-source order is also checked. |
| T5 truncate | ND (DP): last digest supplies no growth/size proof. | D (DP): current file is shorter than L or appended replacement bytes fail its prefix hash. | D (DP): shrinking or replaced retained prefix fails consistency. | D (DP): retained checkpoint rejects rollback; heartbeats retain reported sequences. |
| T6 rewrite, re-sign | ND (DP): no append relation; frozen-file qualification still applies. | D (DP): attacker cannot replace the retained digest/length pair. | D (DP): log-key possession does not replace the retained root. | D (DP): witness retains the prior root and refuses inconsistency. |
| T7 split view | ND (DP): no authenticated relation or gossip. | ND (DP): both forks preserve the retained byte prefix; no gossip. | ND (DP): both forks extend the retained root; no gossip. | D (DP): second view conflicts with the single witness's same-size cosigned checkpoint. |
| T8 silence source | ND (DP): no source timer. | ND (DP): prefix can remain intact while source is silent. | ND (DP): no source timer or heartbeat. | D expected: target silent_source; timing must be measured. |
| T9 drop new source events | ND (DP): other traffic can change the file. | ND (DP): missing new events do not change the retained prefix. | ND (DP): retained prefix still extends consistently. | D expected: eligible heartbeat plus valid absence yields unlogged_events. |
| T10 stop checkpointing | ND (DP): no checkpoint mechanism. | ND (DP): prefix check says nothing about checkpoint progress. | ND (DP): no independent pending-event/liveness evidence. | D expected: log_stalled while signed reports show pending events. |
| T11 replay | ND (DP): repeated rows can be appended. | ND (DP): a duplicate in the new suffix preserves the retained prefix. | ND (DP): repeated leaves can be valid extensions. | T11a P at normal ingress; T11b ND (DP) for host-inserted duplicate leaves. |
| T12 delete before read | ND (DP): no observed record. | ND (DP): unsigned candidate never entered the retained prefix. | ND (DP): no signed sequence existed. | ND (DP): outside-boundary demonstration. |
| T13 false signed event | ND (DP): no truth oracle. | ND (DP): valid appended bytes need not describe truth. | ND (DP): cryptographic validity does not establish truth. | ND (DP): false but validly signed statement verifies. |

A failed check is not proof of attacker intent. H preserves `evidence_unavailable`
as `unknown cause` after configurable retries, never automatic suppression.
A valid absent-sequence response is a log claim, not a cryptographic non-inclusion
proof. `unlogged_events` is probable suppression. Silence/stall establishes a
reporting gap. Two authenticated conflicting checkpoints can support confirmed
tampering/equivocation; a malformed proof alone does not establish its cause.

## 4. Exact attack procedures

Every repetition starts fresh with a target and control source. Initialize 16
signed events per source, ordered target-1, control-1, ..., target-16, control-16.
Retain each design's last reference; H must have verified those source sequences.
Record the actual leaf/row mapping because H also contains heartbeat copies.
After this reference, allow four genuine control events before structural audit,
so N1a/N1b see the ordinary growth condition. Seeds vary payloads AND attack
positions. Let i = 1 + (run_seed mod 16), a target-source index in the retained
range 1..16. The consecutive nominal seeds cover every index, including first
and last, within the first 16 repetitions. Record source sequence, common event
row, actual tree index and byte offsets; never assume H's extra leaves align.

T3 uses a three-event range starting at a = 1 + (run_seed mod 14), ending at a+2;
its starts include 1 and 14, so ranges include either boundary. Supply a genuine
post-reference target event 17 in this case so even deleting 14..16 leaves a
later event to renumber. T4 swaps i with i+1, except i=16 swaps with 15.
For T5, let q = run_seed mod 32: retain c=0 rows if q=0, c=31 if q=1, otherwise
c=q-1 rows. Cut immediately before common initialized event row c+1. The T5
nominal seeds below include both endpoints (erase the retained range, or remove
its last event) within 30 repetitions. Extra H heartbeat leaves follow the actual
mapped cut; the retained verifier reference is never changed. Invalid-attempt
replacement seeds preserve the same position stratum (mod 224). Save actual
position coverage.

The report must state: “Structural repetitions demonstrate behavior across
varied attack positions; they are not a probability estimate.” Show unique
positions and first/last coverage, not an estimated attack-success probability.
No later reference is accepted before the attack is audited.

For T1–T6, the attacker changes the log-side data only, updates all affected
local metadata/hashes/tree caches and supplies a freshly log-signed checkpoint
where applicable. Retained references and source signatures are not replaced.
This exercises consistency against a stolen log key, rather than relying only
on an accidentally stale local hash. Save the submitted bytes/proofs verbatim.

| Test | What changes, when, and who changes it |
|---|---|
| T1 | After reference retention, log attacker changes target event i's payload to a different value. Its source signature is left unchanged. |
| T2 | Log attacker deletes target event i after reference retention; surviving signed source sequences remain unchanged. |
| T3 | Log attacker deletes target events a..a+2 and subtracts 3 from every subsequent target sequence, including post-reference event 17. Recompute claimed event hashes but retain the original source signatures. |
| T4 | Log attacker swaps the seeded adjacent target pair defined above in physical log order; signed bytes are otherwise unchanged. |
| T5 | Log attacker truncates at the seeded c-row boundary above, removes everything after it, then appends the four genuine post-reference control events. No retained reference is truncated. |
| T6 | Log attacker replaces the whole stored history with a same-record-count reconstruction whose event payloads are changed, rebuilds local state and signs with the stolen log key. Source signatures cannot be repaired. |
| T7 | From the common retained prefix, construct two equal-size extensions containing the same genuine next target/control events in different cross-source order (run_seed parity selects which order is A). Both extend that prefix. Verifier A sees only A, B sees only B. N2 has no gossip. H's single witness cosigns A, then refuses B; verifier B compares its log-signed B with witness-cosigned A at the same size. |
| T8 | During ongoing traffic, immediately after all three instances receive the same healthy target heartbeat, harness attacker dispatches a force-kill of the target source process. Keep control traffic, log and witness running. Already queued network deliveries are allowed to finish. Record kill dispatch and process-exit times. |
| T9 | Harness attacker enables log-side acknowledge-and-drop for subsequent target events, before the next target event is signed. Keep target direct heartbeats, control events, proof API and checkpoint publication working. Dropped sequences get valid checkpoint-bound absence answers. Record the first dropped signed sequence and effective filter time. |
| T10 | Harness attacker disables new checkpoint creation AND submission/publication while new events and direct heartbeats continue. Freeze checkpoint responses at the last signed note; do not let GET create a new checkpoint or let a verifier force publication. Proof/ingestion remain available. Record the last checkpoint progress and first pending heartbeat. |
| T11a | Replay retained target event i and an old signed heartbeat through normal ingestion endpoints without altering signatures. N1a/N1b/N2 append the repeated event; H's normal collector must ignore the duplicate and the independent witness must reject the heartbeat without refreshing its deadline. This is an API prevention check, not protection against bypassing a compromised collector. |
| T11b | Using the model's full host access, append retained signed target event i directly as another leaf, bypassing ingestion. Rebuild/sign a valid extension. No new source sequence is claimed. H's sequence-coverage check need not notice the duplicate leaf. Report this limitation separately; do not combine it with T11a as unconditional replay detection. |
| T12 | After reference retention, harness creates a new batch of 16 unsigned candidates and deletes candidate i before the source reads/signs the batch. Resume normal reads, signing, heartbeats and checkpoints. Verify contiguous observed sequences and successful verification. Keep the deleted candidate only in the harness truth file, unavailable to verifiers. |
| T13 | After reference retention, deliberately compromised source generates a batch of 16 new signed events, making position i false while using its real key and correct sequences/previous hashes. Deliver it normally. Show successful signature/proof/coverage verification despite falsity recorded in harness truth. This is the explicit exception to source trust, not a log-only attacker forging a source key. |

T9 concerns new, uncommitted omissions; T2 concerns a retained prefix. This avoids
giving N2 an undisclosed completeness oracle. T12/T13 must have executable tests
showing non-detection and successful verification, not just labels in a table.

## 5. Outcomes, evidence and clocks

A detection requires a verifier output naming the failed guarantee and specific
saved evidence: retained/submitted checkpoints and failed consistency proof;
exact bytes/index/proof and signature failure; two authenticated fork notes; or
an authenticated witness record matching the target/reason/sequence. Harness
truth alone, an N1a changed growing-file hash, HTTP failure alone or an unsupported
summary flag is not detection. Baselines cite their own evidence, never borrowed
witness observations. N1b evidence includes the retained digest/L and actual
first-L-byte digest or short-file length. Where no witness alert exists, record
that explicitly.

Save each verifier's output before scoring. A post-signing attack with no
supported detection by the observation deadline is a missed detection, including
expected baseline blind spots. T11a prevention is reported separately from
post-storage detection; T11b has its own outcome. T12/T13 non-detection is reported
as outside-boundary behavior, not a regression in a promised detection rate.

False alarm means at least one security/coverage warning in an attack-free
healthy run. Count any of the six unexpected H record types, including unavailable
or late-heartbeat warnings, as operational false alarms relative to that healthy
workload; a timeout can still truthfully describe a reporting gap. Count a
recovery as part of the same episode, not a second independent run. Save episode
and raw record counts too. Benign replay refusals caused by reordering are counted
separately. For N1a, also report benign `changed` outputs: zero attack alarms from
an inconclusive hash policy must not be portrayed as strong discrimination.

Primary T8–T10 latency is `witness_record.body.detected_at - attack_start_wall_s`,
using the FIRST qualifying record for that target and attack: `silent_source`,
`unlogged_events`, `log_stalled`, respectively. Attack start is the harness wall
clock immediately before dispatching kill/drop/checkpoint-stop. Save effective
change/ack times as well; dispatch latency is included. In-flight heartbeats can
extend T8's last-receipt deadline. Do not subtract that effect or substitute an
ideal threshold for a measurement.

Both timestamps use `time.time()` Unix epoch seconds on the same Mac. Scheduling,
observation deadlines and additional durations use `time.monotonic()`. Save both
at dispatch, plus source send times, witness receive times, record detection and
harness retrieval times. Source timestamps and `clock_delta_ms` are not latency
clock corrections. Sample wall-minus-monotonic every 0.1 s; a change greater than
0.05 s is a clock jump and invalidates the WHOLE matched run, not just latency;
retain every design/instance output and record the reason.
A witness on Windows would need a separate clock-error assessment; not measured
here. Never clip negative latency or impute a threshold for an undetected run.

Structural runs finish after one complete audit and any prescribed retry. Live
attack runs warm up for at least 12 s, establish each independent reference,
and allow at most 20 s from the common attack dispatch. End early as soon as
all three H instances have qualifying detections and all baseline audits finish.
Baselines' predeclared lack of a liveness detector is a design property, not a
claim that they were watched for the unused remainder. Report actual exposure
for every design. If any H instance is undetected, use the full 20 s; classify
its miss/censoring only then. Never stop on the first instance's alert.
Healthy negative decisions require the full 60 s observation window; end those
runs early only if every reported decision is already terminal (all required
positive false-alarm verdicts). Always finish power/clock validation before
sealing outcomes. Log a failed setup as invalid, not a detection
or an undetected attack. Preserve and report invalid attempts; never silently
replace a valid miss. Undetected H runs are right-censored at 20 s. Baseline T8–T10
latency is not measured when there is no supporting detection.

## 6. Traffic and configurations

Matched runs feed the same source events to all four designs. Only H receives
direct heartbeats; N1a/N1b/N2 verifiers cannot inspect the harness's copied source
stream. Each source has an independent initial heartbeat phase U[0,2) s.

| Parameter | Planned value |
|---|---|
| Heartbeat interval | 2 s |
| Missed-heartbeat configurations | 2, 3, 4; receipt thresholds 4, 6, 8 s |
| Registered source initial deadline | 12 s, persisted, fixed across configurations |
| Checkpoint interval / stalled-progress threshold | 1 s / 6 s |
| Reorder window | 50 events or 2 s |
| Grace / monitor interval | 1 s / 0.1 s |
| Evidence requests | 0.5 s timeout; 2 additional retries, 0.1 s apart |
| Source delivery retry interval | 0.1 s |
| Event transport | No injected delay/loss outside the stated attack |
| Baseline heartbeat transport | Constant 2 s delay |
| Jitter heartbeat transport | Each heartbeat: 2 s + independent U[-2,+2] s, thus [0,4] s |

Delay is applied by an explicit network shim before witness receipt, not by
changing signed timestamps. Deliver in actual scheduled arrival order, allowing
reordering; do not secretly sort or discard delayed heartbeats. Independent
delay can make receipt gaps longer than the send interval. Save scheduled and
actual delivery times and replay rejections. Copies to the log use the same
per-heartbeat injected delay, with actual endpoint arrival times recorded.

False-positive configurations each have a 60 s observation window starting at
registration, including startup. Run two registered healthy sources throughout:

- **Bursty:** each source signs 10 events at t=0,6,12,...,54 s; heartbeat delay is
  constant 2 s. Burst events are committed sequentially, not one invented message.
- **Quiet but healthy:** no new events after initialization; periodic heartbeats
  continue with constant 2 s delay. No stall should be inferred without pending events.
- **Jitter:** each source signs one event per second and uses the independent
  heartbeat delay above. No intentional drops or pauses. Timeouts caused by this
  healthy delay model still count in the operational false-alarm rate.

T8–T10 use one event per source per second with constant 2 s heartbeat delay,
at all three thresholds. This isolates attack latency from jitter. The three
healthy profiles provide the false-alarm side of the threshold trade-off;
attack latency under jitter is not measured. Structural tests use the fixed
6 s heartbeat threshold; their cryptographic outcomes have no timing dependence.
Production defaults remain documented as 30 s heartbeats and 90 s timeout.

## 7. Independent timing instances and repetitions

Each live attack or healthy repetition runs three ordinary witness processes:
H(k=2), H(k=3), H(k=4). Each has its own name, random key, port, SQLite database,
data directory, accepted checkpoint, coverage and record chain. Each H verifier
trusts only its own instance. These are parallel evaluation instances of the
single-witness design, not a quorum, consensus protocol or stronger deployment.
T7 still uses exactly ONE witness; structural runs use k=3.

One source schedule and one delay draw per heartbeat are fanned out to all three
instances with identical signed bytes and scheduled arrival targets. Record
actual receipt differences caused by scheduling. Send the log heartbeat copy
once. Fan out the same log-signed candidate checkpoint bytes at the same scheduled
publication times, using independent delivery workers so one instance's refusal
or timeout cannot stall another. Consistency paths may differ because they start
from each instance's own retained checkpoint; save these state-relative paths.
No instance borrows another's cosignature, timer, progress or records. All instances
keep running until the shared stop; retain each first qualifying observation.

This is feasible with configuration and evaluation fan-out; no reduction in the
30 repetitions is proposed. It changes only evaluation orchestration, not the
production witness protocol. N1a, N1b and N2 retain separate baseline references;
all four designs see matched event/fault inputs. Live H outcomes have an instance
k column; each baseline has one outcome per paired repetition, not three copies.

### Repetitions and statistics

One configuration is an attack/variant plus its timing settings, or a healthy
profile plus missed-heartbeat threshold. Use 30 repetitions with distinct seeds,
matched across N1a/N1b/N2/H and across the three timing instances. Do not count
three thresholds or four matched designs as additional independent repetitions.
Serial execution avoids competition between different repetitions.

For repetition r=0..29 (or r=0..99 after the runtime rule below):

- Base B(f,c) = 20,000,000 + 100,000*f + 1,000*c; run_seed = B(f,c) + r.
- Structural family f=1, case c=T for T1–T7, T11a/b, T12/T13. T11 variants share
  matched inputs/position strata but remain separate outcomes.
- Live attack family f=2, case c=T for T8–T10. No k term: all three instances
  receive the SAME seed/schedule within a run, with 30 distinct seeds per k.
- Healthy family f=3, case c=p for bursty/quiet/jitter p=1/2/3. Again no k term.
- The seeded position formulas in Section 4 use run_seed; save chosen positions,
  ranges and cut points as well as payload/traffic generator seeds.

Record actual seeds, generated schedules, configs, key fingerprints, package
versions, Git revision and actual completed counts. Keys are fresh random keys,
not seed-derived; retain private runtime data outside public results. Seeds
reproduce traffic/fault inputs, not identical live OS scheduling or random keys.

Extend the ENTIRE structural suite to 100 only if its initial 30-per-cell suite
takes at most 30 s and proportional extra runtime is at most 70 s. This decision
uses runtime only, never observed detection success. Otherwise retain 30. Live
latency and healthy runs remain at 30; optional extension is not worth changing
their fixed observation windows. Record the runtime decision and actual counts.

Structural results are position-coverage/pass counts, not probability estimates;
do not attach probabilistic detection-rate intervals to these design properties.
Use two-sided 95% Wilson intervals for LIVE detection and false-alarm rates,
with z=1.959963984540054 and the actual denominator. Report counts x/n, including
zero/all-success cells. T11a prevention has separate pass counts; boundary cases have
separate descriptive counts. Do not pool attacks, thresholds or healthy profiles.
Invalid attempts are listed separately with raw outputs and reasons. Sleep,
clock jumps or a lost sleep-prevention assertion invalidate the entire matched
run and exclude it from every aggregate, with no deletion of its evidence.
Replace invalid attempts using the smallest globally unused integer seed at
least 100,000,000 with the original seed's residue mod 224 (the LCM of 16,
14 and 32), preserving event, range and truncation strata while changing payload/traffic seeds. Retain every attempt and obtain
30 valid repetitions (100 only under the structural runtime rule). Never replace
a valid miss. No outcome-based exclusions or post-hoc stopping rules are allowed;
only the preregistered decision-completion stopping rule above is used.

For each H T8–T10 configuration, report detected/total and censored count, then
the median latency CONDITIONAL ON detection. Bootstrap that median with 10,000
resamples of detected runs, using percentile endpoints 2.5% and 97.5% and linear
quantiles. Use a recorded bootstrap seed from the first eight SHA-256 bytes of
`phase3-v2|attack|variant|design|profile|missed_count` interpreted big-endian; fields are substituted, for example
`phase3-v2|T8|main|H|steady|2`.
With fewer than two detections, mark the latency CI not measured. Retain a
degenerate interval if resamples produce one. Do not hide misses by presenting
conditional latency alone; no population latency is inferred for censored runs.

## 8. Execution mode and validity

T8–T10 and all latency observations use real separate source, log, witness and
verifier processes, real HTTP and SQLite on this Mac. Healthy false-positive
runs also use real separate processes and the network-delay shim. N1a, N1b and N2 use
their own log/verifier processes and keys where applicable; H uses the three
independent witness/verifier pairs described above. A matched harness
repetition runs all four designs against the same generated traffic/fault;
H's witness is never shared with N2 as evidence. Record process IDs, directories,
ports, stdout/stderr and startup/shutdown times. Source and witness remain
separate processes when one service fails.

T1–T7, T11a/b and T12/T13 run in-process for speed, using real cryptography,
production verification/store logic, isolated SQLite files, deterministic clocks
and controlled transport. T7 uses two distinct verifier states and one witness.
No process/network latency is inferred from these tests. They exercise logical
and cryptographic behavior under injected faults; they do not establish OS
isolation, LAN reliability, production throughput or scheduler behavior.
Matched same-Mac live measurements also share CPU and clock; report that limit.

### Sleep and clock preflight (Mac evaluation wrapper only)

Launch the whole Phase 3 matrix, including structural runs, under
`caffeinate -is <runner command>` on AC power with the lid open. This is a planned
invocation for the future approved runner, not executed during this design step.
The local `caffeinate(8)` manual confirms -i prevents idle system sleep and -s prevents
system sleep on AC power; neither guarantees protection against every forced
sleep. Production services and Windows startup remain platform-independent.

The runner must refuse to start without: a live owning caffeinate process;
`pmset -g assertions` showing its PreventUserIdleSystemSleep and
PreventSystemSleep assertions; AC power confirmed by `pmset -g batt`; and
readable sleep/clock monitoring of the REAL host clock (separate from any
injected structural-test clock). Save these checks and `pmset -g sched` before
each run. Do not silently change system power settings or ignore an imminent
scheduled sleep. Recheck assertions/power during the run and at shutdown.

Save before/after `pmset -g stats` and the relevant `pmset -g log` sleep/wake
history, preserving raw times/timezones. A sleep/wake event, increased sleep
count, clock jump as defined above, lost assertion or unavailable monitoring
makes the whole matched run INVALID, with explicit reason and affected time
interval. A monitor sampling pause over 1 s is conservatively invalid with
reason `scheduling_pause`; do not mislabel it proven sleep. Do not rely solely
on wall-minus-monotonic: clocks can behave differently across sleep. Keep raw
verifier observations even when excluded. This preflight is not yet implemented.

### Whole-matrix runtime budget (estimate, NOT a measured result)

Three simultaneous thresholds reduce paired live ATTACK executions from 270 to
90 (3 attacks x 30 seeds), and HEALTHY executions from 270 to 90 (3 profiles x
30 seeds), without reducing any per-threshold sample count. Keep repetitions
serial; only instances inside a matched run execute concurrently.

Planning assumptions: 12 s warmup per attack run, 6 s combined setup/reference-
barrier/shutdown overhead per run, 60 s healthy exposure (including startup
registration), and either 12 s until all attack decisions or the full 20 s cap.
The 6 s overhead and 12 s decision allowance are UNMEASURED budget assumptions,
not promises or detection results. The minimum warmup/reference conditions still
apply if setup is slower.

| Component | Early-decision budget | Full-window budget |
|---|---|---|
| 90 live attack runs | 90*(12+12+6) = 2,700 s = 45 min | 90*(12+20+6) = 3,420 s = 57 min |
| 90 healthy runs, negative decisions need full exposure | 90*(60+6) = 5,940 s = 99 min | Same: 99 min |
| Live subtotal | 144 min | 156 min |
| Structural suite, artifacts and summaries | Reserve 10–20 min, unmeasured | Reserve 10–20 min, unmeasured |

Budget approximately **2.5–3 hours for the whole Phase 3 matrix**, excluding
implementation time, invalid-run replacements and unusually slow setup/I/O.
This is conditional arithmetic, not a hard upper bound. The structural extension
to 100 retains its runtime-only cheapness gate; timing/healthy cells stay at 30.
Record actual elapsed time and update this forecast only after approved runs.

## 9. Planned outputs

Create these only during the approved experiment step, under `results/phase3/`:

| File/path | Format and contents |
|---|---|
| `approved-design.md`, `manifest.json` | Approved design copy/hash, approval reference, code revision, environment, run counts and file digests. |
| `power/`, `clocks/` | Raw preflight/assertion/power/sleep evidence and clock samples, plus invalidation reasons for every affected run. |
| `configs.json`, `seeds.csv` | Exact settings, every planned/attempted seed, chosen attack positions/cuts, configuration, evaluation instance, mode and repetition. |
| `runs/<run_id>/run.json`, `truth.json` | Actual seed/config/times/processes/status; harness-only attack truth kept separate from verifier inputs. |
| `runs/<run_id>/verifiers/*.json` | Sealed decision, reason, retained-reference identifiers, evidence paths/digests and check results. |
| `runs/<run_id>/raw/` | Exact files, signed event bytes, notes, proofs, before/after retained references, network schedule/receipts and process logs. No private keys. |
| `runs/<run_id>/witness/` | Raw signed records JSONL, signed heads, heartbeat receipts, checkpoint requests/responses and coverage snapshots per independent instance; explicitly empty/not applicable when no witness record exists. |
| `attacks.csv` | One row per run/design/attack variant/instance where applicable, with N1a/N1b/N2/H side by side in summaries: seed, config, expected outcome/DP flag, observed detection/prevention/miss, validity, evidence references and censoring. |
| `false_positives.csv`, `latencies.csv` | Run-level flags/episode counts/hash-change diagnostics; actual dispatch/detected/retrieved clocks, record references, latency or null plus reason. |
| `summary.json`, `attacks.md`, `charts/` | Actual numerators/denominators, structural position coverage, live Wilson/bootstrap outputs, four-design observed matrix and matplotlib PNG/PDF plots generated solely from saved rows. |

Use JSON for structured data, canonical JSONL for signed bytes, UTF-8 CSV with
headers and blank numeric fields for unavailable values plus explicit reason
columns. Store actual rather than nominal sample counts. `results/attacks.csv`
will be a byte-identical compatibility copy of the canonical Phase 3 CSV, as
required by AGENTS.md. No expected outcome is substituted into an observed cell.
Every classification links to saved evidence; baseline and non-detection rows
must not be given fictitious witness alerts. Preserve invalid/failed attempts.

## 10. Not measured in this plan

- Windows/LAN execution or independently administered hosts; cross-machine clock error.
- True source clock offset, production timeout calibration or attack latency under jitter.
- Event truth, unsigned/pre-observation completeness, or the cause of a reporting gap.
- Witness compromise, source-key security, cryptanalytic attacks or stronger colluding attackers.
- External timestamps, production multiple-witness/quorum guarantees, real-log adapters, dashboard or legal conclusions.
- Production scale, throughput, 10^5-entry runs, or proof-size/verification-time benchmarks.
- Privacy exports/scoring, human approval/triage time, retention simulation or Phase 6 packaging.
- Unconditional latency for undetected/censored runs or generalization beyond these synthetic workloads.

Use the SPEC claim language: “C2SP cosignature attests checkpoint consistency;
source coverage is a separate custom witness statement.” “Identifies which
signed sequences were independently checked and where coverage is unknown.”
“Definite reporting gap; cause may be attack, crash or network failure.”

## 11. Version 2.1 structural NO-ATTACK CONTROL (predeclared)

Pair controls with the structural seeded positions using the same retained
reference bytes, public-key pins and four genuine post-reference control-source
events (sequences 17–20). Start from the healthy reference state, append those
four events and the genuine control heartbeat, then perform the same complete
audit with the same verifier functions and access boundaries. Perform no attacker
action, replay, deletion, renumbering, fork or false-content injection. The target
source remains at sequence 16. These are structural controls using the synthetic
protocol clock, not the deferred live healthy-traffic experiments.

The user selected pairing ALL 330 valid attack runs: 30 controls per design per
attack case, 330 paired controls and 1,320 design observations. Each control uses
the actual valid attack seed (including any replacement), with its own fresh
databases and replayed healthy prefix using that pair's keys. Keys remain private;
no verifier receives an extra reference, source outbox, truth file or attack view.
Exact references and signed events must match byte for byte before scoring.
An invalid control attempt is retained and the same paired inputs are reobserved
under a new attempt ID; it cannot change the seed without breaking exact pairing.
This does not replace any valid attack outcome or change the attack replacement
seed rule. Report counts per case and design; matched designs are not independent
replicates. The 30-to-100 extension was already ruled out by measured attack
runtime; controls remain at 30 per case/design.

| Design | Expected output before any control run | Reason |
|---|---|---|
| N1a | `changed`, inconclusive; ND | Four genuine appended events change the whole-file digest. This benign diagnostic is not an attack detection. N1a remains weak by design. |
| N1b | ND; no failed check | The first retained L bytes and their digest are unchanged. No extra information beyond (digest, L) is supplied. |
| N2 | ND; no failed check | The signed checkpoint extends the retained root; consistency and all inclusion checks pass. |
| H | ND; no failed check or witness alert | Consistency, source signatures, sequence/previous-hash continuity and coverage through control sequence 20 pass; the witness accepts and cosigns. |

Report every control detection or failed check, including an H refusal, and
investigate it as a verifier/harness bug or a wrong expectation. Do not adjust
these expectations after seeing outputs. Preserve invalid control attempts and
their power/clock evidence under the existing validity rules. Save raw control
inputs, sealed decisions, exact attack pairing and results under
`results/phase3/controls/`; summarize counts separately from attacks. Benign N1a
hash changes must be counted explicitly. Structural controls do not estimate a
live false-positive rate. Stop after Stage A; no live harness is authorized yet.

### Subsequent explicit user override: battery operation

After the first control preflight was blocked, the user instructed: “you can run,
dont need for ac power ... no need to run on ac”. For subsequent Stage A attempts
only, `--allow-battery` permits battery power and requires caffeinate's owning
PreventUserIdleSystemSleep assertion; PreventSystemSleep is no longer required
because macOS enables that assertion only on AC. Power state is still recorded.
The lid remains open; all real sleep/wake history, counter, monitoring-availability,
clock-jump and scheduling-pause checks remain required and can invalidate a run.
This expressly supersedes the AC/system-sleep-assertion condition in Section 8
for those attempts, not any attack/control expectation. Previous attempts retain
their original validity decisions; none is retrospectively upgraded. The weaker
sleep-prevention setting and per-attempt override are disclosed in results.

### Stage B execution amendments approved 16 November 2026

The user explicitly permitted battery operation for the remaining work. This
supersedes the earlier Stage-B AC-only instruction, not the sleep/clock validity
checks. Record power and external caffeinate PID before each run. With the
explicit battery option require its active idle-system-sleep assertion; do not
claim the AC-only system-sleep assertion is active on battery. Preserve all
older invalid preflights under their original policies.

The user approved proceeding with AUTOPILOT and then said “continue” after the
concrete acceptance correction in HUMAN_NEEDED.md: apply the heartbeat-based
4/6/8-second latency floor only to T8. For T9 check signed-heartbeat eligibility
and coverage evidence; for T10 check the fixed 6-second stall deadline. Continue
to measure dispatch-to-detected_at latency for every attack. This corrects the
new AUTOPILOT gate, not the original T8/T9/T10 outcomes or attack procedures.
Healthy runs always use the full 60-second observation window, even after alerts.

The three-repetition dry run must pass its evidence review before the full
matrix. Afterward AUTOPILOT authorizes the full matrix without a separate “next”.
The later instruction to prioritize project completion defers Git housekeeping;
it does not waive tests, evidence checks or phase self-review.
