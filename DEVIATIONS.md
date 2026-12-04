# Deviations and corrections

`SPEC.md` is unchanged. The user approved the following adjustments. “Planned”
means the affected later-phase code does not exist yet and is not claimed fixed.

| Area | Reason and approved adjustment | Status |
|---|---|---|
| Deployment | Default to separate Mac processes/data directories/ports; retain unchanged Windows witness deployment. Same-Mac administration is a stated independence limitation. | Phase 1 separate-process run verified; Windows not measured |
| Phase ordering | Phase 1 needs cosigning before the complete services assigned to Phase 2. Implement a minimal separate-process path first. | Phase 1 retained with --phase1; Phase 2 full coverage is now the default |
| Source sketch | In-memory counters/hash reset on restart. Use durable state and registered source deadlines. | Counters/hash and signed outbox persist atomically; force-kill/restart verified. Phase 2 registry deadlines persist and detect never-seen sources |
| Schema/sketch names | Prose uses `source_id`, `prev_event_hash`, `event_time`, `event`; sketches abbreviate these. Use the descriptive prose names, `event_hash` and `signature` in signed messages. | Implemented, Phase 1 |
| Collector sketch | Lacks time-based expiry, durable buffering and conflict handling before the high-water mark advances. Implement each without silently overwriting conflicting sequences. | Implemented and tested, Phase 2 |
| Proof API | Lookup and proof paths alone cannot supply exact signed bytes for independent leaf verification. Extend inclusion responses with signed event bytes. | Implemented, Phase 2: base64 exact event bytes and checkpoint-bound response fields |
| Coverage validation | Recompute event hashes, verify signatures and source/sequence bindings, check chain continuity and heartbeat anchors. Commit coverage only with successful checkpoint acceptance. | Implemented and tested, Phase 2 |
| Lookup classification | Distinguish valid absence or invalid event evidence from communication/response failure. Retry unavailable evidence and retain unknown-cause classification. | Implemented; six failure modes, transient success and repeated unavailability tested; exact rules in docs/DECISIONS.md |
| Timer sketch | A timer over received heartbeats/checkpoints misses never-seen sources and the first checkpoint stall. Initialize deadlines independently. Distinguish elapsed silence from skipped counters at recovery. | Implemented and tested, Phase 2 |
| Merkle sketch | Proof functions need bounds validation and defined empty-tree handling; malformed zero-size proofs must not be accepted without validation. Verify roots and randomized proofs against the approved oracle strategy. | Implemented; exhaustive small proofs and root-only oracle comparisons, results/phase1/merkle.json |
| Checkpoint parsing | Add strict canonical encoding, key/origin binding, duplicate-signature checks and explicit rejection of extensions outside the three-line profile. Preserve log/witness trust separately. | Implemented; external example comparisons and their limitations in docs/C2SP_REFERENCE.md |
| Split view | Detection needs comparison against the single witness-cosigned checkpoint; isolated views alone are insufficient. | Implemented in Phase 3 Stage A; two isolated verifier views, one witness |
| Core scope | N1/N2/H and T1–T13 are mandatory under AGENTS.md despite the smaller Section 12 minimum. TSA, formal report generators and large performance runs remain deferred. | Structural Stage A implemented; live Stage B gated separately |
| Retention | Minimal simulation follows Phase 6, last priority and first cut if necessary. | Planned |

Key provisioning also supplies an independent custodian key, required for the
manifest signatures in Module 9. It uses fresh randomness even when the fixtures
are seeded. Phase 0 expected-answer files are inputs, not measured outcomes.
The source outbox extends the in-memory sketch so a crash between commit and
network delivery retains the exact signed bytes. Delivery remains at least once;
the Phase 2 collector enforces duplicate/replay decisions.

## Phase 2 implementation details

- The user approved storing receipt time minus signed source time as
  `clock_delta_ms`. This contains network delay; true `clock_offset_ms` is NULL
  (not measured). The source-only signed bytes remain the Merkle leaf; collection
  metadata is retained alongside them and is an observation by the log.
- Lookup now also accepts `size` and repeats `size`, `source_id`, `event_seq`,
  `found` and `index` in its response. Inclusion repeats `size` and `index` and
  supplies base64 exact `event_bytes`, `leaf_hash` and `path`. This makes response
  shape and checkpoint binding explicit. Malformed envelopes trigger retries
  and `evidence_unavailable`; valid absence or invalid event evidence produces
  `unlogged_events` only with an eligible signed heartbeat. It is probable
  suppression, not proof of a malicious cause. Unavailability always remains
  unknown cause until further evidence exists.
- `evidence_retry_count=N` means N additional retries after the first request.
  It replaces the unused Phase 0 `evidence_retry_attempts` setting, whose
  attempts/retries wording was ambiguous. Zero configures no retries; it still
  makes the initial attempt. New checkpoint/publication/retry intervals and
  automatic-checkpoint selection are configuration, not hardcoded service paths.
- Record-chain verification requires a retained signed head. Links/sequences
  reveal middle deletion, but a chain by itself cannot reveal suffix deletion.
  The verifier checks genesis through that caller-provided reference; it does
  not trust a replacement public key or head from an untrusted bundle.
- Checkpoint inconsistency is retained with the previous/received notes and
  supplied proof. Its general classification is conservatively unknown cause:
  a failed proof alone does not establish a particular tampering mechanism.
  Later incident analysis can use the saved signed checkpoints as evidence.
- Source delivery uses independent workers with durable queued bytes. The witness
  gets the latest queued heartbeat; older ones are retained as superseded, so
  replayed backlog cannot refresh silence deadlines. An exact already-stored
  receipt may acknowledge delivery without accepting a replay as a new heartbeat.
  Log delivery preserves message order. The Phase 1 checker explicitly retains
  its all-heartbeats delivery schedule in the frozen minimal service mode.
- Phase 1 services remain available under `--phase1`. Phase 2 uses a different
  schema and refuses old minimal databases without deleting/resetting them.
  There is no implicit migration or key rotation. Fresh configured lab directories
  preserve the previous phase's reproducibility and keep its evidence intact.
- Persistent wall-clock receipt times support restart. Clocks must be synchronized;
  clock adjustments can affect timeout behavior. A stall is based on checkpoint
  size progress and signed pending events, including before the first checkpoint.
  Repeated same-size checkpoints cannot extend its progress deadline.

Actual evidence: `results/phase2/live-local/` contains raw signed records,
checkpoint requests/responses, heartbeat receipts, timings and force-kill/restart
snapshots. `results/phase2/sandbox-startup/` preserves the failed sandbox bind;
that failure is not classified as an attack or a successful run. The historical
version 2 design gate is recorded below, followed by the Stage A authorization.

## Phase 3 design — version 2 review checkpoint

The user approved version 1 with explicit revisions, now documented in
`docs/EXPERIMENT_DESIGN.md` version 2. N1 is retained as weak-by-design N1a;
N1b adds only retained byte length to its SHA-256 reference and checks that
prefix. All four designs have preregistered expected outcomes. Seeded structural
positions include boundaries and are reported as design coverage, not a
probability estimate. T11a/T11b remains approved as written.

The user explicitly authorized three independent k=2/3/4 witness evaluation
instances per live run, each with its own key/store and matched inputs. This
revises AGENTS.md's multiple-witness exclusion only for timing evaluation; it
adds no production quorum. T7 still uses one witness. Repetitions remain 30 per
configuration. A Mac-only caffeinate/power/sleep preflight surrounds portable
services; sleep/clock jumps invalidate the whole matched run with evidence.

At that review checkpoint no harness or Phase 3 experiments had started. The
runtime forecast was planning arithmetic, not a measured result. The user has
since approved v2, including the final diff lines, with the two-stage gate below.
The Phase 2 refusal invariant and its passing regression remain unchanged.

## Phase 3 Stage A implementation

- The user approved the complete v2 design and authorized only in-process
  structural experiments now. N1a/N1b/N2/H and T1–T7, T11a/b, T12/T13 are
  implemented. Live T8–T10 and healthy orchestration are absent. Stage B starts
  only after “next”, with three repetitions per live scenario and raw-record
  review before any 30-repetition live run. Expectations in the approved design
  remain unchanged; results are stored separately.
- The v2 requirement to guard the whole matrix includes structural runs. Stage A
  therefore includes a Mac-only structural power/clock guard; the live harness
  and its preflight integration remain deferred. It checks actual caffeinate
  ownership, AC power, assertions during execution, before/after sleep counts
  and relevant raw power history, and host wall/monotonic samples. Missing
  evidence, sleep/wake, clock jumps, or sampling pauses invalidate the attempt.
  Production source/witness code is unchanged and remains portable.
- In-process verifier isolation uses exact file capabilities enforced by a Python
  audit hook, including SQLite opens, pathlib/os.open and symlink resolution.
  Tests exercise real verifier invocations attempting truth/source-key reads.
  This protects trusted Python code from accidental oracle inputs, not hostile
  native code, memory introspection or the shared Mac administrator. No OS
  isolation is claimed. Separate T7 verifier capabilities exclude the other
  branch; the single witness supplies the authenticated comparison for H.
- T11a exercises the production collector/heartbeat backend methods used by HTTP
  routes; this follows the approved in-process execution mode. Baselines append
  the repeated event. T11b rewrites the host store directly to bypass ingress.
  No transport timing or live delivery claim follows from those checks.
- Review found pre-existing untracked structural drafts. Additional tests were
  written before completing the harness. They exposed and fixed missing baseline
  replay injection, a T7 proof based on the wrong witness checkpoint, incomplete
  separate H verifier views, and omitted access traces on witness refusal. These
  were harness bugs found before the matrix, not production bugs or changes to
  expected outcomes. Preserved red/green test evidence accompanies the results.
- N1b adds exactly retained byte length to N1a's digest reference. It receives no
  original snapshot, source state, truth, attack name, expected count or schedule.
  Accepted references are saved after checks; a failed prefix check leaves its
  retained pair unchanged. Seeded keys are not used: private keys are random
  and retained only in ignored runtime directories.
- During the actual structural matrix, AC power was lost after 174 valid attempts.
  T12 repetition 15 completed verification but failed the power guard; two
  replacement preflights also failed. All three attempts remain invalid with
  `ac_power_missing`; their raw data are preserved. Tests then preceded adding
  resume orchestration, which retains every valid outcome, checks sealed hashes,
  freezes experimental logic/expectations, and selects unused replacement seeds
  in the same mod-224 stratum. The original orchestration source and each
  environment revision are retained. This changes continuation mechanics only.
  Exact full-suite monotonic time across interrupted processes is not measured;
  guarded intervals provide a measured lower bound for the runtime-only extension
  gate. Pauses for power/review are not included in active execution time.

## Phase 3 Stage A — v2.1 controls and explicit battery override

- The user added structural no-attack controls and confirmed pairing all 330
  valid attack runs (30 per case per design). Their expected outcomes were
  recorded before implementation and execution: N1a changed/inconclusive;
  N1b/N2/H no detection and no failed check. No attack expectation was changed.
- Controls reuse the paired keys only inside harness setup and replay the
  healthy prefix into fresh databases. This reproduces exact retained references
  and four signed control events; tests compare against the original source
  outbox. Verifiers retain their original capabilities and never read that outbox,
  the paired attack view, truth or source keys. Controls deliberately omit the
  additional attack-specific traffic and all attacker actions. These are logical
  append controls, not live healthy-traffic experiments or latency measurements.
- The first control attempt was blocked before execution by battery power. The
  user then explicitly waived the AC condition for subsequent Stage A runs.
  `--allow-battery` relaxes only AC and the AC-only system-sleep assertion; owning
  caffeinate idle prevention, real sleep/wake monitoring, clock-jump and scheduling
  checks remain required. Previous invalid attempts are never reclassified.
  Tests first demonstrated the absent override, then verified that missing idle
  assertions or monitoring still invalidate a battery run.
- The original v2 and first v2.1 snapshots are preserved. The amendment ledger
  pins exact before/after source hashes for control setup, CSV evidence detail,
  resume validation and the user-authorized power override. Production service
  code and verifier algorithms remain unchanged. Existing design sections 1–10
  are retained verbatim, with the later power override stated separately.
- A control's invalid attempt is retained and retried with the same paired
  inputs under a new attempt ID. Changing its seed would break the user's exact
  pairing requirement. Attack replacements still use unused seeds in the original
  mod-224 stratum; no valid attack or control miss is replaced.

Completion evidence: 330 valid paired attacks and 330 exact paired controls,
1,320 design observations in each cohort. Every attack cell matches its original
expectation; every control is ND with no failed check (N1a changed in all 330).
No verifier bug or wrong expectation was exposed by the controls. Three earlier
attack attempts and the first control preflight remain invalid for missing AC;
none was upgraded after the user override. The resumed 156 attacks and 330
controls passed the retained sleep/clock checks on the relaxed power policy.
Exact raw sample rows and independent public-artifact audits are saved under
`results/phase3/validation/`. The offline finalizer preserves the runner's
preliminary index and seals the complete artifact tree after console streams
and controls finish. All tests pass: 291 passed, one existing dependency warning.
Stage B is unimplemented; no live experiment was run.

## Stage B in progress — autonomous workflow, 16 November 2026

The user now authorizes the remaining phases in AUTOPILOT order with self-review
instead of a “next” gate. Stage B is not complete. Its initial scheduling,
external-caffeinate discovery and separate-process worker adapters exist;
the matched-run orchestrator, real dry run and full matrix do not yet exist.
Tests were written first; their initial missing-module collection failure is
preserved in `results/phase3/live-dryrun/validation/tests-first.txt`.

The direct user instruction on 16 November permits battery operation for this
new work, superseding the local-file AC-only restriction. Actual power evidence
is saved under `results/phase3/live-dryrun/power/` and `results/phase3/power/`.
It is not an AC preflight pass: idle-sleep prevention is active while system-wide
system-sleep prevention is inactive on battery. The current live guard is still
strict; implementing the explicit waiver is unfinished. No sleep/wake or clock
validity condition has been waived, and old invalid attempts remain invalid.

AUTOPILOT adds a blanket heartbeat-threshold latency floor that conflicts with
T9 coverage checks and T10's separate six-second stall timer. Synthetic-clock
production-witness tests demonstrate the conflict with healthy controls. Their
elapsed values are not live measurements. The proposed correction is at the top
of HUMAN_NEEDED.md under Section 2 item 5; no approved expectation or production
protocol has been changed. Work stops for that decision before live execution.

## Stage B live implementation and dry-run investigation

The user approved proceeding after the concrete acceptance correction. The
4/6/8-second latency floor applies to T8 only; T9 checks eligible signed coverage
evidence and T10 its independent six-second stall deadline. The original
experimental attack outcomes and production witness logic remain unchanged.

The new live runner uses separate source, four log, three witness and six verifier
processes. Its evaluation-only log boundary controls drop/freeze attacks; GET
cannot create a frozen checkpoint. Shared signed heartbeat bytes and candidate
notes go through independent destination queues. Each verifier has its own
artifact view, keys/reference pins and file-access trace. Complete healthy
observations always last at least sixty seconds.

The explicit user battery waiver is now implemented as --allow-battery. It accepts
an external caffeinate idle-sleep assertion while recording that AC-only system-
sleep prevention is inactive. Real host sleep history, counters, wall/monotonic
samples and assertion monitoring still apply. Portable production services are
unchanged. Source/candidate schedules, actual sends/receipts and host evidence
remain saved, rather than substituting planned delays for observations.

The first jitter dry run completed its full observation with valid power/clock
monitoring but was incorrectly excluded because checkpoint-delivery workers had
ReadTimeout exceptions. This was a harness classification bug: transport delay
and its resulting warnings are operational observations, not approved invalidity
criteria. The original file is immutable; a hash-bound adjudication includes its
unchanged false alarms and does not replace the run. A regression distinguishes
transport timeouts from actual clock invalidity and failed harness execution.
Saved timings show delayed events and checkpoint handling during the warning
episode; the underlying cause of that transient service delay is not measured.
This does not establish that injected heartbeat jitter alone caused every warning.

Interrupted dry-run continuation retains existing observations and excludes only
actual invalid attempts. Measured active runtime sums completed attempt intervals
plus the resumed invocation; investigation pauses are excluded and not presented
as a continuous whole-session duration. Full-matrix entry is guarded by the
complete three-repetition review and the approved four-hour forecast rule.

## Stage B dry-run gate and full-matrix execution

The dry-run self-check passed; its exact report is `live-dryrun/report-v2/` and
the gate review is `reviews/REVIEW_3B_DRYRUN.md`. The original plotting failure is
retained under report-v1/ and validation/. Wilson boundaries now use the exact
mathematical endpoints at zero/all successes, avoiding negative plot error bars
from floating-point residue. This changes no observed count.

The full matrix uses a fresh `results/phase3/live-full/` directory. Its starting
preflight found AC power and both external caffeinate assertions, so this cohort
starts in strict AC mode. The earlier authorized battery dry-run cohort remains
labeled. The full matrix is not complete until its report, independent audit and
phase gate pass.

Report preparation now distinguishes an actually completed 30-repetition matrix
from a proportional forecast, and independently replays every saved verifier
view. A resume-path review also corrected replacement-seed discovery to include
all Phase 3 cohorts, matching the already approved globally-unused mod-224 rule.
No replacement has yet been needed in the full matrix; this does not change
nominal seeds, existing observations or production services.

Combined results will be written in a fresh versioned directory, preserving the
sealed Stage A `attacks.csv`, `summary.json` and `attacks.md` rather than
overwriting previously saved results. The new index will point to the complete
combined table and retain links to each original cohort.

After 20 valid strict-mode T8 runs, T8-r20-a00 was interrupted by loss of AC.
The original invalid attempt and evidence are preserved. The next real check
found AC restored and the same external caffeinate PID 58352 with both assertions.
The direct user instruction already authorizes battery operation, so continuation
enables that recorded waiver while retaining sleep/clock/assertion checks. No
old attempt is upgraded. Later runs disclose the relaxed power policy even when
the actual power source is AC.

The paused invocation also permits loading a tested correction to the remaining
transport-error path: exhausted source-to-destination delivery retries are logged
as observed failures without aborting the healthy window. The original test
failure and passing regression are in validation/transport-retry-tests*.txt.
This is the same classification rule already applied to checkpoint timeouts;
no thresholds, outcomes or production protocol were changed. The completed first
20 runs did not enter this failure path and retain their original code snapshot.

The old external caffeinate process exited during bursty-r05-a00 after 95 valid
full-matrix runs. This invalid attempt remains saved. A later real preflight
confirmed replacement PID 78157's idle-sleep assertion; continuation uses the
existing battery authorization and a globally unused replacement seed with the
same mod-224 residue. No previously valid observation is replaced.

Under the user's instruction to finish faster and AUTOPILOT's stated cut order,
optional retention Phase 6R will be recorded as skipped. Extra charts and
redundant validation are omitted; mandatory measurement windows, repetitions,
negative controls and final phase gates are retained.

Report preparation corrected the auxiliary episode metric: repeated unresolved
warnings are grouped by detector type/source, recovery closes silence, and an
accepted checkpoint closes coverage/evidence/stall episodes. The old dry-run
report remains saved; per-run false-alarm verdicts, raw record counts and gate
outcomes are unchanged. Heartbeat HTTP replay refusals are now reported
separately with their counters and retry errors, as the design requires.

The new offline absence validator initially required an eligible signed heartbeat's
last sequence to equal the latest received heartbeat state copied into the record.
A prepared omission-case check showed that the latest heartbeat can still be inside
grace, while the witness correctly cites an older eligible heartbeat. Both offline
validators now check the signed claim itself and its bound against the newer state.
The production detector and its outcomes are unchanged; the two-heartbeat
regression and actual passing preparation output are saved in
`results/phase3/live-dryrun/validation/core-preparation-tests-v3.txt`.

Privacy views now include a safe complete-status projection for their frozen
window and select witness observations within that window. This grounds a
no-observed-gap answer without treating an empty list as sufficient evidence.
The projection uses the approved seven columns; proofs, source identities and
free text remain private. A paired before/including-alert regression passes in
`validation/core-window-tests.txt`. Privacy measurements are still pending.

The pre-seal T9 procedure audit found a harness race in five full-matrix attempts:
the first dropped event was signed before filter installation. Exact per-design
sign/dispatch/enable/drop times are saved in `live-full/protocol-review-v1.json`;
`adjudications.json` binds the unchanged original run hashes and excludes them
for the approved procedure violation, independently of their successful detection.
New tests reproduce the defect. The corrected harness will arm a common next
sequence under a target-signing barrier, accept older in-flight events, and
verify the procedure before sealing an attempt. Only affected attempts are
replaced with globally unused mod-224-preserving seeds. A fresh suite version
will preserve the original sealed metadata rather than overwriting it. Production
detectors and expected outcomes are unchanged.

Healthy analysis now uses exactly sixty seconds from each witness's first source
registration. The collector already retained at least the full window for every
instance, but the original reporter also counted the short tail while final
baseline audits completed. Raw tail records are retained and labeled outside the
window; captured duration remains reported separately. This applies the declared
window uniformly and does not select cutoffs by observed outcomes. The original
dry-run reports remain saved; corrected versioned reports will replace their use
in final interpretations. The passing boundary regression is in
`validation/healthy-window-analysis.txt`.

Stage B final collection/audit passed with the corrected `suite-v2.json`: 180
valid matched runs and seven retained invalid attempts. The complete comparison
uses `results/phase3/complete-v2/`; the earlier rendering is retained because it
printed the structural instance label as k=k3. Historical Stage A root CSV/JSON/
Markdown files are not overwritten. `results/attacks-full-v1.csv` is the fresh
combined compatibility copy, and the results index identifies the latest version.
This output-path choice preserves accepted results without changing expectations.

The final sandbox-only pytest invocation was denied a local bind in the service
separation test. Its exact output remains saved. The authorized rerun passed
394 tests with one existing deprecation warning; no test or threshold changed.

Phase 4 measured permission/export checks passed. Its initial stdout label counted
all 22 checks as denial_checks; the saved raw output remains unchanged, and
`results/phase4/review-measurements.json` correctly separates 15 denials, six
authorized controls and one tampered-bundle rejection. The future checker label
is recorded_checks. Module 9 fixture time remains explicitly simulated, while
HTTP/CLI access checks are actual separate-process operations.

On 17 November the user explicitly removed report building from the remaining
scope. Phase 8 report/slides are skipped; core software, measured results,
evidence, setup/viva notes and the Windows verification handoff remain required.
The earlier prepared report writer is not executed.

The Phase 5 recovery reenactment uses a temporary harness-owned caffeinate
wrapper. The former external assertion had ended between completed runs; no
active experiment was reclassified. The new guard records the actual wrapper
PID/assertion and keeps all sleep/clock validity checks and the user's battery
authorization. The wrapper terminates with the checker.

Phase 5 actual scoring and the guarded three-minute recovery drill passed. The
checker originally kept final inclusion proofs privately without saving the
matching final note publicly. The stopped witness database retained the same
size-79 cosigned note; it was exported and all six private proofs reverified
against it. Future checker runs save the note directly. The first reconciliation
file used checkpoint_root for the exact-note digest while labeling that meaning;
the preserved `reconciliation-v2.json` separates note SHA-256 and actual Merkle
root explicitly. These are artifact corrections, not new experiment outcomes.
# Phase 6 core package measurement — 17 November 2026

The package uses the real valid Phase 3 T8 seed 20208000, H3's retained cosigned
checkpoint and only its verified source ranges. It does not manufacture an
example of every incident class: unsupported classes are explicitly listed.
The hash report is the required evidence-package artifact, not the cancelled
formal project report. Part B stays blank and the required preparation footer
is unchanged. Public package verification needs no private database or key.

# Final workflow override — 17 November 2026

The user instructed no further Git work. Phase 6 public verification therefore
ran from a fresh source-only copy, with imports confirmed inside that copy and
all 84 copied source/script file digests compared with the project. Only the
public package and public trust anchor were copied; the existing dependency
environment was reused. This is an isolated source-copy check, not a claim of a
fresh Git checkout or independent dependency installation. Outputs are in
results/phase6/clean-source*.json. Further phase commits/clean-status gates are
waived by the same direct instruction; software checks still apply.

# Phase 8 restored; Phase 6R skipped — 18 November 2026

The latest user instruction restores REPORT_DRAFT.md and SLIDES_OUTLINE.md under
AUTOPILOT Section 4.7 and authorizes their Phase 8 gate/commit before native
Windows checks. This supersedes the 17 November cancellation prospectively;
historical skips and the Phase 6 source-copy limitation remain accurately recorded.
All report measurements are copied or computed from saved results with source
references. Actual Windows output, role names and human approval/triage/closure
judgments remain HUMAN_FILL; none is inferred from automated tests.

**Phase 6R is SKIPPED.** No Module 7 retention simulation was run; no measured
retention duration or Indian storage residency is claimed. The optional extension
was cut under AUTOPILOT Section 4.5 to prioritize the completed core experiments.
It is not required to draft Phase 8 from those experiments.


## Native Windows verification — 3 December 2026

The unchanged production witness ran on native Windows Python 3.12.10 with its
own key/database and reached the Mac log over LAN. The published-note fixture
initially used locale-default decoding: 84 tests passed and one failed. Explicit
UTF-8 fixed it; the native subset then passed 85 tests in 9.90s. The same fixture
fix is integrated into the repository, with a regression that first reproduces
the legacy-encoding failure and then passes. No parser, vector, signature check,
production protocol, experiment expectation or prior result was loosened.

Mac processes launched through the assistant session could ingest locally but
reported No route to host for the Windows endpoint. The user's own Mac Terminal
reached it with HTTP 200 while Windows binding/firewall checks were correct.
Running the same services from that Terminal restored heartbeat/checkpoint
traffic. The precise OS/session restriction was not independently established;
no firewall bypass or packet-loss claim is inferred. The signed initial silence
and resumption and the planned-restart pair are retained. This manual functional
check is not pooled into Phase 3 or presented as an uninterrupted healthy run.

The original return ZIP is preserved; backslash member paths were normalized
into a fresh directory after path/symlink checks. Public log entries and pinned
keys permit offline rechecking. The initial offline audit's unused import name
was wrong; audit.txt/audit-initial.py preserve that validation error. The corrected
audit-v2.txt and verification.json pass; no native observation changed.

All evidence is under results/phase7/windows/20261203-native/. Native acceptance
is closed. True cross-machine clock offset/latency and independent administration
are not measured. The prior no-Git housekeeping instruction remains in force;
this continuation records review/results without a new phase commit.

## GitHub snapshot selection — 4 December 2026

The owner explicitly requested a fresh Git history without a backup. GitHub
publishes the implementation, tests, required small fixtures, final summaries
and selected public verification artifacts. Bulky raw run trees and global
inventories remain local and ignored; the original source/results were not
deleted. docs/DATA_AVAILABILITY.md discloses which historical references require
local-only inputs. No external archive link or full raw-data replay from this
selected snapshot is claimed. This supersedes the prior Git housekeeping waiver.
