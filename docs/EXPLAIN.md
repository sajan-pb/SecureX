# Module explanations and viva notes

The modules below exist. A module's presence does not mean its phase has passed;
STATE.md distinguishes completed measurements from prepared code.

`securetrace.__init__` identifies the package. It does not run services, load keys
or make any integrity claim on import.

`securetrace.config` reads one service's settings from a TOML file and environment
variables. Environment values take precedence. It resolves paths against the
config file rather than assuming a machine-specific directory, rejects invalid
settings, and calculates the heartbeat timeout. It never creates persistent state.
Separate config files give the log and witness different keys, databases and ports.

`securetrace.storage` creates private directories and new files, using exclusive
creation so an existing artifact cannot be overwritten. On the Mac it requests
0700 directories and 0600 files. Windows must use suitable account permissions
and ACLs. File permissions alone do not implement analyst authorization.

`securetrace.keys` generates random Ed25519 keys for every configured source,
the log server, witness and custodian. The public registry lists only public
key paths and initial heartbeat deadlines. Private keys stay in their owner's
directory. A witness-only mode provisions a second machine without creating or
copying source private keys. Existing keys cause an error rather than rotation.

`securetrace.fixtures.__init__` marks the synthetic-input package. It provides no
security or detection functionality by itself.

`securetrace.fixtures.generator` uses a local seeded random generator and fixed
synthetic UTC times to create three cases: healthy quiet activity, network outage
and recovery, and collector omission. The input records, transport schedules,
questions and expected answers reproduce exactly from a seed. Account placement
and marked rows vary. The expected-answer file is separate and cannot be written
inside the input directory. No observations, signatures or aliases are fabricated.

`scripts/generate_keys.py` exposes key provisioning as a plain Python command,
including witness-only provisioning. It reports the location of public material
and reports an error if existing keys would be replaced.

`scripts/generate_fixtures.py` exposes the fixture generator. The caller must
choose a seed, input directory and separate answer-sheet path. It writes no export
and fails if any destination already exists.

`scripts/check_phase0.py` actually creates two independent fixture trees, hashes
their files and private answers, and saves a comparison with seed, configuration,
run count and environment metadata. Its saved result exposes only hashes, not
the answer sheet. It checks reproducibility and makes no attack-detection claim.

`tests/test_config.py` exercises precedence, relative paths, service separation
and invalid values. `tests/test_keys.py` checks independent keys, matching public
keys, safe identifiers and overwrite protection. `tests/test_fixtures.py` checks
repeatability, scenario controls, expected answers, varied marked rows and
answer-sheet separation over multiple seeds. The later checks are described below.

`securetrace.crypto` supplies deterministic JSON bytes, strict canonical base64
and Ed25519 PEM loading. It rejects noncanonical base64 and other key types.
Sorting keys and prohibiting NaN removes ambiguity in the bytes signed and hashed.

`securetrace.database` opens a private SQLite file and always closes its
connection. FULL synchronous transactions commit state with signed messages or
roll back together on failure. This survives process restart, but cannot stop an
administrator from deleting or replacing the source's state file.

`securetrace.merkle` identifies the tree package. `merkle.tree` hashes leaves and
internal nodes with different prefixes, splits at powers of two, and creates
inclusion and consistency paths. It validates indices/sizes and retains historical
roots after append. `merkle.verify` checks those paths without the original tree.
Invalid shapes, hashes and bounds return false. An empty prefix cannot authenticate
the later root; the verifier needs the later signed checkpoint as a trust anchor.

`securetrace.checkpoint` identifies the checkpoint package. `checkpoint.note`
formats and parses the exact three-line checkpoint profile, verifies pinned
Ed25519 log signatures and timestamped witness cosignatures, and validates note
key IDs. It rejects duplicate signatures and noncanonical encoding, supports
unknown signature lines, and requires the intended trusted signer. The external
comparisons and their limits are in `docs/C2SP_REFERENCE.md`; no Go conformance
run is claimed.

`securetrace.sources` identifies the two source streams. `sources.messages`
validates their exact fields, times, hashes and signatures against registry public
keys. Event hashes are recomputed from their signed bodies. A valid signature
establishes content integrity, not truth or complete reporting.

`sources.agent` stores event sequence, heartbeat counter, previous event hash and
the signed message in one SQLite transaction. A heartbeat never consumes an event
sequence. The exact committed bytes stay in an outbox for network retry after a
crash. Events go to the log; heartbeats go directly to the witness and to the log.
Delivery is at least once. The Phase 2 collector enforces duplicate/replay policy.

`securetrace.phase1` identifies the minimal integration layer. `phase1.services`
provides a log that verifies source signatures and appends in arrival order, and
a witness that receives direct heartbeats and cosigns consistent checkpoints.
The witness commits its checkpoint before returning a cosignature. It rejects
rollback after restart. It does not yet check source coverage or emit gap records.

`phase1.processes` starts the real scripts with explicit configs and the current
Python interpreter. It limits readiness/response waits and cleans up only its
own child processes. The source command helper allows a test to force-kill the
actual agent rather than merely recreate an object.

`phase1.verify_bundle` checks saved Phase 1 files against explicit caller-pinned
public keys. It verifies the exact leaf bytes, source counter/hash chain and
checkpoint consistency/signatures, and rejects edited data. It does not infer
trust from keys supplied by an untrusted bundle and makes no coverage claim.

`scripts/start_log.py` and `scripts/start_witness.py` load portable settings and
start their own uvicorn service with separate keys/databases. The witness start
script is unchanged for Windows; native functionality and restart now verify
(`results/phase7/windows/20261203-native/verification.json`).

`scripts/source_agent.py` accepts JSON-line event/heartbeat commands, prints only
committed messages and optionally delivers the outbox. Its quiet-source loop
emits heartbeats at the configured interval without creating events. A bounded
heartbeat count supports reproducible checks; normal operation can run until stopped.

`scripts/check_phase1.py` starts separate log/witness processes with fresh private
state, signs actual synthetic records and records the resulting artifacts. It
force-kills/restarts the source and restarts both services, then checks their
retained state. The healthy check is not a detection-latency or coverage experiment.
`scripts/verify_phase1.py` exposes offline artifact verification using explicit
public-key paths, so the captured outputs can be checked without running services.

`tests.__init__` allows the saved validation suites to run as Python modules.
`tests/test_merkle.py` compares roots only with pymerkle, checks every small
inclusion index and consistency pair, and corrupts proofs. Its module command
saves actual counts. `tests/test_checkpoint.py` checks the external examples,
fresh local round trips and malformed/tampered messages; its module command saves
the exact comparisons and unmeasured interoperability limits.

`tests/test_sources.py` tests both counters, outbox persistence, modified source
messages, a quiet heartbeat loop and actual force-kill/restart continuity.
`tests/test_phase1_services.py` checks persistent checkpoints, signatures, invalid
requests and rollback rejection. `tests/test_phase1_bundle.py` checks the saved
healthy output and demonstrates that edited bytes and changed serialization fail.
Phase 2 collector/coverage tests are described below. Attack experiments and
export access tests are described in the completed privacy sections below.


`securetrace.registry` reads only public keys and per-source initial deadlines.
It validates source names/deadlines. Services retain registration time in SQLite,
so restarting does not give a never-seen source a fresh deadline.

`securetrace.records` signs canonical observation bodies with a sequence and
previous hash. Its verifier walks every signature/link from genesis to a retained
signed head. Editing or deleting a middle record breaks the walk; truncating the
end needs that independently retained head to be detectable.

`securetrace.collector` identifies the collection package. `collector.store`
verifies source bytes, persists high-water marks and buffers, rejects conflicts,
and expires missing ranges by age or sequence window. It retains signed gap and
rejection records in the tree. A gap gives a new anchor with unknown continuity
across the missing range. Collection time and the labeled receipt/source delta
are observations; true clock offset is not measured. Its checkpoint-bound lookup
and proofs return exact signed entry bytes for independent verification.

`securetrace.log_server` identifies the HTTP service package. `log_server.app`
exposes ingestion and evidence APIs. Its background expiry/checkpoint task and
its HTTP publication task are independent. Network requests hold no collector
write transaction, so an unavailable witness leaves ingestion available and a
retained delivery error for retry.

`securetrace.witness` identifies the independent service package. `witness.evidence`
validates checkpoint-bound response envelopes and retries communication/errors/
malformed responses. Exhaustion is unavailable evidence, never automatic
suppression. Valid absence or invalid entry evidence is assessed separately.

`witness.store` persists registrations, direct heartbeat counters/receive times,
silence and stall state, records, accepted checkpoints and verified coverage.
Its independent tick detects even never-seen sources and stalls before the first
checkpoint when events are pending. Recovery says whether heartbeat counters
were skipped or only time elapsed. It checks every reported event and eligible
heartbeat anchor outside write locks, then commits all coverage/evidence with the
checkpoint atomically. A refusal saves its signed observation without partial
progress. The C2SP cosignature remains a consistency attestation; coverage is the
custom witness verification/observation layer.

`witness.app` serves direct heartbeats, checkpoint submission and observation/
coverage retrieval. A separate timer job never fetches evidence, so slow log
requests do not stop silence/stall checks. Invalid heartbeats and strict-counter
replays are refused without extending receipt deadlines.

`sources.delivery` runs independent durable log/witness workers. Event creation
never waits on HTTP. The log receives queued messages in order; the witness
receives the latest queued signed heartbeat, with older ones kept as superseded.
Exact already-stored heartbeat acknowledgments can complete delivery without
becoming fresh receipts. Finite runs may leave queued bytes for restart.

`scripts/check_phase2.py` runs actual separate services and periodic source
processes, injects explicit log-side faults, verifies cosigned checkpoints and
records all six raw observation types, request/response exchanges, timings and
kill/restart evidence. It is one demonstration, not a statistical comparison.
`scripts/verify_records.py` exposes chain verification with an explicit pinned
public key, authority and independently retained signed head.

`tests/phase2_support.py` supplies deterministic clocks and hostile evidence
responses, not measured experiment results. `tests/test_collector.py` checks
conflicts, restart persistence, gaps, hashes and collection metadata.
`tests/test_witness.py` covers all observation reasons, every evidence check,
retries, recovery, full-range atomic coverage and record mutations/deletions.
Its refusal regression starts with accepted progress for two sources and proves
that unlogged, unavailable and inconsistent candidates preserve all progress,
then a healthy retry rechecks every still-pending sequence for both sources.
`tests/witness_process.py` hosts the production witness store in a killable
subprocess with local proof transport; `tests/test_phase2_restart_delivery.py`
force-kills it and verifies retained state and delivery isolation. `tests/test_phase2_integration.py`
covers grace, progress/stall timing, independent timers during blocked
fetches, complete publication and verification of the saved live evidence.

## Structural experiment modules (Phase 3 Stage A)

`experiments.seeds` implements the approved seed formulas and actual target/range/
swap/truncation mappings. Replacement seeds preserve mod 224 so invalid retries
keep the same attack positions. `experiments.access` enforces file capabilities
with Python audit hooks while trusted verifiers execute; truth and private source
keys are denied. This is an in-process safeguard, not operating-system isolation.

`experiments.verifiers` checks each design using only its retained reference and
permitted current observations. N1a reports an inconclusive changed whole-file hash.
N1b authenticates its retained byte prefix. N2 checks log signatures, consistency
and inclusion without source liveness or another verifier's view. H also verifies
its witness cosignature and signed record chain, including authenticated T7 fork
comparison. Expected results are absent from these verifier functions.

`experiments.structural` creates fresh random keys, production stores and source
agents under a deterministic protocol clock. It applies the approved log mutations,
including a normal replay and a host bypass, and saves exact evidence. Each T7
verifier gets separate file capabilities. T12/T13 exercise successful verification
of observed records while unsigned omission or false content remains in truth only.
Verifier outputs are sealed before scoring. `experiments.power` checks caffeinate,
AC power, sleep history/counters and real host clocks for structural attempts only;
production services remain portable, and no live scenario scheduling is implemented.

`experiments.matrix` runs the structural matrix serially, preserves invalid attempts,
applies the runtime-only extension rule, and records provenance and file hashes.
`experiments.report` compares sealed observations against the frozen design, flags
every mismatch, and plots counts read from the saved CSV. These repetitions cover
varied positions; they do not estimate a probability of detecting arbitrary attacks.
`scripts/run_structural.py` is the Stage A entry point. The next live stage is gated
by the approved design; the completed dry run and full matrix are indexed in
results/README.md. No additional live repetitions are needed.

`experiments.controls` reproduces a paired experiment's healthy prefix with the
same private keys in fresh runtime databases, so the retained references and four
new signed control events match exactly. Only harness setup can read those keys
or the original source outbox. It invokes the existing verifier functions with
their existing file capabilities and records any detection or failed check.
`experiments.control_matrix` runs one such no-attack control per valid attack run,
preserves invalid attempts, and resumes only missing controls. Its entry point is
`scripts/run_structural_controls.py`. These synthetic-clock controls test benign
append behavior; they do not measure the live healthy-traffic false-alarm rate.
The user later allowed battery operation explicitly: the evaluation guard still
requires caffeinate's idle-sleep assertion and all sleep/wake and clock checks.
This changes no production service or attack/control expectation.

`scripts/finalize_stage_a.py` reads saved results only. It requires all 330
attack/control pairs, checks exact reference/event matching and baseline evidence
boundaries, copies 16 complete raw CSV sample rows, and invokes the offline
signature/proof/coverage auditor. It preserves the preliminary index and writes
the final artifact manifest after runs finish; it cannot launch an experiment.

## Answers to every question in SPEC Section 17

**Why preserve two views?** The original supports verification and justified
identity questions. The minimized view supports routine triage with a measured
disclosure cost. The saved Phase 5 scoring gives 12/12 routine answers in both
views, with restricted identity answers 3/3 and minimized identity answers 0/3
before approval (results/phase5/scoring/scoring.json).

**What does the analyst's manifest establish?** It establishes that the
custodian signed this exact export version. The analyst trusts the custodian's
policy application. Reproducing the transformation needs the original and saved
case mapping; an original inclusion proof does not verify changed export bytes.

**How would you choose a default?** Compare the same questions and incident window
for both views. Prefer fewer direct identifiers if the routine answers needed for
the case survive. Name the smallest additional field or approved escalation if
an essential answer is lost. The measured three-case exercise supports the
minimized default: all routine answers survive while planted direct identifiers
are absent from the whole analyst bundle. All three email questions require
justified identity escalation. This result concerns the selected synthetic tasks,
not every investigation (results/phase5/scoring/scoring.json).

**Trillian/Rekor already exist — what's new?** Merkle logs, checkpoint signing and
witness cosigning are prior art. The project evaluates direct source heartbeats
and separate signed source-coverage records against two baselines. A cosignature
attests checkpoint consistency; it does not itself attest source coverage.

**Why not just a SIEM source-silent alert?** A monitor on the compromised log host
can be changed with that host. A separately controlled witness holds its own keys,
receipt state and signed record chain. Separate processes on the same Mac do not
remove the shared-administrator limitation.

**What if the attacker deletes before your agent reads?** This is outside the
collection boundary. T12 demonstrated non-detection in 30 structural runs per
design. T13 likewise demonstrated that a compromised source can sign false
content without failing integrity checks in all 30 runs per design.

**Does a missing heartbeat prove an attack?** No. It establishes a definite
reporting gap; attack, crash and network failure are possible causes. Persistent
unavailable evidence remains unknown cause unless further evidence exists.

**Is the output admissible?** The planned output is a Section 63 evidence-certificate
preparation and integrity-verification package. It includes the exported file's
SHA-256 hash and supplementary verification evidence. Part B stays blank for an
expert and the court decides. Phase 0 produces no such package.

**Why does N1b match N2 on T1–T6?** Both keep an authentic commitment to the
retained prefix outside the attacked host. N1b re-hashes its retained byte length;
N2 checks that the current signed Merkle root consistently extends the old root.
The mutations in these cases change that committed prefix. Merkle proofs reduce
the material needed for third-party verification; they do not give extra
detection of these same prefix changes. N1a lacks the retained length and is
deliberately inconclusive when the whole file grows.

**Couldn't N2 alert on a stale checkpoint?** A separate freshness policy could
raise an operational warning. That would add a timeout/traffic expectation to
this baseline, which only checks its retained signed commitment and current
proofs. A quiet log can legitimately keep the same size. Source silence and a
claim that signed events are pending require additional source/liveness evidence;
the approved N2 is not silently given that evidence.

**Why is a failed lookup not counted as suppression?** An unreachable server,
timeout, error or malformed reply cannot show what the checkpoint contains. The
witness retries and records evidence_unavailable as unknown cause. A valid
checkpoint-bound absence or bad returned event, together with an eligible
source-signed sequence claim, can support unlogged_events. Even that observation
does not determine whether delay, failure or deliberate suppression caused it.

**Why is the witness on a separate machine?** Its key, database, direct receipt
history and records must survive the attacker's full access to the log host.
Same-Mac processes test the protocol but share an administrator and resources;
they do not establish that operational separation. Native Windows/LAN execution
must be recorded separately, using its own witness key and storage.

**What does the C2SP comparison actually prove?** The signed-note parser and
verifier accept the published signed-note example, and local sign/verify round
trips exercise the checkpoint profile. Cosignature message serialization and
timestamp-envelope checks are compared to published examples/reference source.
This checks particular formats and examples. It is not a full interoperability
test: the independent Go implementation was not executed. Exact inputs and
limits are recorded in docs/C2SP_REFERENCE.md and results/phase1/.

## Stage B live experiments

`experiments/live.py` supplies deterministic heartbeat delay schedules and an
independent delivery queue per destination/channel. It also expresses the shared
stop rule: healthy observations last the full sixty seconds, while attack early
completion needs all three witness decisions and completed baseline audits. It
can combine clock/power errors into one matched-run invalidation. The separate
runner launches the experiment; these scheduling unit tests are not live latency
evidence.

`experiments/live_power.py` identifies an external caffeinate process holding
both named assertions and reuses the existing power/clock evidence capture. It
keeps Mac-specific evaluation checks outside the portable witness. Strict mode
requires AC. The explicitly authorized battery mode requires external idle-sleep
prevention and records the waiver; it retains sleep/wake, clock-jump and monitoring
checks. A listed AC-only assertion is not proof that macOS system-sleep prevention
is active on battery.

`experiments/live_worker.py` is an evaluation-only log/verifier process entry
point. Plain baselines store JSONL; Merkle variants reuse the production collector.
Its attacker controls can drop newly arriving target events or freeze publication
without allowing GET to create another checkpoint. Verifiers accept only their
own artifact shape and enforce file capabilities against accidental truth or
witness-data leakage into baselines. This is trusted-code isolation, not a native
OS sandbox. Real experiment results come from saved matched-run artifacts, not
these adapters' unit tests.

`experiments/live_runner.py` runs the real matched experiment: source signing in
two child processes, four separate logs, three witness instances and six isolated
verifiers. Every instance has its own key, database and port. The harness knows
which fault to inject, while verifiers see only allowed evidence. It preserves
schedules, actual sends/receipts, checkpoints, signed records, process logs and
power/clock observations. Source shutdown and publication freeze are real process
or service actions. It does not establish independent administrators or production
latency; all processes share one Mac. Host monitoring can invalidate a run, but a
transport timeout in a completed healthy observation remains part of operational
false-alarm measurement.

`experiments/live_report.py` reads completed artifacts to produce per-run tables,
Wilson rate intervals and seeded bootstrap intervals for median latency given
detection. It counts censored runs separately and lists every healthy record.
The acceptance gate uses the original expected outcomes, not thresholds fitted to
the results. It derives the full-matrix forecast from measured active run durations;
that forecast is not a measured full-matrix duration.
It also separates raw record counts, detector episodes and heartbeat replay
refusals. A recovery record belongs to its existing silence episode; repeated
coverage refusals remain one episode until checkpoint acceptance. These episode
groups describe detector state and do not identify a common physical cause.

`experiments/live_audit.py` reads stopped witness databases to export only public
coverage evidence, then checks source signatures, sequence/hash continuity,
Merkle inclusion and record chains using pinned public keys. It also checks
identical delivered heartbeat/candidate bytes, scheduled deadlines and the T9
fault boundary. Each saved verifier input is replayed through its file capability
and must reproduce the saved conclusion. This replay needs no truth file. The
audit does not infer the cause of a service delay from a signed warning.
For absence records it independently verifies the source heartbeat and binds the
sequence, source and log response to the signed checkpoint. It records candidate
publication and event-delivery times for investigation; the log's absence reply
is not a cryptographic non-inclusion proof.

`experiments/live_faults.py` coordinates T9 filter installation with the next
target event's signing. A common first affected sequence leaves older in-flight
events deliverable, and the barrier waits for all four filters before releasing
the next signing operation. Its offline procedure check authenticates the first
dropped bytes and checks their timing independently of every detection outcome.
It adds no capability or evidence to a baseline verifier.

`experiments/phase3_summary.py` combines sealed structural and live tables in a
fresh output directory. It keeps each witness threshold separate, retains misses
and invalid-attempt references, and distinguishes matching expected non-detection
from detection. Structural results remain position checks rather than probability
estimates. The combined table never rewrites either original cohort or fits its
expectations to observations.

## Privacy preparation

`privacy/__init__.py` and `evidence/__init__.py` identify their packages. They
perform no filesystem or network operation and confer no permission on import.

`privacy/original.py` verifies source signatures and sequence/hash chains, binds
included original bytes to the log checkpoint, verifies the retained witness
checkpoint and record chain, and checks the extension between checkpoints. A
source-only event requires authenticated absence evidence rather than a claimed
inclusion. This verifies the preserved evidence; it cannot establish event truth
or a missing event's cause.

`privacy/bundle.py` verifies the original first, then creates fresh case-local
account and service aliases. It builds minimized rows from seven allowed fields
and projects only safe witness statuses and fixed investigation questions. It
keeps the alias map, precise source data and proofs in private custodian files.
Aliases and rounded activity times still permit linkage within a case. Both
views select observations from the same frozen window. An explicit complete
status projection supports a no-observed-gap answer; an empty list alone is
insufficient evidence. That status does not establish that all activity occurred
or that a gap had a particular cause.
The custodian can reproduce the exact minimized bytes with the saved private
mapping; an absent mapping entry is refused rather than replaced with a new alias.

`privacy/manifest.py` checks the exact minimized bytes and question-sheet digest
against a custodian signature and an independently pinned public key. The
manifest binds the case, policy and checkpoint reference. The analyst still
trusts the custodian to transform the original correctly; original inclusion
proofs do not apply to redacted bytes.

`privacy/server.py` authorizes every request using a bearer credential's role
and assigned cases. The server, rather than a CLI flag, decides access to raw
files, alias maps and another case. Custodian decisions release only a requested
email and produce signed, chained disclosure or refusal records. The private
server must run under the custodian OS account; role tokens do not protect files
from someone who already controls that account.

`privacy/scan.py` counts known planted identifier values and occurrences across
every file in an analyst-visible bundle, including decoded event_bytes proof
attachments. It reports counts without publishing the planted values. This is
a controlled-fixture test and does not identify every possible indirect identifier.

`privacy/cases.py` executes the frozen quiet, outage/recovery and omission
schedules through production source, collector and witness code with a simulated
clock and in-process HTTP transport. It preserves genuine signatures, proofs and
observations. Its simulated timestamps are not measured wall-clock latency;
the separate live experiments supply timing measurements.

`scripts/start_case_server.py` loads paths and private credentials from an explicit
config. `scripts/case_client.py` downloads only a server-authorized view and
verifies minimized bytes before writing a fresh local bundle.
`scripts/verify_minimized.py` performs the same manifest check on another machine
using a separately pinned custodian public key. These scripts do not grant the
analyst permission to read the custodian filesystem.

`privacy/scoring.py` answers the five frozen questions from one supplied view.
Its answer-generating process can read only that view, not the answer sheet or
alias map. It selects marked events by their explicit sequence numbers and cites
event or witness references. A separate checker compares those answers with the
private expected answers; identity escalation is counted separately from an
identified email.

`scripts/check_phase4.py` prepares the three signed fixture cases and measures
real HTTP/CLI permission checks, manifest verification and identifier exposure.
`scripts/check_scoring.py` launches separate view-only answering processes and
publishes correctness counts while retaining restricted answers privately. Its
approval/refusal paths are scripted demonstrations; actual human names, judgment
and approval minutes are marked HUMAN_FILL.

`scripts/check_recovery.py` reenacts the frozen outage using real source, log and
witness processes. It records receipt/detection/restoration times, verifies the
recovered checkpoint and accounts for each signed event. It reuses a completed
real quiet run as the negative control. The missing interval remains an interval
of unknown coverage; later recovery cannot establish unobserved activity.

`evidence/timeline.py` orders source assertions and signed witness observations.
It preserves the four incident classes and keeps unavailable evidence or an
uncorroborated checkpoint failure under unknown cause. It never infers confirmed
tampering automatically, and lists classes for which a selected package has no
supporting evidence.
An optional history comparison can independently recompute the complete current
tree and compare its retained prefix with the earlier authenticated root. Only
that verified contradiction enters confirmed tampering; honest append-only growth
is its negative control.

`evidence/package.py` hashes the exact export, verifies its original evidence and
creates a custodian-signed hash report covering every supplementary file. The
verifier repeats the signature, proof, record-chain and timeline checks from
public artifacts using an externally pinned custodian key. Part B remains blank
and the preparation footer remains explicit. This establishes integrity of the
selected package, not event truth or a legal outcome.

`scripts/build_evidence.py` reads a stopped log database to reconstruct inclusion
proofs at a witness-retained root and selects only independently verified source
ranges. Its Phase 3 example payloads have no Module 9 direct identifiers.
`scripts/verify_package.py` rechecks the resulting package from a checkout and
does not need the private databases or keys.

`scripts/identity_request.py` submits a case-specific request or a custodian
decision through the authenticated server. Its flags do not grant authority;
the role/case check remains on the server. Approved output is a targeted identity
release and belongs in controlled storage.

`scripts/index_results.py` lists each saved public artifact with its size, digest
and role in a fresh versioned index. It does not modify measurements. The index
and its descriptor are excluded from their own hashes to avoid circularity.

`scripts/write_report.py` reads completed measurement files and copies their
tables, counts and evidence references into a draft and slide outline. It refuses
missing or failed measurement gates. Human decisions, names, timings and native
Windows execution were pending in the original November draft; the December
native amendment now cites actual Windows evidence. Human fields remain pending;
the writer cannot turn a planned demonstration into a measured result.
The user restored Phase 8 on 18 November. The writer now includes all measured
comparison/latency/false-alarm tables, paired controls and positions, policy/risk,
recovery and source references. A SHA-256 source manifest binds its input files
and generated documents. It creates fresh outputs only and does not rerun an
experiment. HUMAN_FILL markers preserve missing human evidence; the native
Windows acceptance amendment is separately backed by returned actual outputs.

The saved results/phase5/recompute.py and results/phase6/recompute.py recalculate
selected counts directly from the original public artifacts. They check table
transcription and byte digests; they do not create new experimental observations.
Phase 6 also verifies the public package from an isolated source-only copy and
confirms that imports use that copy. Its dependency environment is reused, so it
does not claim an independent installation or native Windows execution.

The saved results/phase7/build_handoff.py archives only an explicit public
allowlist and records each member digest. It excludes private runtime and the
separately transferred custodian trust anchor. The extracted portable test subset
runs on Mac to check archive completeness; it cannot establish Windows behaviour.
results/phase7/recompute.py independently recalculates the handoff bundle digest,
public PEM fingerprint and saved compatibility test count. Neither script invents
new experimental observations.

The Phase 8 results scripts check report preparation without changing experiments.
results/phase8/audit_report.py rehashes report inputs/outputs, compares every
copied table with its saved source, checks local links, slide count and explicit
limitations/HUMAN_FILL fields. results/phase8/recompute.py calculates selected
latency and healthy-record counts directly from the accepted suite's raw witness
records and checks routine correctness from saved grades. They verify
transcription and traceability; they do not establish general attack detection,
event truth, legal conclusions or missing Windows evidence.

## Native Windows evidence and encoding correction

The published-note fixture now requests UTF-8 explicitly so a Windows locale
cannot corrupt its signature-line character. A regression simulates a legacy
default without changing the real OS locale: the old read fails, the explicit
read preserves the published signature. No parser or signed vector was changed.
The native portable suite passes, separately from the full Mac suite.

`results/phase7/windows/20261203-native/audit.py` reads returned PowerShell text
with its BOM encoding, checks exit codes and correction hashes, then verifies
pinned signatures, exact historical roots, inclusion/consistency and record
chains from public artifacts. It confirms retained coverage and source state
after restart. It does not measure cross-machine clock error, establish separate
administrators, or infer an attack from setup/restart silence. Use a fresh output
path; the original ZIP, first failures and accepted audit stay preserved.
