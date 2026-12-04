# SecureTrace: Verifiable Incident Logs with Limited Disclosure of Personal Data

Course project draft — NPTEL Cyber Security and Privacy.
HUMAN_FILL: student name and submission details.
HUMAN_FILL: service owner, incident lead and evidence custodian names.
Native Windows verification completed 3 December 2026; see the saved evidence below.
HUMAN_FILL: human approval times and incident judgments.
These pending fields do not prevent drafting from completed Mac measurements.

## Abstract

SecureTrace combines source-signed event/heartbeat streams, an append-only Merkle
log and independent witness observations. The saved structural comparison has
330 valid matched attack runs ([results/phase3/validation/stage-a-checks.json](results/phase3/validation/stage-a-checks.json));
the full live matrix has 180 ([results/phase3/complete-v2/summary.json](results/phase3/complete-v2/summary.json)).
The four-design expected/observed table and all exceptions are reproduced below
from `results/phase3/complete-v2`. The paired privacy evaluation answered
12/12 routine questions from the restricted
view and 12/12 from the minimized view;
identity answers before approval were 3/3
and 0/3. These counts come from
`results/phase5/scoring/scoring.json`. The findings are limited to the chosen synthetic
tasks, attacker model and measured lab environment.

## Problem and course mapping

An incident analyst needs to recognize lost reporting coverage and changes to
retained logs without receiving unrelated users' identities. The project tests
these two questions separately: integrity/coverage from source signing onward,
and how much identity the fixed triage tasks need.

| Week | What the student can show |
|---|---|
| 1–2 · Security foundations | Confidentiality through restricted export, integrity through verified checkpoints, and loss of monitoring availability during an outage. Explain who acts on a warning in the campus case. |
| 3 · GRC | Name the service owner, incident lead and evidence custodian. Map each control to an owner and a test result. |
| 4 · Incident response and contingency | Run the reporting-gap and recovery drill in Module 10. Record how the team handles a monitoring outage. A full business continuity or disaster recovery plan is outside the case. |
| 5 · Policy | Demonstrate one enterprise policy statement, one incident-logging policy and one system rule with a denied access test. |
| 6 · Risk management | Use the three-row risk register in Module 10. Change a residual-risk rating only when a test supports it. |
| 7–8 · Defense and security technologies | Compare a signed log alone with the witnessed log. Demonstrate log verification and enforce different export permissions. |
| 9 · Privacy foundations and measurement | Count direct identifiers per export and show what remains linkable inside one case. |
| 10 · Privacy and data breaches | Explain what disclosing each export would reveal about fictional users. Distinguish a monitoring gap from evidence that personal data was disclosed. |
| 11 · European and Indian data protection | Connect an export rule and its test to GDPR and DPDP, using Module 10. Discuss the remaining exposure in the restricted store. |
| 12 · Privacy economics and strategy | Choose a routine export policy using measured information exposure, routine questions answered, and the staff work required for escalation. The experiment evaluates an operational trade-off. Monetary privacy valuation and Aadhaar are outside scope. |

## Design and attacker model

The attacker has full write access to the log host, its files/database and log
key. Source keys, witness state/key and verifier references are outside that
access. N1a retains only a whole-file digest and is weak by design; changes during
growth are inconclusive. N1b additionally retains the old byte length and hashes
that prefix. N2 retains a signed checkpoint and verifies consistency and included
bytes. H adds direct signed heartbeats, independent timers, complete eligible
source-sequence coverage checks, checkpoint cosigning and signed record chains.

The collection boundary begins when the trusted agent signs. Deletion before
observation and false content signed by a compromised source remain undetected.
A C2SP cosignature attests checkpoint consistency; source coverage is a separate
custom witness statement. A reporting gap establishes lost visibility, not its cause.

## Experiments

The approved design was written before execution in docs/EXPERIMENT_DESIGN.md.
Structural attacks ran in-process across seed-varied positions, with paired
no-attack controls. The saved comparison contains 330 valid matched
structural runs, paired with 330 no-attack controls
([results/phase3/validation/stage-a-checks.json](results/phase3/validation/stage-a-checks.json) and [results/phase3/controls/controls.csv](results/phase3/controls/controls.csv)).
Structural repetitions demonstrate behavior across varied attack positions;
they are not a probability estimate. T11a prevention, T11b bypass and T12/T13
boundary behavior remain separate. Exact procedures, seed formulas and expected
outcomes were fixed in [docs/EXPERIMENT_DESIGN.md](docs/EXPERIMENT_DESIGN.md) before those runs.

The full live matrix contains 180 valid matched runs: {"T10": 30, "T8": 30, "T9": 30, "bursty": 30, "jitter": 30, "quiet": 30}
([results/phase3/complete-v2/summary.json](results/phase3/complete-v2/summary.json), actual configurations in
[results/phase3/complete-v2/configs.json](results/phase3/complete-v2/configs.json), seeds in [results/phase3/complete-v2/seeds.csv](results/phase3/complete-v2/seeds.csv)).
Sources, four logs, three independent witness instances and six verifiers ran as
separate processes over real HTTP/SQLite. The witnesses used independent keys,
databases, ports and chains with k=2/3/4 missed heartbeats. They were evaluation
instances, not a quorum; T7 used a single witness. Baselines retained only their
own references and never received witness observations or the harness truth file.

Heartbeats were emitted every 2 seconds. Constant delay was 2 seconds; jitter was
2 seconds plus U[-2,2] per heartbeat. Healthy profiles were bursty, quiet and jitter,
with full 60-second observations. Attack early stopping required all witness
decisions and completed baseline audits. Failed/invalid attempts remain saved;
valid misses or false alarms were not replaced. The user's battery waiver is
recorded per run. Sleep/assertion/clock monitoring remained required.

Latency is attack dispatch wall time to the first qualifying signed witness
detected_at. Wall/monotonic clock checks validate the measurement. T8's receipt
timer depends on k; T9 coverage eligibility and T10's fixed stall timer do not.
Wilson intervals use actual live denominators. Conditional median latency uses
10,000-resample percentile bootstrap intervals with the preregistered seeds and
separate censored counts. Matched thresholds are not pooled as independent runs.
All numerical timing/statistical settings above are recorded in
[docs/EXPERIMENT_DESIGN.md](docs/EXPERIMENT_DESIGN.md), [results/phase3/complete-v2/configs.json](results/phase3/complete-v2/configs.json) and
[results/phase3/complete-v2/summary.json](results/phase3/complete-v2/summary.json). The seed, configuration and actual count are
retained with each run; source keys are random, not seed-derived.


Detection requires a sealed verifier conclusion citing specific checked bytes,
roots/proofs, authenticated conflicting notes or a qualifying signed witness
record. Harness truth alone is not evidence for a verifier. A missed detection
means no supported detection by the observation deadline; expected baseline
blind spots remain ND. False alarm means any coverage/security record in a
healthy observation; recovery records belong to their existing episode. These
definitions and clock rules were predeclared in [docs/EXPERIMENT_DESIGN.md](docs/EXPERIMENT_DESIGN.md)
and are recorded with actual outputs in [results/phase3/complete-v2/attacks.csv](results/phase3/complete-v2/attacks.csv),
[results/phase3/complete-v2/latencies.csv](results/phase3/complete-v2/latencies.csv) and [results/phase3/complete-v2/false_positives.csv](results/phase3/complete-v2/false_positives.csv).
The structural audit supplies no process latency. The live matched experiment
measures real local HTTP/process scheduling but does not establish independent
administrators, LAN reliability or production timing.

## Integrity and reporting results

Source: `results/phase3/complete-v2/attacks.csv` and `results/phase3/complete-v2/summary.json`.
D means supported detection; ND no supported detection; P ingress prevention.
Agreement with an expected ND is not counted as detection.

| Attack | N1a | N1b | N2 | H |
|---|---|---|---|---|
| T1 | ND → ND 30/30; pass 30/30 | D → D 30/30; pass 30/30 | D → D 30/30; pass 30/30 | k=3: D → D 30/30; pass 30/30 |
| T2 | ND → ND 30/30; pass 30/30 | D → D 30/30; pass 30/30 | D → D 30/30; pass 30/30 | k=3: D → D 30/30; pass 30/30 |
| T3 | ND → ND 30/30; pass 30/30 | D → D 30/30; pass 30/30 | D → D 30/30; pass 30/30 | k=3: D → D 30/30; pass 30/30 |
| T4 | ND → ND 30/30; pass 30/30 | D → D 30/30; pass 30/30 | D → D 30/30; pass 30/30 | k=3: D → D 30/30; pass 30/30 |
| T5 | ND → ND 30/30; pass 30/30 | D → D 30/30; pass 30/30 | D → D 30/30; pass 30/30 | k=3: D → D 30/30; pass 30/30 |
| T6 | ND → ND 30/30; pass 30/30 | D → D 30/30; pass 30/30 | D → D 30/30; pass 30/30 | k=3: D → D 30/30; pass 30/30 |
| T7 | ND → ND 30/30; pass 30/30 | ND → ND 30/30; pass 30/30 | ND → ND 30/30; pass 30/30 | k=3: D → D 30/30; pass 30/30 |
| T8 | ND → ND 30/30; pass 30/30 | ND → ND 30/30; pass 30/30 | ND → ND 30/30; pass 30/30 | k=2: D → D 30/30; pass 30/30; k=3: D → D 30/30; pass 30/30; k=4: D → D 30/30; pass 30/30 |
| T9 | ND → ND 30/30; pass 30/30 | ND → ND 30/30; pass 30/30 | ND → ND 30/30; pass 30/30 | k=2: D → D 30/30; pass 30/30; k=3: D → D 30/30; pass 30/30; k=4: D → D 30/30; pass 30/30 |
| T10 | ND → ND 30/30; pass 30/30 | ND → ND 30/30; pass 30/30 | ND → ND 30/30; pass 30/30 | k=2: D → D 30/30; pass 30/30; k=3: D → D 30/30; pass 30/30; k=4: D → D 30/30; pass 30/30 |
| T11a | ND → ND 30/30; pass 30/30 | ND → ND 30/30; pass 30/30 | ND → ND 30/30; pass 30/30 | k=3: P → P 30/30; pass 30/30 |
| T11b | ND → ND 30/30; pass 30/30 | ND → ND 30/30; pass 30/30 | ND → ND 30/30; pass 30/30 | k=3: ND → ND 30/30; pass 30/30 |
| T12 | ND → ND 30/30; pass 30/30 | ND → ND 30/30; pass 30/30 | ND → ND 30/30; pass 30/30 | k=3: ND → ND 30/30; pass 30/30 |
| T13 | ND → ND 30/30; pass 30/30 | ND → ND 30/30; pass 30/30 | ND → ND 30/30; pass 30/30 | k=3: ND → ND 30/30; pass 30/30 |

The table above is copied verbatim from [results/phase3/complete-v2/attacks.md](results/phase3/complete-v2/attacks.md); each
row is backed by [results/phase3/complete-v2/attacks.csv](results/phase3/complete-v2/attacks.csv). The labels identify the
procedures in [docs/EXPERIMENT_DESIGN.md](docs/EXPERIMENT_DESIGN.md): edit, delete, delete-and-renumber,
reorder, truncate, full rewrite, split view, source silence, new-event omission,
checkpoint freeze, ingress replay, host-inserted replay, pre-observation deletion
and false source-signed content, respectively. DP outcomes in that design are
properties of the stated verifier/reference model, not discoveries.

N1b, N2 and H detect retained-prefix tampering in T1–T6. Merkle proofs add compact
third-party verification rather than extra detection of those changes. The
witness's contribution concerns T7–T10. T11b, T12 and T13 are stated limitations.
Every cell differing from its predeclared expectation is flagged in the saved
summary and investigated there; expectations are not rewritten to fit results.

The full latency/false-alarm tables, actual denominators, confidence intervals,
invalid reasons and investigated flags are in `results/phase3/complete-v2/attacks.md`.
Use its latency-by-k and false-alarm-by-k charts. Raw record counts, detector
episodes and heartbeat replay refusals remain separate. Healthy operational
warnings are retained even when their underlying delay cause is not measured.

### Live detection and latency

Copied verbatim from [results/phase3/complete-v2/attacks.md](results/phase3/complete-v2/attacks.md); raw dispatch, detection,
censoring, seed and exact record references are in [results/phase3/complete-v2/latencies.csv](results/phase3/complete-v2/latencies.csv).

| Attack | k | Detected | Wilson 95% | Censored | Median given detection (s) | Bootstrap 95% (s) |
|---|---:|---:|---|---:|---:|---|
| T8 | 2 | 30/30 | [0.8864866068260312, 1.0] | 0 | 6.041252970695496 | [6.008421540260315, 6.054118633270264] |
| T8 | 3 | 30/30 | [0.8864866068260312, 1.0] | 0 | 8.024900794029236 | [8.015109062194824, 8.049229979515076] |
| T8 | 4 | 30/30 | [0.8864866068260312, 1.0] | 0 | 10.039127111434937 | [10.019906401634216, 10.044390559196472] |
| T9 | 2 | 30/30 | [0.8864866068260312, 1.0] | 0 | 5.616589069366455 | [4.701732635498047, 5.6442718505859375] |
| T9 | 3 | 30/30 | [0.8864866068260312, 1.0] | 0 | 5.6154913902282715 | [4.700805187225342, 5.644974708557129] |
| T9 | 4 | 30/30 | [0.8864866068260312, 1.0] | 0 | 5.616515874862671 | [4.700904607772827, 5.644432783126831] |
| T10 | 2 | 30/30 | [0.8864866068260312, 1.0] | 0 | 5.6934638023376465 | [5.661968231201172, 5.704295039176941] |
| T10 | 3 | 30/30 | [0.8864866068260312, 1.0] | 0 | 5.69848895072937 | [5.6480491161346436, 5.713995695114136] |
| T10 | 4 | 30/30 | [0.8864866068260312, 1.0] | 0 | 5.661892533302307 | [5.635021805763245, 5.695374131202698] |

### Healthy false alarms

Copied verbatim from [results/phase3/complete-v2/attacks.md](results/phase3/complete-v2/attacks.md); actual per-run flags,
counts and evidence are in [results/phase3/complete-v2/false_positives.csv](results/phase3/complete-v2/false_positives.csv).
Every healthy run uses its complete observation window. An operational warning
during healthy traffic is retained as a false alarm even if it truthfully
describes temporary reporting loss. Reordering-related heartbeat refusals are
reported separately in [results/phase3/complete-v2/heartbeat_replays.csv](results/phase3/complete-v2/heartbeat_replays.csv).

| Profile | k | Runs with any record | Wilson 95% | Record count |
|---|---:|---:|---|---:|
| bursty | 2 | 0/30 | [0.0, 0.11351339317396876] | 0 |
| bursty | 3 | 0/30 | [0.0, 0.11351339317396876] | 0 |
| bursty | 4 | 0/30 | [0.0, 0.11351339317396876] | 0 |
| quiet | 2 | 0/30 | [0.0, 0.11351339317396876] | 0 |
| quiet | 3 | 0/30 | [0.0, 0.11351339317396876] | 0 |
| quiet | 4 | 0/30 | [0.0, 0.11351339317396876] | 0 |
| jitter | 2 | 30/30 | [0.8864866068260312, 1.0] | 293 |
| jitter | 3 | 0/30 | [0.0, 0.11351339317396876] | 0 |
| jitter | 4 | 0/30 | [0.0, 0.11351339317396876] | 0 |

![Measured latency by threshold](results/phase3/complete-v2/charts/latency-by-k.png)

![Measured healthy false-alarm rate](results/phase3/complete-v2/charts/false-alarm-by-k.png)

Both charts are saved outputs from [results/phase3/complete-v2/summary.json](results/phase3/complete-v2/summary.json); their
underlying rows are the latency and false-positive CSV files cited above.
The fastest silence threshold also raises healthy jitter warnings in this
workload. The larger tested thresholds had no observed healthy alarms, with
nonzero upper confidence bounds as shown in the table; this is not proof of a
zero population false-alarm rate. T9/T10 do not use the k-dependent silence timer,
so independent process scheduling can make a larger-k instance alert first.
All investigated flags and their classifications are saved in
[results/phase3/live-full/report-v1/attacks.md](results/phase3/live-full/report-v1/attacks.md).

### Controls, positions, invalid attempts and power

The 330 paired controls raised
0 flagged outcomes. N1a reported benign changed hashes in
330 controls, which is inconclusive growth rather
than attack detection. N1b/N2/H passed unchanged-prefix/coverage checks.
Sources: [results/phase3/validation/stage-a-checks.json](results/phase3/validation/stage-a-checks.json), [results/phase3/controls/summary.json](results/phase3/controls/summary.json) and
[results/phase3/controls/controls.csv](results/phase3/controls/controls.csv).

| Position measure | Observed coverage |
|---|---|
| T1 target indices | [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16] |
| T3 range starts | [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14] |
| T4 unique unordered adjacent pairs | 15 |
| T5 retained-row cut points | [0, 1, 2, 3, 4, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31] |

Source for every position/count above: [results/phase3/complete-v2/summary.json](results/phase3/complete-v2/summary.json),
field structural_position_coverage. Boundary positions are present; this remains
positional coverage rather than a probability estimate. Combined mismatching
cells: 0 ([results/phase3/complete-v2/summary.json](results/phase3/complete-v2/summary.json)).

The live suite retains 7 invalid
attempts. Reasons and seed-bound replacement references are copied below from
[results/phase3/complete-v2/summary.json](results/phase3/complete-v2/summary.json) and [results/phase3/live-full/suite-v2.json](results/phase3/live-full/suite-v2.json).
The procedure races are harness bugs; all original outcomes remain saved.
The corrected pre-signing filter barrier was regression-tested before replacement.
Power/assertion losses are validity failures. No valid miss was replaced.

| Invalid live run | Seed | Reason |
|---|---:|---|
| T8-r20-a00-20208020 | 20208020 | RuntimeError: Run invalidated: ['ac_power_missing']; ac_power_missing |
| T9-r06-a00-20209006 | 20209006 | T9_harness_filter_enabled_after_first_dropped_event_was_signed |
| T9-r10-a00-20209010 | 20209010 | T9_harness_filter_enabled_after_first_dropped_event_was_signed |
| T9-r16-a00-20209016 | 20209016 | T9_harness_filter_enabled_after_first_dropped_event_was_signed |
| T9-r25-a00-20209025 | 20209025 | T9_harness_filter_enabled_after_first_dropped_event_was_signed |
| T9-r27-a00-20209027 | 20209027 | T9_harness_filter_enabled_after_first_dropped_event_was_signed |
| bursty-r05-a00-20301005 | 20301005 | RuntimeError: Run invalidated: ['power_monitor_unavailable:[Errno 3] No such process']; own_caffeinate_assertions_missing; own_caffeinate_missing; power_monitor_unavailable:[Errno 3] No such process |

The structural cohort also preserves 3
invalid attack attempts and 1 invalid control
preflight ([results/phase3/complete-v2/summary.json](results/phase3/complete-v2/summary.json), [results/phase3/controls/summary.json](results/phase3/controls/summary.json)).
The later user battery waiver was used for Stage A: the recorded policy counts
are 156 attack
attempts and 330
control attempts under that waiver ([results/phase3/validation/stage-a-checks.json](results/phase3/validation/stage-a-checks.json)). Exact attempt IDs,
power states, PIDs and clocks are retained under [results/phase3/manifest.json](results/phase3/manifest.json),
[results/phase3/power](results/phase3/power) and [results/phase3/controls/manifest.json](results/phase3/controls/manifest.json).
Stage B also used a later explicit user battery waiver, with per-attempt policy
and assertion evidence retained in the live cohort; this is not a claim that an
AC-only system-sleep assertion was active on battery. Earlier invalid attempts
retain their original classification. See [DECISIONS.md](DECISIONS.md),
[DEVIATIONS.md](DEVIATIONS.md) and [results/phase3/live-full/suite-v2.json](results/phase3/live-full/suite-v2.json).
Sleep/wake, clock and assertion monitoring still applied.

The observed active full-matrix runtime was
8617.490735967993 seconds, including
invalid attempts and excluding investigation pauses
([results/phase3/complete-v2/runtime.json](results/phase3/complete-v2/runtime.json)). This is not elapsed calendar project time.

## Privacy utility and disclosure

The same frozen incident cases and question sets were used for each view. Source
evidence was verified first; source-only omitted events retain authenticated
absence evidence rather than a claimed inclusion. A fresh case-local mapping
produces the seven-field minimized view. Server credentials enforce role/case
permissions, with private filesystem permissions supplementing authorization.
The analyst checks a custodian-signed digest of the exact minimized bytes using
an independently pinned public key.

| View | Routine /12 | Identity /3 before approval | Identifier values / occurrences by type | Case account aliases | Approval steps / minutes |
|---|---:|---:|---|---:|---|
| restricted | 12 | 3 | email: 6 / 35; account_id: 6 / 35; client_address: 6 / 35 | 0 | One custodian decision path exercised; HUMAN_FILL minutes |
| minimized | 12 | 0 | email: 0 / 0; account_id: 0 / 0; client_address: 0 / 0 | 6 | One custodian decision path exercised; HUMAN_FILL minutes |

Source: [results/phase5/scoring/scoring.json](results/phase5/scoring/scoring.json) and [results/phase4/review-measurements.json](results/phase4/review-measurements.json).
The answer-generating process could read only its supplied view; a separate
grader used the private answer sheet. Exact email identification and escalation
are separate outcomes. The whole-bundle identifier count includes manifests and
decoded event_bytes attachments. The routine-policy recommendation is
**minimized**, under the preregistered task-preservation rule.

Stable account alias within each case, service alias, minute-level timing, activity category and sequence. Outside knowledge can identify people; original storage remains sensitive.

The table is copied from [results/phase5/scoring/scoring.md](results/phase5/scoring/scoring.md); all values and
denominators come from [results/phase5/scoring/scoring.json](results/phase5/scoring/scoring.json). The phrase about a
custodian decision path describes tested software, not a measured person's work.
HUMAN_FILL: actual approval steps and elapsed minutes for a justified disclosure.
HUMAN_FILL: actual refusal reason, decision maker and elapsed minutes.

Every lost answer is the minimized email question: the cases are
case-omission, case-outage, case-quiet, with exact marked-event
references in [results/phase5/scoring/scoring.json](results/phase5/scoring/scoring.json). The smallest restoring
escalation is that requested event's email, not the full original or alias map.
No essential routine question was lost. The planted-identifier scanner found
no allowed-view leak in this fixture, not proof that indirect identification is
impossible. It covered 9
visible files ([results/phase5/scoring/scoring.json](results/phase5/scoring/scoring.json)).

Actual role/case authorization measured 15 denials and
6 authorized controls; the modified-bundle
check rejected tampering ([results/phase4/review-measurements.json](results/phase4/review-measurements.json)).
Original protocol fixture timestamps were simulated; HTTP/CLI permission checks
were actual separate-process operations. Human judgments remain unmeasured.

## Policy, risk and recovery

The following policy mapping is copied from [REPORT_NOTES.md](REPORT_NOTES.md); statutory
article/section labels and commencement dates are source-document metadata,
not experimental measurements. Source-check availability is recorded in
[results/phase8/source-review.json](results/phase8/source-review.json). These are educational mappings and
support for workflows, not a determination that an organization meets every duty.

| Mapping | Project rule | Evidence and boundary |
|---|---|---|
| ESSP | The IT head assigns monitoring responsibility and limits activity disclosure to authorized investigations. | Named service owner, incident lead and custodian are HUMAN_FILL. This is a proposed campus policy statement. |
| ISSP | Open a named case before an analyst receives an export; require a case-specific custodian decision for identity. | Approved/refused software paths and signed custody records; scripted demonstrations are distinguished from pending human judgment and timing. |
| SysSP | Analyst credentials permit only their assigned minimized case. Raw files, alias maps and other cases require denial. | Real server/CLI checks in the Phase 4 output; private filesystem permissions supplement server authorization. |
| GDPR Article 5(1)(c) | Release only fields needed for the fixed triage questions and measure utility lost after minimization. | Compare answer correctness and identifiers across the whole visible bundle. Pseudonyms and timing remain linkable; raw collection/retention need separate justification. [Official text](https://eur-lex.europa.eu/eli/reg/2016/679/oj/eng). |
| DPDP section 8(5), forward-looking | Restrict identifiable originals and mappings; authenticate case access and record justified disclosure. | Educational mapping to reasonable security safeguards, not a claim to satisfy the entire Act. The approved design uses the scheduled 13 May 2027 commencement of section 8; the date is calendar arithmetic from the eighteen-month group in G.S.R. 843(E), not a measured project result. [Act](https://www.meity.gov.in/static/uploads/2024/06/2bf1f0e9f04e6fb4f8fef35e82c42aa5.pdf), [commencement source](https://www.meity.gov.in/static/uploads/2025/11/c56ceae6c383460ca69577428d36828b.pdf). |
| CERT-In Directions | Preserve protected originals and reporting-gap evidence to support retention/reporting workflows. | The prototype does not decide Annexure I applicability or send incident reports. Optional retention simulation is cut; long-term storage and Indian residency are not measured. [Directions](https://www.cert-in.org.in/PDF/CERT-In_Directions_70B_28.04.2022.pdf). |
| BSA section 63 | Hash the exact export, list supplementary verification evidence and preserve custody. | Part B stays blank; footer says preparation package. No legal outcome is established. [Official Act and Schedule](https://www.indiacode.nic.in/indiacode/bitstream/123456789/20063/1/aa202347.pdf). |

The risk table below is copied from [docs/RISK_REGISTER.md](docs/RISK_REGISTER.md). Ratings are
proposed qualitative judgments under explicit assumptions, not measured attack
probabilities. Their supporting tests and actual measurement files are identified
in that document. HUMAN_FILL: accept or revise these ratings and name each owner.

| Risk and owner | Before: likelihood / impact, with rationale | Control | After: likelihood / impact, with rationale | Remaining uncertainty |
|---|---|---|---|---|
| Collector history changes; evidence custodian HUMAN_FILL | High / high. Likelihood is high under the explicit assumption of a hostile administrator with log-key access; impact is high because unverified history can mislead an investigation. | Retained off-host references, verified consistency/proofs, independent witness; T1–T7 and no-attack controls in the Phase 3 comparison. | Low / high. Likelihood of an undetected retained-prefix change is low within the tested attacker model (`tests/test_phase3_summary.py`, `tests/test_structural_harness.py` and saved T1–T7 evidence); impact remains high if trusted references or the witness are also compromised, which is outside that model. | Events deleted before source observation remain unknowable (T12); signed false content remains possible (T13). Low is a qualitative assessment conditional on reference/key separation. |
| Routine export exposes identities; incident lead HUMAN_FILL | High / medium. Likelihood is high when originals containing direct identifiers are routinely distributed; impact is medium under the explicit assumption of a small fictional campus case rather than a large sensitive deployment. | Seven-field allowlist, case-local aliases, scoped authenticated server, whole-bundle identifier scanner and targeted disclosure. | Low / medium. Likelihood of direct identifier release through the tested routine path is low given the allowlist, server/CLI denial and scanner checks (`tests/test_privacy.py`, `tests/test_privacy_scan.py`); impact stays medium because timing and activity patterns can identify people despite those controls. | The analyst trusts custodian policy application. The original store, OS administrator and approved email disclosure remain sensitive. |
| Source stops reporting; service owner HUMAN_FILL | Medium / high. Likelihood is medium under the explicit assumption that ordinary network/process interruptions occur; impact is high because lost visibility can conceal activity during an incident. | Direct signed heartbeats, independent timeout, persisted recovery records, real outage reenactment and quiet-healthy control. | Medium / medium. Likelihood of interruptions stays medium because detection does not prevent them; impact is assessed medium when alerts and signed sequence reconciliation shorten unnoticed loss (`tests/test_witness.py`, `tests/test_phase2_restart_delivery.py` and the Phase 5 recovery evidence). | No record establishes the cause of silence or reconstructs events that no trusted source observed. Actual human triage effectiveness is not measured. |

The identity approval and refusal software paths were exercised as scripted lab
demonstrations. Actual human judgment, named approver and approval minutes remain
pending rather than being invented.

The real outage reenactment recorded last healthy receipt at
1794882851.4782982, first signed gap alert at
1794882857.5153332, and restoration at
1794882887.469242 (Unix wall seconds; each clock is
labeled in `results/phase5/recovery/summary.json`). Accounted source sequences were
[1, 2, 3, 4, 5, 6]. The first verified post-recovery checkpoint,
quiet control and remaining uncertainty are saved there. Human triage time and
closure judgment are HUMAN_FILL.

All recovery timestamps/sequences above come from [results/phase5/recovery/summary.json](results/phase5/recovery/summary.json).
The complete milestone table, with a clock owner for each timestamp, is copied
from [results/phase5/recovery/drill.md](results/phase5/recovery/drill.md):

| Milestone | Clock owner | Time |
|---|---|---|
| Last healthy heartbeat receipt | witness time.time() | 2026-11-17T08:04:11.478298+05:30 |
| First gap alert | witness time.time() | 2026-11-17T08:04:17.515333+05:30 |
| Restoration dispatch | harness time.time() | 2026-11-17T08:04:47.469242+05:30 |
| First post-recovery checkpoint acceptance | witness time.time() | 2026-11-17T08:04:49.443483+05:30 |
| First checkpoint verification observed | harness time.time() | 2026-11-17T08:04:49.474680+05:30 |

Reconciliation details are in [results/phase5/recovery/reconciliation-v2.json](results/phase5/recovery/reconciliation-v2.json):
all preserved signed events have verified inclusion/chain continuity, but this
does not reconstruct activity that was never observed. The resumed record's
skipped counters concern heartbeats, not missing event sequence numbers.
The saved quiet control produced no records ([results/phase5/recovery/summary.json](results/phase5/recovery/summary.json)).
HUMAN_FILL: triage acknowledgment/time, closure owner/decision and accepted
remaining uncertainty.

## Evidence preparation

The public-artifact verifier returned verified=True for
63 source events and 1 witness
records. The exact primary export SHA-256 is `887ff69ead7cadd22eba04b9c71e09ab06cac762b5a7c03e5e720650f5877105`.
Source: [results/phase6/verification.json](results/phase6/verification.json). The signed hash report covers supplementary
proofs, checkpoint/cosignature, record chain, custody and timeline. Part B stays
blank; the footer is “Draft — preparation package, not a legal certificate”.
The selected package lists incident classes for which it has no supporting
evidence rather than inventing examples.
The isolated source-copy check also succeeds
([results/phase6/clean-source-verification.json](results/phase6/clean-source-verification.json),
[results/phase6/clean-source.json](results/phase6/clean-source.json)). It reused installed dependencies;
it was not a fresh Git checkout or independent installation. This previously
disclosed workflow deviation is not relabeled by writing the report.

## Limitations and unmeasured items

These are synthetic cases and lab timings. Same-Mac processes share an
administrator and resources. Desktop/development activity was not controlled or
measured; native delay is not attributed solely to injected jitter.
Source signatures authenticate bytes, not content
truth; pre-observation loss remains unknowable. Gap causes may include crashes,
network failure, delay or suppression. Pseudonyms and timing can permit inference,
and the original store remains sensitive. The analyst trusts the custodian's
transformation. Receipt-minus-source time includes network delay; true offset is
not measured. Detection timers use witness receipt time; source asserted timestamps
are not used to adjust them. Dispatch-to-detection latency compares the harness
and witness clocks on this guarded same-Mac setup. Native Windows/LAN functionality
and restart were separately verified on 3 December; cross-machine clock offset
and calibrated detection latency remain unmeasured.

### Native Windows acceptance amendment — 3 December 2026

Windows Python 3.12.10 passed the portable subset: **85 passed in 9.90 seconds**,
exit 0. The original 84-pass/one-failure fixture-decoding attempt is preserved;
explicit UTF-8 corrected it without changing the vector or signature checks.
The actual minimized-manifest command verified case-outage with the independently
checked custodian key. A Windows witness with its own key/database accepted
Mac log checkpoints over LAN. The saved ACL, scoped Private-profile firewall,
addresses, process logs and original return ZIP are retained.

Mac verification accepted checkpoint sizes **749 before restart and 856 after**;
verified event coverage remains **1**. The signed chain retains **2 then 4 records**:
setup connection loss and planned restart each produced silence/resumption.
These observations are preserved, not relabelled an uninterrupted healthy run.
The offline audit rechecks all **856** exported signed log entries, historic roots,
source signatures, inclusion/consistency proofs and record-chain continuity.
Source for every native value: [verification.json](results/phase7/windows/20261203-native/verification.json),
with original outputs under its [cohort directory](results/phase7/windows/20261203-native/).
This is one manual functional/restart check, not another attack-matrix cohort,
Windows-wide full-suite run or independently administered deployment.

The integrated encoding regression and complete Mac suite pass: **395 passed,
1 warning in 17.83s**, saved in [pytest-mac.txt](results/phase7/windows/20261203-native/pytest-mac.txt).
November Phase 8 source/hash audits describe the pre-amendment draft; the native
amendment is reviewed in [REVIEW_7_WINDOWS.md](reviews/REVIEW_7_WINDOWS.md).
Only the batched human entries in [HUMAN_NEEDED.md](HUMAN_NEEDED.md) remain.

Signed-note verification matches the published example. Cosignature serialization
and timestamp-envelope checks follow published examples/reference source; the
Go implementation was not executed and full independent interoperability is not
measured ([results/phase1/c2sp.json](results/phase1/c2sp.json), [docs/C2SP_REFERENCE.md](docs/C2SP_REFERENCE.md)).
**Phase 6R status: SKIPPED.** No retention simulation was run or retention/residency
property measured. The skip is recorded in [DECISIONS.md](DECISIONS.md) and
[DEVIATIONS.md](DEVIATIONS.md). Optional TSA, formal legal-form generators, dashboards,
large performance runs and multi-witness deployment are omitted. Expert Part B
and the court remain outside this prototype's result.

## Future work

Independent administration on a second host, source-clock error assessment,
broader task/traffic studies, key evolution and narrowed collection boundaries
would require further measurements. The three timing instances in this study
are not a multi-witness deployment or quorum.

## References

The specification's source list is retained below. Only described comparisons
and checks are claimed; listing a reference does not claim its implementation
was executed. Official-document retrieval limits are recorded in REPORT_NOTES.md.

- [NPTEL course overview, Cyber Security and Privacy](https://onlinecourses.nptel.ac.in/e-learning/preview/noc25_cs116)
- [GDPR, Articles 5 and 32, EUR-Lex](https://eur-lex.europa.eu/eli/reg/2016/679/oj/eng)
- [Digital Personal Data Protection Act 2023, India Code](https://www.indiacode.nic.in/bitstream/123456789/22037/1/a2023-22.pdf)
- [DPDP commencement notification, India Code](https://upload.indiacode.nic.in/showfile?actid=AC_CEN_45_0_00003_2023-22_1763464807080&filename=c56ceae6c383460ca69577428d36828b.pdf&type=hindinotification)
- [CERT-In Directions of 28 April 2022](https://www.cert-in.org.in/PDF/CERT-In_Directions_70B_28.04.2022.pdf)
- [Bharatiya Sakshya Adhiniyam 2023, section 63 and Schedule](https://www.indiacode.nic.in/indiacode/bitstream/123456789/20063/1/aa202347.pdf)

- RFC 9162 — https://datatracker.ietf.org/doc/html/rfc9162
- C2SP signed-note — https://github.com/C2SP/C2SP/blob/main/signed-note.md
- C2SP tlog-cosignature — https://github.com/C2SP/C2SP/blob/main/tlog-cosignature.md
- KIT thesis (truncation detection) — https://publikationen.bibliothek.kit.edu/1000117650/62825739
- Deletion-detectable logs (renumbering attack) — https://image-ppubs.uspto.gov/dirsearch-public/print/downloadPdf/7822989
- Nitro (CCS 2025) — https://arxiv.org/abs/2509.03821
- FreeTSA — https://freetsa.org/
