"""Write a report draft only from completed saved measurements and source notes.

Missing input evidence is an error, not an invitation to fill a result. Human
fields and Windows execution retain their explicit pending status. Existing
drafts are never replaced by this command.
"""

import argparse
import csv
import hashlib
import json
from pathlib import Path

from securetrace.storage import write_new


def read(path):
    return json.loads(Path(path).read_text())


def table(text,index=0):
    blocks=[];current=[]
    for line in text.splitlines()+['']:
        if line.startswith('|'):
            current.append(line)
        elif current:
            blocks.append('\n'.join(current));current=[]
    return blocks[index]


def cite(path,label=None):
    return f'[{label or str(path)}]({Path(path).as_posix()})'


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--phase3',type=Path,required=True)
    parser.add_argument('--phase4',type=Path,required=True)
    parser.add_argument('--scoring',type=Path,required=True)
    parser.add_argument('--recovery',type=Path,required=True)
    parser.add_argument('--verification',type=Path,required=True)
    parser.add_argument('--output',type=Path,default=Path('REPORT_DRAFT.md'))
    parser.add_argument('--slides',type=Path,default=Path('SLIDES_OUTLINE.md'))
    parser.add_argument('--manifest',type=Path,default=Path('results/phase8/report-sources.json'))
    args=parser.parse_args()
    for destination in (args.output,args.slides,args.manifest):
        if destination.exists():
            raise FileExistsError(f'Choose a fresh output: {destination}')
    combined=read(args.phase3/'summary.json');privacy=read(args.phase4/'summary.json')
    scoring=read(args.scoring/'scoring.json');recovery=read(args.recovery/'summary.json');package=read(args.verification)
    if not combined['live']['gate']['passed'] or not recovery['valid'] or not package['verified']:
        raise ValueError('A measurement/verification gate is not complete')
    with (args.phase3/'attacks.csv').open() as stream:
        structural={r['run_id'] for r in csv.DictReader(stream) if r['mode']=='in_process_structural' and r['valid']=='True'}
    live_counts=combined['live']['gate']['counts'];live_n=sum(live_counts.values())
    utility=scoring['totals']
    stage_a_path=Path('results/phase3/validation/stage-a-checks.json')
    stage_a=read(stage_a_path)
    control_path=Path('results/phase3/controls/summary.json')
    controls=read(control_path)
    phase4_checks=read(args.phase4/'review-measurements.json')
    attack_tables=(args.phase3/'attacks.md').read_text()
    policy_notes=Path('REPORT_NOTES.md').read_text()
    risk_notes=Path('docs/RISK_REGISTER.md').read_text()
    spec=Path('SPEC.md').read_text()
    course=spec.split('## 7. Course mapping and evidence for the viva\n',1)[1].split('## 8.',1)[0].strip()
    references=spec.split('## 18. References\n',1)[1].split('**Verify before final submission:**',1)[0].strip()
    methods=f"""The approved design was written before execution in docs/EXPERIMENT_DESIGN.md.
Structural attacks ran in-process across seed-varied positions, with paired
no-attack controls. The saved comparison contains {len(structural)} valid matched
structural runs, paired with {stage_a['valid_paired_controls']} no-attack controls
({cite(stage_a_path)} and {cite('results/phase3/controls/controls.csv')}).
Structural repetitions demonstrate behavior across varied attack positions;
they are not a probability estimate. T11a prevention, T11b bypass and T12/T13
boundary behavior remain separate. Exact procedures, seed formulas and expected
outcomes were fixed in {cite('docs/EXPERIMENT_DESIGN.md')} before those runs.

The full live matrix contains {live_n} valid matched runs: {json.dumps(live_counts,sort_keys=True)}
({cite(args.phase3/'summary.json')}, actual configurations in
{cite(args.phase3/'configs.json')}, seeds in {cite(args.phase3/'seeds.csv')}).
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
{cite('docs/EXPERIMENT_DESIGN.md')}, {cite(args.phase3/'configs.json')} and
{cite(args.phase3/'summary.json')}. The seed, configuration and actual count are
retained with each run; source keys are random, not seed-derived.
"""
    report=f"""# SecureTrace: Verifiable Incident Logs with Limited Disclosure of Personal Data

Course project draft — NPTEL Cyber Security and Privacy.
HUMAN_FILL: student name and submission details.
HUMAN_FILL: service owner, incident lead and evidence custodian names.
HUMAN_FILL: actual Windows output, human approval times and incident judgments.
These pending fields do not prevent drafting from completed Mac measurements.

## Abstract

SecureTrace combines source-signed event/heartbeat streams, an append-only Merkle
log and independent witness observations. The saved structural comparison has
{len(structural)} valid matched attack runs ({cite(stage_a_path)});
the full live matrix has {live_n} ({cite(args.phase3/'summary.json')}).
The four-design expected/observed table and all exceptions are reproduced below
from `{args.phase3}`. The paired privacy evaluation answered
{utility['restricted']['routine_correct']}/12 routine questions from the restricted
view and {utility['minimized']['routine_correct']}/12 from the minimized view;
identity answers before approval were {utility['restricted']['identity_correct']}/3
and {utility['minimized']['identity_correct']}/3. These counts come from
`{args.scoring/'scoring.json'}`. The findings are limited to the chosen synthetic
tasks, attacker model and measured lab environment.

## Problem and course mapping

An incident analyst needs to recognize lost reporting coverage and changes to
retained logs without receiving unrelated users' identities. The project tests
these two questions separately: integrity/coverage from source signing onward,
and how much identity the fixed triage tasks need.

{course}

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

{methods}

Detection requires a sealed verifier conclusion citing specific checked bytes,
roots/proofs, authenticated conflicting notes or a qualifying signed witness
record. Harness truth alone is not evidence for a verifier. A missed detection
means no supported detection by the observation deadline; expected baseline
blind spots remain ND. False alarm means any coverage/security record in a
healthy observation; recovery records belong to their existing episode. These
definitions and clock rules were predeclared in {cite('docs/EXPERIMENT_DESIGN.md')}
and are recorded with actual outputs in {cite(args.phase3/'attacks.csv')},
{cite(args.phase3/'latencies.csv')} and {cite(args.phase3/'false_positives.csv')}.
The structural audit supplies no process latency. The live matched experiment
measures real local HTTP/process scheduling but does not establish independent
administrators, LAN reliability or production timing.

## Integrity and reporting results

Source: `{args.phase3/'attacks.csv'}` and `{args.phase3/'summary.json'}`.
D means supported detection; ND no supported detection; P ingress prevention.
Agreement with an expected ND is not counted as detection.

{table(attack_tables)}

The table above is copied verbatim from {cite(args.phase3/'attacks.md')}; each
row is backed by {cite(args.phase3/'attacks.csv')}. The labels identify the
procedures in {cite('docs/EXPERIMENT_DESIGN.md')}: edit, delete, delete-and-renumber,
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
invalid reasons and investigated flags are in `{args.phase3/'attacks.md'}`.
Use its latency-by-k and false-alarm-by-k charts. Raw record counts, detector
episodes and heartbeat replay refusals remain separate. Healthy operational
warnings are retained even when their underlying delay cause is not measured.

### Live detection and latency

Copied verbatim from {cite(args.phase3/'attacks.md')}; raw dispatch, detection,
censoring, seed and exact record references are in {cite(args.phase3/'latencies.csv')}.

{table(attack_tables,1)}

### Healthy false alarms

Copied verbatim from {cite(args.phase3/'attacks.md')}; actual per-run flags,
counts and evidence are in {cite(args.phase3/'false_positives.csv')}.
Every healthy run uses its complete observation window. An operational warning
during healthy traffic is retained as a false alarm even if it truthfully
describes temporary reporting loss. Reordering-related heartbeat refusals are
reported separately in {cite(args.phase3/'heartbeat_replays.csv')}.

{table(attack_tables,2)}

![Measured latency by threshold](results/phase3/complete-v2/charts/latency-by-k.png)

![Measured healthy false-alarm rate](results/phase3/complete-v2/charts/false-alarm-by-k.png)

Both charts are saved outputs from {cite(args.phase3/'summary.json')}; their
underlying rows are the latency and false-positive CSV files cited above.
The fastest silence threshold also raises healthy jitter warnings in this
workload. The larger tested thresholds had no observed healthy alarms, with
nonzero upper confidence bounds as shown in the table; this is not proof of a
zero population false-alarm rate. T9/T10 do not use the k-dependent silence timer,
so independent process scheduling can make a larger-k instance alert first.
All investigated flags and their classifications are saved in
{cite('results/phase3/live-full/report-v1/attacks.md')}.

### Controls, positions, invalid attempts and power

The {stage_a['valid_paired_controls']} paired controls raised
{len(controls['flags'])} flagged outcomes. N1a reported benign changed hashes in
{stage_a['n1a_control_changed']} controls, which is inconclusive growth rather
than attack detection. N1b/N2/H passed unchanged-prefix/coverage checks.
Sources: {cite(stage_a_path)}, {cite(control_path)} and
{cite('results/phase3/controls/controls.csv')}.

| Position measure | Observed coverage |
|---|---|
| T1 target indices | {combined['structural_position_coverage']['T1']['i']} |
| T3 range starts | {combined['structural_position_coverage']['T3']['t3_from']} |
| T4 unique unordered adjacent pairs | {len(combined['structural_position_coverage']['T4']['t4_unordered_pairs'])} |
| T5 retained-row cut points | {combined['structural_position_coverage']['T5']['t5_keep_rows']} |

Source for every position/count above: {cite(args.phase3/'summary.json')},
field structural_position_coverage. Boundary positions are present; this remains
positional coverage rather than a probability estimate. Combined mismatching
cells: {len(combined['mismatches'])} ({cite(args.phase3/'summary.json')}).

The live suite retains {len(combined['live']['gate']['invalid_attempts'])} invalid
attempts. Reasons and seed-bound replacement references are copied below from
{cite(args.phase3/'summary.json')} and {cite('results/phase3/live-full/suite-v2.json')}.
The procedure races are harness bugs; all original outcomes remain saved.
The corrected pre-signing filter barrier was regression-tested before replacement.
Power/assertion losses are validity failures. No valid miss was replaced.

| Invalid live run | Seed | Reason |
|---|---:|---|
{chr(10).join('| '+r['run_id']+' | '+str(r['seed'])+' | '+'; '.join(r['reasons'])+' |' for r in combined['live']['gate']['invalid_attempts'])}

The structural cohort also preserves {len(combined['structural_invalid_attempts'])}
invalid attack attempts and {len(controls['invalid_attempts'])} invalid control
preflight ({cite(args.phase3/'summary.json')}, {cite(control_path)}).
The later user battery waiver was used for Stage A: the recorded policy counts
are {stage_a['power_policy_attempt_counts']['attacks']['battery_override']} attack
attempts and {stage_a['power_policy_attempt_counts']['controls']['battery_override']}
control attempts under that waiver ({cite(stage_a_path)}). Exact attempt IDs,
power states, PIDs and clocks are retained under {cite('results/phase3/manifest.json')},
{cite('results/phase3/power')} and {cite('results/phase3/controls/manifest.json')}.
Stage B also used a later explicit user battery waiver, with per-attempt policy
and assertion evidence retained in the live cohort; this is not a claim that an
AC-only system-sleep assertion was active on battery. Earlier invalid attempts
retain their original classification. See {cite('DECISIONS.md')},
{cite('DEVIATIONS.md')} and {cite('results/phase3/live-full/suite-v2.json')}.
Sleep/wake, clock and assertion monitoring still applied.

The observed active full-matrix runtime was
{combined['live']['runtime']['measured_suite_runtime_s']} seconds, including
invalid attempts and excluding investigation pauses
({cite(args.phase3/'runtime.json')}). This is not elapsed calendar project time.

## Privacy utility and disclosure

The same frozen incident cases and question sets were used for each view. Source
evidence was verified first; source-only omitted events retain authenticated
absence evidence rather than a claimed inclusion. A fresh case-local mapping
produces the seven-field minimized view. Server credentials enforce role/case
permissions, with private filesystem permissions supplementing authorization.
The analyst checks a custodian-signed digest of the exact minimized bytes using
an independently pinned public key.

{table((args.scoring/'scoring.md').read_text())}

Source: {cite(args.scoring/'scoring.json')} and {cite(args.phase4/'review-measurements.json')}.
The answer-generating process could read only its supplied view; a separate
grader used the private answer sheet. Exact email identification and escalation
are separate outcomes. The whole-bundle identifier count includes manifests and
decoded event_bytes attachments. The routine-policy recommendation is
**{scoring['recommended_view']}**, under the preregistered task-preservation rule.

{scoring['remaining_linkability']}

The table is copied from {cite(args.scoring/'scoring.md')}; all values and
denominators come from {cite(args.scoring/'scoring.json')}. The phrase about a
custodian decision path describes tested software, not a measured person's work.
HUMAN_FILL: actual approval steps and elapsed minutes for a justified disclosure.
HUMAN_FILL: actual refusal reason, decision maker and elapsed minutes.

Every lost answer is the minimized email question: the cases are
{', '.join(r['case_id'] for r in scoring['lost_answers'])}, with exact marked-event
references in {cite(args.scoring/'scoring.json')}. The smallest restoring
escalation is that requested event's email, not the full original or alias map.
No essential routine question was lost. The planted-identifier scanner found
no allowed-view leak in this fixture, not proof that indirect identification is
impossible. It covered {utility['minimized']['identifier_scan']['files_scanned']}
visible files ({cite(args.scoring/'scoring.json')}).

Actual role/case authorization measured {phase4_checks['denials']} denials and
{phase4_checks['positive_controls']} authorized controls; the modified-bundle
check rejected tampering ({cite(args.phase4/'review-measurements.json')}).
Original protocol fixture timestamps were simulated; HTTP/CLI permission checks
were actual separate-process operations. Human judgments remain unmeasured.

## Policy, risk and recovery

The following policy mapping is copied from {cite('REPORT_NOTES.md')}; statutory
article/section labels and commencement dates are source-document metadata,
not experimental measurements. Source-check availability is recorded in
{cite('results/phase8/source-review.json')}. These are educational mappings and
support for workflows, not a determination that an organization meets every duty.

{table(policy_notes)}

The risk table below is copied from {cite('docs/RISK_REGISTER.md')}. Ratings are
proposed qualitative judgments under explicit assumptions, not measured attack
probabilities. Their supporting tests and actual measurement files are identified
in that document. HUMAN_FILL: accept or revise these ratings and name each owner.

{table(risk_notes)}

The identity approval and refusal software paths were exercised as scripted lab
demonstrations. Actual human judgment, named approver and approval minutes remain
pending rather than being invented.

The real outage reenactment recorded last healthy receipt at
{recovery['last_healthy_heartbeat_witness_wall_s']}, first signed gap alert at
{recovery['first_gap_alert_witness_wall_s']}, and restoration at
{recovery['service_restored_harness_wall_s']} (Unix wall seconds; each clock is
labeled in `{args.recovery/'summary.json'}`). Accounted source sequences were
{recovery['accounted_sequences']}. The first verified post-recovery checkpoint,
quiet control and remaining uncertainty are saved there. Human triage time and
closure judgment are HUMAN_FILL.

All recovery timestamps/sequences above come from {cite(args.recovery/'summary.json')}.
The complete milestone table, with a clock owner for each timestamp, is copied
from {cite(args.recovery/'drill.md')}:

{table((args.recovery/'drill.md').read_text())}

Reconciliation details are in {cite(args.recovery/'reconciliation-v2.json')}:
all preserved signed events have verified inclusion/chain continuity, but this
does not reconstruct activity that was never observed. The resumed record's
skipped counters concern heartbeats, not missing event sequence numbers.
The saved quiet control produced no records ({cite(args.recovery/'summary.json')}).
HUMAN_FILL: triage acknowledgment/time, closure owner/decision and accepted
remaining uncertainty.

## Evidence preparation

The public-artifact verifier returned verified={package['verified']} for
{package['source_events']} source events and {package['witness_records']} witness
records. The exact primary export SHA-256 is `{package['export_sha256']}`.
Source: {cite(args.verification)}. The signed hash report covers supplementary
proofs, checkpoint/cosignature, record chain, custody and timeline. Part B stays
blank; the footer is “Draft — preparation package, not a legal certificate”.
The selected package lists incident classes for which it has no supporting
evidence rather than inventing examples.
The isolated source-copy check also succeeds
({cite('results/phase6/clean-source-verification.json')},
{cite('results/phase6/clean-source.json')}). It reused installed dependencies;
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
and witness clocks on this guarded same-Mac setup. Windows/LAN execution remains
pending until actual output is saved.

HUMAN_FILL: Windows interpreter version, portable-test stdout/exit code, witness
health/coverage and LAN/ACL observations under results/phase7/windows/.
HUMAN_FILL: minimized-manifest verification output and pinned-key fingerprint
comparison from that laptop. Mac compatibility tests are not Windows evidence.
Follow {cite('docs/WINDOWS_WITNESS.md')} and {cite('HUMAN_NEEDED.md')}.

Signed-note verification matches the published example. Cosignature serialization
and timestamp-envelope checks follow published examples/reference source; the
Go implementation was not executed and full independent interoperability is not
measured ({cite('results/phase1/c2sp.json')}, {cite('docs/C2SP_REFERENCE.md')}).
**Phase 6R status: SKIPPED.** No retention simulation was run or retention/residency
property measured. The skip is recorded in {cite('DECISIONS.md')} and
{cite('DEVIATIONS.md')}. Optional TSA, formal legal-form generators, dashboards,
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

{references}
"""
    write_new(args.output,report.encode())
    slides=f'''# SecureTrace — slides outline

The entries below are slide numbers, not experimental observations. Every
measured number and chart cites its saved source. The allocation in
{cite('docs/DEMO.md')} is planned, not a measured rehearsal.

1. **Campus problem and course relevance:** lost reporting visibility versus unnecessary identity exposure; course mapping from {cite('SPEC.md')} and measured study context from {cite(args.phase3/'summary.json')}.
2. **Threat model and boundary:** full log-host/log-key write access; source keys, witness and retained references excluded; use {cite('docs/EXPERIMENT_DESIGN.md')} and no performance claim.
3. **Architecture:** direct signed heartbeats and separate event counters; three timing-evaluation witnesses with independent keys/state, not a quorum, with process settings in {cite(args.phase3/'configs.json')}.
4. **Baselines:** N1a is weak by design; N1b retains only (digest,L); N2 retains a checkpoint; H adds coverage; prefix protection is shared, as the table in {cite(args.phase3/'attacks.md')} shows.
5. **Structural behavior and controls:** show {cite(args.phase3/'charts/structural-counts.png','structural-counts chart')} and the four-design table; {len(structural)} attack runs and {stage_a['valid_paired_controls']} paired controls from {cite(stage_a_path)}; varied positions are not probabilities.
6. **Live detection latency:** show {cite(args.phase3/'charts/latency-by-k.png','latency-by-k chart')} with actual denominators, conditional bootstrap intervals and censoring from {cite(args.phase3/'attacks.md')} and {cite(args.phase3/'latencies.csv')}.
7. **Healthy threshold trade-off:** show {cite(args.phase3/'charts/false-alarm-by-k.png','false-alarm-by-k chart')}; preserve jitter warnings, quiet/bursty controls and Wilson bounds from {cite(args.phase3/'false_positives.csv')} and {cite(args.phase3/'attacks.md')}.
8. **Privacy utility:** show the exact submission table from {cite(args.scoring/'scoring.md')}; both views retain routine 12/12, while minimized identity 0/3 needs escalation ({cite(args.scoring/'scoring.json')}); aliases and timing remain linkable.
9. **Authorization and targeted identity:** show saved denials/authorized controls from {cite(args.phase4/'review-measurements.json')} and scripted approve/refuse paths from {cite(args.scoring/'scoring.json')}; HUMAN_FILL: actual approver, steps and minutes.
10. **Recovery and evidence:** show the clock-labeled table from {cite(args.recovery/'drill.md')} and package verification from {cite(args.verification)}; preserve unknown coverage and blank expert Part B.
11. **Policy, roles and Windows:** show the policy/risk tables in {cite('REPORT_NOTES.md')} and {cite('docs/RISK_REGISTER.md')}; HUMAN_FILL: role names, risk acceptance and actual Windows output; preparation is not cross-machine evidence.
12. **Limitations and next work:** T11b/T12/T13 remain honest ND in {cite(args.phase3/'attacks.md')}; no event-truth, gap-cause or full C2SP interoperability claim; Phase 6R SKIPPED as recorded in {cite('DEVIATIONS.md')}; retain future work from {cite('SPEC.md')}.
'''
    write_new(args.slides,slides.encode())
    sources=[args.phase3/'summary.json',args.phase3/'attacks.csv',args.phase3/'attacks.md',
             args.phase3/'latencies.csv',args.phase3/'false_positives.csv',args.phase3/'runtime.json',
             args.phase3/'configs.json',args.phase3/'seeds.csv',args.phase3/'heartbeat_replays.csv',
             args.phase4/'summary.json',args.phase4/'review-measurements.json',
             args.scoring/'scoring.json',args.scoring/'scoring.md',args.recovery/'summary.json',
             args.recovery/'drill.md',args.recovery/'reconciliation-v2.json',args.verification,
             stage_a_path,control_path,Path('results/phase3/controls/controls.csv'),
             Path('REPORT_NOTES.md'),Path('docs/RISK_REGISTER.md'),Path('SPEC.md'),
             Path('docs/EXPERIMENT_DESIGN.md'),Path('docs/C2SP_REFERENCE.md'),
             Path('results/phase1/c2sp.json'),Path('results/phase8/source-review.json'),
             Path('scripts/write_report.py'),Path('DECISIONS.md'),Path('DEVIATIONS.md'),
             Path('results/phase3/complete-v2/charts/latency-by-k.png'),
             Path('results/phase3/complete-v2/charts/false-alarm-by-k.png'),
             Path('results/phase3/complete-v2/charts/structural-counts.png')]
    manifest={'format':'securetrace-report-sources-v1','new_experiments_run':False,
              'source_structural_runs':len(structural),'source_live_runs':live_n,
              'source_live_counts':live_counts,'phase6r':'skipped; not measured',
              'pending_human_fields':['Windows output','student and role names','approval/refusal decisions and minutes',
                                      'triage acknowledgment','closure and risk acceptance'],
              'files':{str(path):hashlib.sha256(path.read_bytes()).hexdigest() for path in sources},
              'outputs':{str(path):hashlib.sha256(path.read_bytes()).hexdigest() for path in (args.output,args.slides)}}
    write_new(args.manifest,(json.dumps(manifest,indent=2)+'\n').encode())
    print(json.dumps({'report':str(args.output),'slides':str(args.slides),'source_live_runs':live_n,'source_structural_runs':len(structural)}))


if __name__=='__main__':
    main()
