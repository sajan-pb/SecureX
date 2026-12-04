# Phase 3 Stage B reproduction and evidence

Stage B uses real HTTP, SQLite and separate processes on one Mac. A matched run
contains two source processes, four log processes, three witness processes and
six verifier processes. H2/H3/H4 are independent evaluations with missed-heartbeat
settings 2/3/4. They are not a quorum. The log and witness administrators are not
independent in this same-Mac experiment.

The approved expectations and traffic/statistics rules remain in
[EXPERIMENT_DESIGN.md](EXPERIMENT_DESIGN.md). A source heartbeat is signed once;
its exact bytes and scheduled delivery deadline are shared across destinations.
Independent workers prevent one witness's refusal from holding up another.
Saved actual delivery times can differ because the processes share a scheduler.

## Current artifacts

- `results/phase3/live-dryrun/suite.json`: three repetitions of each of T8, T9,
  T10, bursty, quiet and jitter; the dry run is a separate cohort.
- `results/phase3/live-dryrun/report-v2/attacks.md`: every attack timing,
  healthy verdict, healthy record and baseline check; CSVs and charts beside it.
- `results/phase3/live-dryrun/adjudications.json`: the original jitter timeout
  exclusion corrected without changing its raw file or replacing its outcomes.
- `results/phase3/live-dryrun/audit-v1.json`: independent signature, coverage,
  record-chain and delivery checks.
- `results/phase3/live-dryrun/validation/`: tests-first output, full pytest,
  targeted regressions and independently recomputed review numbers.
- `results/phase3/live-full/`: the separately measured full-matrix cohort.
  Its completion is determined by its sealed suite, audit and report gate;
  directory existence alone does not mean completion.

Every run stores its source schedules, signed heartbeat bytes, checkpoint
candidates and state-relative proofs, process IDs/logs, configuration, public
keys, retained references and numbered verifier views. `truth.json` is harness
metadata and is never a verifier input. Baselines receive only their own
references and artifacts. The file-capability checks protect trusted verifier
code against accidental reads; they are not an OS sandbox for hostile native code.
Private keys and databases stay under ignored `var/`.

## Start or reproduce

Run the operator's `caffeinate -dimsu` in another Terminal tab. Strict mode
requires AC and the idle/system-sleep assertions from that same process. The
runner captures real `pmset` output before every run and monitors power,
assertions, sleep/wake history and wall/monotonic clock offsets. It never creates
fictional power evidence. The user's explicit battery authorization for earlier
dry runs is recorded per run with `allow_battery`; it does not claim active
AC-only sleep prevention. The current full matrix started with strict AC checks.

Use fresh output and private paths for a new cohort:

```sh
.venv/bin/python -m pytest -q
.venv/bin/python -m securetrace.experiments.live_runner --output results/phase3/live-dryrun-recheck --private var/phase3-live-dryrun-recheck --repetitions 3
MPLCONFIGDIR=var/matplotlib .venv/bin/python -m securetrace.experiments.live_report --root results/phase3/live-dryrun-recheck --output results/phase3/live-dryrun-recheck/report-v1
.venv/bin/python -m securetrace.experiments.live_audit --root results/phase3/live-dryrun-recheck --private var/phase3-live-dryrun-recheck --output results/phase3/live-dryrun-recheck/audit-v1.json
```

The full matrix refuses entry without a complete, passing dry-run gate. Its
repetition count follows the approved four-hour forecast rule, never the observed
success rate:

```sh
.venv/bin/python -m securetrace.experiments.live_runner --output results/phase3/live-full-recheck --private var/phase3-live-full-recheck --repetitions 30 --dryrun-review results/phase3/live-dryrun-recheck/report-v1
```

An invalid attempt is preserved and stops the invocation. Investigate and restore
the condition before using `--resume` with the same arguments and directories.
The next seed preserves the nominal mod-224 stratum and avoids previously used
Phase 3 replacement seeds. Never delete an attempt or replace a valid miss.
Sealed suites cannot be resumed or overwritten.

## Audit and report

After the suite stops, run `live_audit` to export retained public coverage rows
from the private databases and verify them. Subsequent audits can use the saved
public rows without those databases. The auditor checks source signatures,
sequence/previous-hash chains, checkpoint signatures, recomputed leaves and
inclusion paths, signed witness record chains, shared delivered bytes/deadlines,
and the T9 fault boundary. It also replays every verifier snapshot from that
snapshot's allowed input and requires the same conclusion.

Run `live_report` with a fresh destination to produce tables, Wilson rate
intervals and conditional median latency with 10,000-resample bootstrap
intervals. Missing detections remain censored; no latency is invented for them.
T8 uses its heartbeat receipt deadline, T9 its eligible signed claim and coverage
failure, and T10 its separate six-second stall deadline. The measured latency
for every attack remains harness dispatch wall time to witness detected_at;
monotonic samples validate the wall clock. True cross-machine clock offset is
not measured.

The combined table is generated into a fresh directory, preserving Stage A:

```sh
.venv/bin/python -m securetrace.experiments.phase3_summary --structural results/phase3 --live results/phase3/live-full/report-v1 --output results/phase3/complete-v1
```

Healthy observations last at least sixty seconds even after an alert. Every
record within that window contributes to the run's operational false-alarm
verdict. Recovery records are listed as well. Native service/transport delays
remain observations; a signed warning does not establish their cause. Bootstrap
and Wilson estimates do not apply to the structural position-coverage checks.
