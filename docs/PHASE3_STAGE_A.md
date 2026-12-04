# Phase 3 Stage A: structural evaluation

The user approved design v2 and split implementation into two checkpoints.
Stage A implements only T1–T7, T11a, T11b, T12 and T13 in process against
N1a, N1b, N2 and H. Stage B requires another “next”: live orchestration and
three-repetition dry runs first, followed by review before any 30-repetition run.
Version 2.1 adds predeclared exact paired structural controls; all attack
expectations remain unchanged. The user subsequently waived AC power for Stage A.
Use `--allow-battery` explicitly for that override; the owning idle-sleep
assertion, sleep/wake monitoring and clock validity checks remain mandatory.

Run from the repository root on this Mac, connected to AC power with the lid open:

```sh
.venv/bin/python -m pytest tests/test_structural_harness.py -q
caffeinate -is .venv/bin/python scripts/run_structural.py --output-dir results/phase3 --data-root var/phase3-structural
```

Use fresh output/data paths for any rerun; the runner never overwrites existing
artifacts or private keys. Output under `results/phase3` is the canonical matrix.
Private random keys and runtime databases stay under ignored `var/`.
The real host clock and sleep checks run even though structural protocol time is
synthetic. The Mac-only evaluation adapter does not change portable services.

`approved-design.md` and `expectations.json` are frozen before the first attempt.
`environment.json` records the Git base revision, worktree status, source hashes,
package versions and clock environment. Seeds reproduce payloads and mutations;
keys are independently random. Every attempt has raw files and proofs, independent
retained references, signed witness observations/head, coverage snapshots, heartbeat
receipts, per-view verifier outputs, access traces, host clock samples and power
checks. `manifest.json` hashes the resulting artifacts. Its source hashes identify
uncommitted implementation bytes precisely when the base commit predates the run.

The verifier functions receive only their designated observations. N1a gets current
bytes and its digest; N1b additionally gets retained byte length. A Python audit hook
blocks file/SQLite opens outside each verifier's exact allowlist. Truth, original
backup files, source keys and other N2 fork views are excluded. The witness can
access only its own state/key and public registry; controlled proof transport can
access only the log store. This guards accidental oracle use in trusted in-process
Python code. It is not an OS sandbox against hostile native code, memory inspection
or an administrator. Source/outbox data and harness truth are never verifier inputs.

Each verifier's output is written and hashed before the scorer joins it with the
attack name or expected outcome. T7 uses independent A/B reference state and file
capabilities. H's single witness accepts A, refuses B, and verifier B authenticates
the two different roots at the same size. N2 verifiers see only their own extension.
A signed inconsistency record alone is not labelled evidence of a particular cause.

The structural methods call production source, collector and witness stores with
real Ed25519 signatures, Merkle proofs, SQLite and controlled HTTP transport. The
T11a normal-ingress check calls the same backend methods used by the HTTP routes;
it measures logical ingress behavior, not transport status or timing. The baseline
files/tree append the replay. T11b bypasses the collector by writing the log store.
T12 and T13 exercise the real signing, inclusion and full sequence-coverage paths.

The initial 30 repetitions per case are extended to 100 only if the entire initial
suite is at most 30 seconds and proportional extra runtime at most 70 seconds.
Host validation overhead is included. Failed monitoring attempts are preserved and
replaced by fresh seeds with the same mod-224 position stratum. Valid misses are
never replaced. Three consecutive invalid attempts or a harness exception stops
execution for inspection; previously written artifacts are retained.

`attacks.csv` links every outcome to its sealed verifier evidence. `attacks.md`
compares every observed cell with the unchanged expectation, with explicit mismatch
flags. `summary.json` records counts, unique positions, invalid attempts and reasons.
Structural repetitions demonstrate behavior across varied attack positions; they
are not a probability estimate. Statistical intervals and measured latencies are
not attached to these structural counts. Healthy false-alarm rates remain unmeasured.

The pre-existing untracked drafts were reviewed before completion. Tests were added
first for actual baseline replay, T7 proof/reference handling and separate views,
refusal access logging, result scoring, and power/clock guards. Preserved failing
pytest output documents harness defects fixed before the matrix. No expectation or
production service behavior was changed to fit a result.

A real loss of AC power interrupted the first execution segment. The runner
preserved valid slots and three invalid attempts. Resume support was then added
with tests before implementation. It checks prior sealed output/evidence hashes,
freezes the original expectations and all production/mutation/verifier code,
and replaces only unfinished slots using unused seeds in the original stratum:

```sh
caffeinate -is .venv/bin/python scripts/run_structural.py --output-dir results/phase3 --data-root var/phase3-structural --resume
```

`--resume` requires the original output and private runtime roots. Earlier
orchestration source and console output are in `sessions/`; each resume records
its own environment/source hashes. Prior invalid-attempt indexes are preserved
there before the final combined index is written. The source change is limited
to resume orchestration; the experiments and their expectations are unchanged.
Exact whole-suite monotonic time across interrupted processes is not measured.
The sum of guarded execution intervals is a measured lower bound, sufficient to
reject the 100-repetition extension when it already exceeds 30 seconds. Power/
review pauses are not reported as experiment execution time.

The v2.1 amendment pairs every valid attack run with a no-attack control: 330
controls, or 30 per attack case per design. Controls replay the same initial
signed prefix and four genuine control events with the pair's keys in fresh
databases. They compare exact retained-reference bytes and source-outbox bytes
outside verifier capabilities, then retain the existing verifier inputs and
audit. N1a should report a benign whole-file change; N1b/N2/H should pass with
no detection or failed check. Original v2 artifacts and source snapshots remain
saved; `amendment-v2.1.json` pins the narrowly changed evaluation files and design.
Production code, verifier functions, seed formulas and attack expectations stay
unchanged. CSV rows now also carry the sealed check details and evidence paths.

```sh
caffeinate -is .venv/bin/python scripts/run_structural_controls.py --matrix-dir results/phase3 --data-root var/phase3-controls --allow-battery
caffeinate -is .venv/bin/python scripts/run_structural.py --output-dir results/phase3 --data-root var/phase3-structural --resume --allow-battery
caffeinate -is .venv/bin/python scripts/run_structural_controls.py --matrix-dir results/phase3 --data-root var/phase3-controls --allow-battery
```

The first control command processes existing valid attacks; the last processes
newly completed attacks and writes the final control tables. Control retries
reuse the exact paired inputs under a new attempt ID, preserving seed/reference
matching. Earlier AC-related invalid attempts stay invalid under their original
rule. `controls/` contains raw records, sealed checks, pairing hashes and all
power/clock evidence. No structural control is counted as a live healthy run.

Stage A is now complete: 330 valid attacks and 330 exact paired controls, with
zero attack expectation mismatches and zero control detections/failed checks.
The final `manifest.json` supersedes the runner's preliminary index after all
console streams and control output finish. The read-only finalizer and auditor
retain that preliminary index and verify the complete saved public artifact tree.
See `STATE.md` for final counts, invalid attempts and commands to recheck it.
