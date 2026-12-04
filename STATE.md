# SecureTrace checkpoint

## GitHub publication snapshot — 4 December 2026

The user explicitly discarded the old local Git history and requested upload to
https://github.com/sajan-pb/SecureX.git. A fresh main branch selects the complete
implementation, tests, required small fixtures, final comparison/verification
outputs and docs. `.gitignore` excludes private runtime, bulky per-run evidence
and global inventories; local files remain on disk. Historical commit references
and raw paths in old manifests belong to the original experiment, as disclosed
in docs/DATA_AVAILABILITY.md. No measurement or expectation was changed.

The exact selected files passed from a separate fresh local Git clone:
**395 passed, 1 warning in 16.57s**. Public package and native Windows audits also
pass there. Results are in `results/phase7/github-publication-20261204/`.
Dependencies were reused, and source imports were confirmed inside the clone.
The earlier plain folder-copy check lacked Git/HEAD for one provenance test;
its failure is preserved, and no test was weakened. Human fields remain pending.

## Latest checkpoint — native Windows accepted, 3 December 2026

Native Windows service, minimized-manifest verification and restart checks are
complete. Canonical evidence: `results/phase7/windows/20261203-native/`; the
returned ZIP and original failed attempts are preserved. `verification.json`
rechecks the pinned signatures, historical roots, inclusion/consistency proofs,
record chains and retained state from public artifacts.

Windows Python 3.12.10: **85 passed in 9.90s**, exit 0. The earlier **84 passed,
1 failed** encoding attempt is retained. Its UTF-8 fixture-loading correction is
now in the repository with a regression that first failed under a simulated
legacy default and then passed. Full Mac suite: **395 passed, 1 warning in
17.83s** (`pytest-mac.txt` in the native evidence directory).

The actual Windows manifest verified, with the independently checked custodian
key. Windows ran its own key/database on 192.168.1.34:9100, with the Mac log/source
on 192.168.1.36:9000. The captured ACL and scoped Private-profile firewall rule
are preserved. Coverage remains at event sequence 1; the registered state and
key persist. Mac-verified checkpoints advance 749 to 856 and the signed record
chain from two to four records. The two silence/resumption pairs belong to the
setup connection interruption and planned restart, not a claimed uninterrupted
healthy run. No Windows latency or independent administration is inferred.

No Windows action remains. Only student/role details and actual human approval,
triage/closure and risk judgments remain in HUMAN_NEEDED.md. Phase 6R stays SKIPPED.
Report/brief updates cite the new native evidence and preserve human placeholders.
Historical phase text below describes the state at that earlier checkpoint.

Recheck without overwriting results:

```sh
.venv/bin/python -m pytest -q
.venv/bin/python results/phase7/windows/20261203-native/audit.py --output var/windows-audit-recheck.json
```

## Prior checkpoint — Phase 8 drafted before Windows, 18 November 2026

The user restored AUTOPILOT Section 4.7 and authorized a Phase 8 commit.
REPORT_DRAFT.md and SLIDES_OUTLINE.md are now generated from saved results;
Windows execution, student/role names, human approval minutes and incident/risk
judgments remain explicit HUMAN_FILL fields. No experiment was rerun. Phase 6R
is SKIPPED, with no retention/residency measurement; DECISIONS.md and DEVIATIONS.md
record that status. The earlier report cancellation below is historical.

Phase 8 full pytest: **394 passed, 1 warning in 17.31s**
(`results/phase8/pytest.txt`). `report-audit-v2.json` validates all seven copied
tables, twelve slides, source hashes, required honest framing and local links.
`recomputed-v2.json` independently reproduces the raw-record latency and healthy
counts and the saved privacy grades. The first recomputation's schema mistake
is recorded in validation-notes.json; no source observation was changed.

Next: only the actual Windows checks and batched human entries at the top of
HUMAN_NEEDED.md. Phase 7's native Windows acceptance remains pending. The report
is a draft with honest missing fields, not a claim that those checks ran.

Exact Phase 8 review commands (use fresh output paths if saving another result):

```sh
.venv/bin/python -m pytest -q
.venv/bin/python results/phase8/audit_report.py
.venv/bin/python results/phase8/recompute.py
```

## Prior checkpoint — automated Mac work complete; native Windows/human fields pending

Phases 0–6 are complete. Phase 7's Mac compatibility, setup/viva/demo/policy notes,
minimized-manifest verification and handoff preparation are complete. Native
Windows execution and the batched human judgments remain unmeasured, so Phase 7
is not fully accepted yet. The concrete request is at the top of HUMAN_NEEDED.md.

Python 3.12.13 full suite: **394 passed, 1 warning in 20.27s**,
`results/phase7/python312-pytest.txt`. Python 3.14.8 Phase 6 gate: **394 passed,
1 warning in 18.38s**. The Mac manifest verifies with the pinned public key.
Its expected exact digest and public PEM fingerprint are saved in phase7/.

No further Git work is performed, at the user's instruction. The public package
also verifies from an isolated source-only copy: imports use the copied src,
all 84 copied source/script digests match, and no private runtime is copied.
The existing dependency environment is reused; this is not described as a new
Git checkout or fresh dependency installation. See phase6/clean-source*.json.
Formal report/slides and optional retention are skipped. No more live matrix
runs are needed. See FINAL_STATUS.md for the finished scope and remaining limits.

## Completed Phase 6

The core package in `results/phase6/package/` verifies with the independently
pinned public custodian key. It contains 63 signed events and 63 inclusion proofs
at checkpoint size 83, one signed witness observation, exact-export SHA-256,
custody, the four-class timeline and a signed supplementary-file hash report.
Part B is blank; classes without supporting evidence are explicitly listed.
Seed 20208000, run_count=1 and source ranges are retained in Part A.

Full pytest: **394 passed, 1 warning in 18.38s** (`results/phase6/pytest.txt`).
`results/phase6/recompute.py` independently retallies 63 events, 63 proofs and one
witness record and rehashes the export. Public package verification also succeeds
from the isolated source copy under the direct no-further-Git instruction.

## Completed Phase 5

Scoring in `results/phase5/scoring/scoring.json` (seed 20261114) gives **12/12
routine answers in both views**; identity answers before approval are 3/3
restricted and 0/3 minimized. All three minimized email questions require
escalation. Restricted exposure is six values / 35 occurrences per identifier
type; minimized exposure is zero. Six account aliases and three service aliases
remain visible across the three cases. The declared recommendation is minimized.

The scripted approval/refusal paths each ran once. Their complete signed custody
chain verifies; raw identity disclosures remain private, with a public retained
head and verification summary. Actual human judgment, names and minutes are
HUMAN_FILL, not measured automated timings.

The actual three-minute recovery drill passed its sleep/clock guard and accounted
for all six source events with signatures, hash continuity and inclusion at the
final cosigned checkpoint (size 79). The witness recorded silence and recovery,
including 17 skipped heartbeat counters. Alert minus last healthy receipt was
6.03703498840332 s. First verified post-recovery checkpoint and precise clock
owners are in recovery/summary.json and drill.md. The real quiet control raised
zero records. Closure/triage judgment remains HUMAN_FILL.

Full pytest: **394 passed, 1 warning in 19.63s** (`results/phase5/pytest.txt`).
`results/phase5/recomputed.json` reproduces the scoring and skipped-counter counts;
policy evidence and the proposed three-row risk register are saved. The current
reconciliation artifact is `recovery/reconciliation-v2.json`: it separates the
exact-note digest from the RFC 9162 root. The earlier file is preserved.

The core evidence package, public verification and Mac compatibility/setup/viva/
demo notes are now complete. **No formal report
or slides will be generated** at the user's request; Phase 8 and optional
retention Phase 6R are skipped.

## Completed Phase 4

The actual Phase 4 run (`results/phase4/summary.json`, seed 20261114) verified
three signed cases before export. All 15 analyst denial checks succeeded, six
authorized controls succeeded, all three analyst manifests verified, and the
changed-bundle control failed as required. Whole-bundle planted email/raw-account/
client-address counts were zero. Private directories are 0700 and raw/map files
0600 on this Mac. Saved mappings reproduce the exact minimized bytes.

Full pytest: **394 passed, 1 warning in 16.93s** (`results/phase4/pytest.txt`).
No expected outcome mismatch. The original stdout mislabeled all 22 checks as
denials; `review-measurements.json` corrects that to 15 denials, six positive
controls and one tamper check without changing the saved original output.

## Completed Phase 3

Phases 0–2 and accepted Stage A remain complete. Stage B has **180 valid matched
live runs**, 30 each for T8, T9, T10, bursty, quiet and jitter. The corrected index
is `results/phase3/live-full/suite-v2.json`; its predecessor is preserved and
rejected by the current reporter because it predates the procedure adjudications.

- All nine H attack/threshold cells detected 30/30, with zero censored runs.
  All baseline attack observations were ND using their own references.
- Quiet and bursty each raised zero records in all three instances. Jitter
  false-alarm runs were 30/30 at k=2 and 0/30 at k=3 and k=4; the fixed windows
  are exactly sixty seconds from each witness's first source registration.
  Raw records, replay refusals and detector episodes are reported separately.
- Seven invalid attempts are preserved: one strict AC loss, one lost external
  caffeinate assertion and five T9 procedure races. The latter all detected but
  dropped an event signed before filter installation. They were excluded by
  hash-bound procedure review, then replaced with unused mod-224-preserving seeds.
  The corrected barrier/filter regression and per-replacement procedure checks pass.
- Independent audit: 52,072 covered signed events, 571 signed records, 6,745
  heartbeat messages, 20,907 checkpoint deliveries and 120,957 reproduced verifier
  snapshots across all 180 valid runs (`live-full/audit-v1.json`). No truth file
  was available to the verifiers. T9 first-drop signatures and timing were checked.
- Combined structural/live comparison: **62 cells, zero expectation mismatches**.
  Latest table/CSV/summary/charts: `results/phase3/complete-v2/`. The historical
  Stage A root files remain unchanged; `results/attacks-full-v1.csv` is a fresh
  compatibility copy of the combined CSV. See `results/README.md`.
- Active collection runtime, including invalid attempts and excluding investigation
  pauses: 8617.490735967993 seconds, from the corrected suite/runtime report.
- Full pytest: **394 passed, 1 warning in 16.00s** in
  `results/phase3/live-full/pytest-gate-authorized.txt`. The warning is the existing
  Starlette/httpx deprecation. An additional sandbox-only port denial is preserved
  in `pytest-gate.txt`; the authorized rerun passes without changing a test.
- Independent three-number recomputation agrees with the report: T8/H2 median
  6.041252970695496 s, quiet records 0, jitter/H2 false-alarm runs 30.
  Exact source is `live-full/recomputed-v2.json` and its saved recomputation script.

The refreshed dry-run report is `live-dryrun/report-v3/`, with audit-v3 verifying
all 11,952 snapshots. It remains a separate cohort. Correcting the fixed-window
cutoff changed the dry-run k=2 raw within-window count to 29; all original records
remain saved. Binary verdicts and the approved dry-run gate are unchanged.

The user explicitly permitted battery operation. Real external caffeinate,
sleep/wake, assertion and clock monitoring remained required. No production
service acquired Mac-specific power code. Every checker-owned live process has
stopped; the user's external caffeinate process is not managed by these scripts.

## Remaining work

Only native Windows verification and batched human-only role/approval/triage/
closure fields remain. Phase 8 report/slides and optional Phase 6R retention are
skipped by direct user instruction. HUMAN_NEEDED.md contains the concrete request.
Prepared Windows code alone is not a completed cross-machine measurement.

No known unresolved Phase 0–3 correctness failure. Native Windows/LAN execution,
true source clock offset, production timing, broad interoperability and human
judgment/timing remain unmeasured. Same-Mac processes share an administrator.
SPEC.md and AGENTS.md remain unchanged.

## Exact commands

Use fresh output paths for audits and reproductions; never overwrite saved results.

```sh
.venv/bin/python -m pytest -q
.venv/bin/python -m securetrace.experiments.live_audit --root results/phase3/live-full --private var/phase3-live-full --suite-name suite-v2.json --output var/live-audit-recheck.json
.venv/bin/python results/phase5/recompute.py
```

Service/process tests and live checkers need permission to bind local ports in a
restricted execution environment. The final audit uses public artifacts plus
stopped witness databases only to export already-verified coverage evidence.
