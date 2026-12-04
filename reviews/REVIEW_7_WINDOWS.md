# Native Windows acceptance review — 3 December 2026

All correctness/evidence checks PASS. Git housekeeping follows the user's
previous explicit deferral recorded in DECISIONS.md; no clean-tree or commit
claim is made. No Windows action or live experiment remains.

1. **PASS — tests.** `.venv/bin/python -m pytest -q`: `395 passed, 1 warning in
   17.83s`, saved in `results/phase7/windows/20261203-native/pytest-mac.txt`.
   Native subset: `85 passed in 9.90s`, exit 0, preserved in the returned session.
2. **PASS under authorized workflow exception — repository state.** The user's
   no-further-Git instruction remains recorded; files are reviewed local changes,
   not claimed committed/clean. No Git mutation is required for native acceptance.
3. **PASS — secrets.** Tracked-header/map/export checks returned no hits;
   `tracked-secret-check.json`. Complete new public-cohort/current-content check
   found no private PEM header; `content-checks.json`. Windows private key and
   SQLite database remain on Windows; public keys and signed synthetic bytes only
   were copied. SPEC.md and AGENTS.md are unchanged.
4. **PASS — provenance and independent recomputation.** Public `audit.py`
   reverified 856 signed log entries and the exact historical checkpoint roots;
   coverage is sequence 1 before/after and counters advance 729 to 851. Signed
   chain lengths are 2 to 4 with the earlier prefix unchanged. Accepted output:
   `verification.json` and `audit-v2.txt`. Archive/hash and before/after source
   correction hashes verify; all original outputs are preserved.
5. **PASS — claims.** Changed current docs/source and returned text were scanned;
   `content-checks.json` has zero forbidden wording hits. The report distinguishes
   native functionality from calibrated latency, full Windows-suite testing and
   independent administration. Human judgments remain HUMAN_FILL.
6. **PASS — failures investigated.** Initial native fixture decoding was a
   locale-default test-loading defect, fixed with explicit UTF-8; no signature
   check/vector was weakened. The original 84-pass/one-failure attempt and
   corrected run remain saved. Background-context connectivity failed while the
   user's Terminal succeeded; same services/state then connected. Exact OS cause
   is unmeasured. Setup and planned-restart silence/resumption records are retained.
   The first offline audit had a wrong unused import, preserved and corrected;
   this changed no native observation. No experiment expectation changed.
7. **PASS — controls.** The new encoding regression first failed with a simulated
   legacy default, then passed after UTF-8 correction. Existing published-note
   positive controls and all checkpoint tests pass. No new detector/denial rule
   was added. This setup/restart session is not called a zero-alarm healthy run.
8. **PASS — state and deviations.** STATE.md, FINAL_STATUS.md, HUMAN_NEEDED.md,
   DECISIONS.md and DEVIATIONS.md reflect native completion and remaining human
   fields. Report, slides and report-AI brief now cite the native evidence; old
   November audit files remain historical snapshots.
9. **PASS — explanation.** docs/EXPLAIN.md records native acceptance and the
   artifact-audit/encoding correction. Windows instructions remain a historical
   reproduction procedure, with a completed banner. No new production module.
10. **PASS under authorized workflow exception — commit.** No commit was made,
    under the explicit Git deferral. This is not a claim that modified/untracked
    files are committed. Correctness, evidence and review requirements passed.

Remaining items are batched student/role details, real approval/refusal decisions
and timings, triage/closure/uncertainty judgment, and qualitative risk acceptance.
Retention remains explicitly skipped; no Windows or new experiment is requested.
