# Phase 3 Stage B self-review — PASS

1. PASS — `.venv/bin/python -m pytest -q`: **394 passed, 1 warning in 16.00s**;
   exact authorized output is `results/phase3/live-full/pytest-gate-authorized.txt`.
   The preserved sandbox-only bind denial was resolved by running with local-port
   permission, without changing the test.
2. PASS — candidate commit `c94b6b3dd`; `git status --short` returned no output.
   `git check-ignore .venv/ var/ .vscode/` returned all three ignored paths.
3. PASS — staged full-tree actual PEM-header scan returned no matches; no tracked
   answer-sheet, alias-map or restricted.json path. Commands: `git grep --cached
   -lE -- '-----BEGIN ([A-Z0-9 ]+ )?PRIVATE KEY-----'` and `git ls-files
   '*answer-sheet*' '*alias-map*' '*restricted.json'`. Private runtime files remain
   in ignored var/. SPEC.md and AGENTS.md have no diff.
4. PASS — raw rows, seeds/configs, archived source and audit/reporter hashes are
   retained. Independent `live-full/recompute-v2.py` using suite-v2 reproduces
   T8/H2 median **6.041252970695496 s**, quiet record count **0**, and jitter/H2
   false-alarm runs **30** (`recomputed-v2.json`). The statistical table agrees.
5. PASS — full `.md/.py/.csv/.json` wording scan saved as
   `live-full/wording-all-files.txt`. All seven hits are the instruction's
   do-not-say list or archived copies of the scan instruction; no result claim.
6. PASS — **62 combined cells, zero expected/observed mismatches**, in
   `complete-v2/summary.json`. All nine live H cells detect 30/30. T9/T10 values
   below a silence threshold and k=2 not always being fastest follow their
   coverage/fixed-stall timers; every flag remains listed. No expectation changed.
   Five T9 timing violations were harness bugs, preserved/excluded independently
   of their successful detections, then replaced using the approved seed rule.
   The two power/assertion invalidations also remain saved. The old suite cannot
   silently re-include an adjudicated attempt.
7. PASS — 330 paired structural no-attack controls remain accepted. Real quiet
   and bursty controls each give zero records over every exact 60-second window.
   Jitter's k=2 false alarms are retained. T9 regressions accept older in-flight
   events and prevent signing the next affected event until every filter is armed.
8. PASS — STATE.md, DEVIATIONS.md and DECISIONS.md distinguish completed results
   from prepared later-phase code. Versioned combined outputs preserve historical
   Stage A files. The authorized battery waiver and all invalid attempts are explicit.
9. PASS — docs/EXPLAIN.md covers all new experiment/preparation modules and the
   required additional viva questions. Windows, source-clock offset, human timing
   and full independent interoperability remain explicitly unmeasured.
10. PASS — phase checkpoint commit `c94b6b3dd` contains code and measured evidence.
    This review/progress entry is finalized in a separate Phase 3 gate commit;
    its post-commit cleanliness is checked before Phase 4 begins.

Independent full audit (`live-full/audit-v1.json`): 180 valid runs, 52,072 covered
events, 571 signed records, 6,745 heartbeats, 20,907 checkpoint deliveries and
120,957 reproduced verifier snapshots. Dry-run observations remain a separate
cohort, with updated report-v3/audit-v3 and all original artifacts preserved.

Later privacy, scoring, recovery and evidence code was prepared while timers ran;
this gate does not declare those phases measured or accepted.
