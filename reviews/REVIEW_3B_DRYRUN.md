# Stage B dry-run gate — passed

This is the pre-matrix gate in AUTOPILOT Section 4.1, not the completed Phase 3
gate. The full matrix and final phase review remain pending. Git housekeeping is
deferred under the user's instruction to prioritize finishing the project.

- PASS — full pytest: `333 passed, 1 warning in 14.69s` in
  `results/phase3/live-dryrun/validation/pytest-final-dryrun.txt`. The warning is
  the existing Starlette/httpx deprecation. Later report/audit improvements have
  their own targeted test output; full pytest must run again at the phase gate.
- PASS — all six scenarios have three valid matched runs in `suite.json`.
  Each H instance detected each T8/T9/T10 attack: 27/27 observations, with
  separate 3-run denominators per attack and threshold. No dry-run observations
  will be pooled into the full matrix.
- PASS — every T8 latency satisfies its receipt threshold less the approved
  tolerance. Median order is k=2, k=3, k=4. T9 uses signed-heartbeat eligibility
  and valid absence evidence; T10 uses its fixed stall deadline. The approved
  correction and all flags are in `report-v2/gate.json`.
- PASS — quiet and bursty observations raised no records. Jitter false-alarm
  runs by k=2/3/4 were 3/3, 1/3 and 1/3. Every raw record, including the
  unexpected coverage/stall warnings in jitter-r00, is retained and counted.
- PASS — all 54 baseline observations were ND, with their own retained
  references and saved verifier inputs/outputs. No baseline uses witness data.
- PASS — the independent audit verified 18 runs, 5,169 covered events,
  65 signed records, 674 heartbeats and 2,079 checkpoint deliveries.
  Command: `.venv/bin/python -m securetrace.experiments.live_audit --root
  results/phase3/live-dryrun --private var/phase3-live-dryrun --output
  results/phase3/live-dryrun/audit-v1.json`. The audit output is preserved;
  additional verifier replay will use a fresh output path.
- PASS — three independent raw-data spot checks agree: T8/H2 median
  6.005378007888794 s; quiet record count across all instances 0; jitter/H2
  false-alarm runs 3. Command: `.venv/bin/python
  results/phase3/live-dryrun/validation/recompute.py
  results/phase3/live-dryrun`; saved `validation/recomputed-numbers.json`.
- PASS — measured active runtime 848.1586397910432 s, excluding investigation
  pauses. The proportional 30-repetition forecast is 8481.548787920037 s,
  below four hours. Exact results are in `runtime.json`; the forecast is not
  presented as a measured full-matrix duration.
- PASS — no approved attack expectation was changed. T9/T10 k=2 not being
  fastest follows shared coverage/fixed-stall conditions and independent
  scheduling, not a k-dependent silence timer. Jitter service-delay root cause
  is not measured. The initial exclusion of that jitter run for ordinary
  checkpoint timeouts was a harness classification bug: the original raw file
  stays unchanged, its hash-bound adjudication includes every original warning,
  and no replacement run was used. See `adjudications.json`.

The first report version's plotting failure is preserved. Wilson interval
endpoints are exactly zero/all at the mathematical boundaries; regression tests
now cover every count for denominators 1 through 64. The complete report is
`results/phase3/live-dryrun/report-v2/attacks.md` with raw-record tables and charts.

The full matrix starts from a fresh directory. Its actual preflight found AC and
external caffeinate PID 58352 holding both named assertions, so it uses strict
AC mode. Earlier battery-authorized dry runs remain labeled with their waiver.
