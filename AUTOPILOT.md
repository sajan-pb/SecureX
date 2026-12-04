# AUTOPILOT.md — SecureTrace self-driving build and review rules

This file replaces the human-in-the-loop review that happened in chat for Phases 0–3A.
Read it together with AGENTS.md, SPEC.md, docs/EXPERIMENT_DESIGN.md, STATE.md and DEVIATIONS.md.
Priority if files conflict: SPEC.md (scope and claims) > docs/EXPERIMENT_DESIGN.md (experiments) > this file > AGENTS.md (working style).

## 0. What changes now

- You no longer stop after every phase to wait for "next". You run phase → self-review → fix → commit → next phase.
- You STOP only for the items in Section 2 (human-only). Everything else you decide yourself, using the rules here, and record the decision in DECISIONS.md (date, question, choice, reason).
- Being autonomous does NOT relax honesty. Every rule in AGENTS.md still applies: no invented numbers, no editing expectations to match results, no forbidden claims, preserve invalid runs.

## 1. Status of the project (as of 16 Nov 2026)

Done and accepted: Phase 0, 1, 2, Phase 3 Stage A (330 structural runs + 330 paired controls, zero mismatches, commit 71b49d16).
Remaining, in this order:

1. Phase 3 Stage B — live harness, dry run, full matrix
2. Phase 4 — privacy exports (Module 9)
3. Phase 5 — scoring, identity request, recovery drill, risk register
4. Phase 6 — evidence package (core only)
5. Phase 6R — minimal retention simulation (Module 7), lowest priority, first to cut
6. Phase 7 — report support, Windows witness doc, EXPLAIN.md, demo script
7. Phase 8 — report draft and slide outline built only from saved results

## 2. STOP and ask the human ONLY for these

When one of these happens, write the request at the top of HUMAN_NEEDED.md (what, why, exact command or action), commit, and stop. Otherwise keep going.

1. AC power missing, or the caffeinate sleep assertion is not detectable, before or during any LIVE run (Stage B). Never use the battery override for live runs.
2. Anything that must run on the Windows laptop.
3. Human-only fields: approval decisions, approval timing in minutes, the named people for roles (service owner, incident lead, evidence custodian), and anything SPEC.md says a person must judge. Leave a clearly marked `HUMAN_FILL:` field, list it in HUMAN_NEEDED.md, and continue with the rest of the phase. Do not stop the whole phase for these; batch them.
4. A test failure you cannot explain after two real investigation attempts.
5. A required change to SPEC.md scope, to an approved expectation in EXPERIMENT_DESIGN.md, or to the attacker model.
6. A step that would delete or overwrite previously saved results.

## 3. Universal self-review gate (run at the end of EVERY phase)

Write `reviews/REVIEW_<phase>.md` with a PASS/FAIL line for each item and the evidence (command + output excerpt). Fix every FAIL, then re-run the gate. Only a fully PASS gate allows commit and moving on.

1. `pytest -q` is green. Paste the summary line.
2. `git status --short` is clean after commit. `.vscode/`, `.venv/`, `var/` are ignored.
3. `git grep -lE -- '-----BEGIN ([A-Z0-9 ]+ )?PRIVATE KEY-----'` returns nothing; no answer sheet, alias map or raw restricted export is tracked. Match actual PEM headers rather than the instruction's own prose.
4. Every number in any results file, table, chart or doc traces to a saved raw file under results/ with seed, config and run count. Spot-check 3 numbers by recomputing them from raw files with a small script and record the recomputation.
5. No forbidden wording anywhere in code, docs or results: run
   `grep -rniE "tamper-proof|court-admissible|cert-in compliant|proves the event|proves events are true|guarantee(s|d)? completeness" --include=*.md --include=*.py --include=*.csv --include=*.json . | grep -v SPEC.md | grep -v AUTOPILOT.md`
   Any hit outside a "do not say" list is a FAIL.
6. Expected-vs-observed: if this phase has preregistered expectations, list every mismatch. A mismatch is investigated and classified as harness bug / implementation bug / wrong expectation. Wrong expectations are NOT edited; they go to HUMAN_NEEDED.md (Section 2 item 5).
7. A negative control exists for every new detector or denial check (a run where nothing bad happens, which must produce no alert/no denial).
8. STATE.md updated: what passes, what is broken, what is next, exact commands. DEVIATIONS.md updated for every departure from SPEC.md.
9. docs/EXPLAIN.md has a plain-language paragraph for every new module (what it does, what it guarantees, what it does not).
10. Commit with a message naming the phase.

## 4. Phase-specific acceptance criteria

### 4.1 Phase 3 Stage B — live experiments

Follow docs/EXPERIMENT_DESIGN.md v2.1 exactly. The battery override applied to Stage A only.

Power: the human runs `caffeinate -dimsu` in a separate Terminal tab on AC with the lid open. Accept it as the sleep-prevention source if `pmset -g assertions` shows PreventUserIdleSystemSleep and PreventSystemSleep held by a caffeinate process. Save its PID and the assertion output to results/phase3/power/ before every run. If not detectable → Section 2 item 1.

Order:
1. Harness tests first: shim delays match schedule (2 s constant; 2 s + U[-2,2] jitter); the three witness instances (k=2,3,4) receive byte-identical heartbeats and checkpoint candidates; one instance's refusal/timeout cannot stall another; early stop never fires on the first instance's alert; healthy runs use the full 60 s; injected clock jump or lost assertion invalidates the whole matched run; baselines never receive witness observations or the truth file.
2. Dry run: 3 repetitions of T8, T9, T10 and each healthy profile. Save under results/phase3/live-dryrun/.
3. Dry-run self-check — all must hold before the full matrix:
   - For T8 only, every H latency ≥ its receipt threshold (4/6/8 s) minus 0.5 s tolerance for scheduling. For T9 verify signed-heartbeat eligibility and the coverage failure; for T10 verify its fixed 6-second stall deadline. Keep dispatch-to-detection latency for all three. This correction was approved by the user on 16 November; the original counterexamples remain saved.
   - Median latency ordering k=2 ≤ k=3 ≤ k=4 for T8.
   - T8, T9, T10 detected by every H instance in every valid dry-run repetition. A miss must be explained.
   - Quiet-healthy runs raise zero records in every instance.
   - Bursty runs raise no `log_stalled` (events are being checkpointed).
   - Jitter runs MAY raise `silent_source` at k=2 — that is the trade-off, not a bug. Record counts.
   - N1a/N1b/N2 report no detection for T8–T10 with their own evidence.
   - Measured dry-run time and a revised full-matrix estimate are written to results/phase3/live-dryrun/runtime.json.
4. If the dry-run self-check passes and the revised estimate is ≤ 4 hours, run the full 30-repetition matrix. If > 4 hours, reduce to the largest equal repetition count that fits 4 hours, record it in DECISIONS.md and DEVIATIONS.md, and report the actual counts (never pad).
5. Statistics exactly as designed: Wilson 95% for live detection and false-alarm rates with actual denominators; median latency conditional on detection with 10,000-resample bootstrap and the preregistered bootstrap seeds; censored counts reported.
6. Outputs: results/phase3/latencies.csv, false_positives.csv, summary.json, attacks.md (now including T8–T10 for N1a/N1b/N2/H), charts/ with (a) latency by k per attack, (b) false-alarm rate by k per healthy profile — the threshold trade-off curve.

### 4.2 Phase 4 — privacy exports (SPEC Module 9)

- Restricted export: original synthetic records, precise times, direct identifiers, witness references, verification material. Custodian only.
- Minimized export: built from an ALLOWLIST only: case ID, service alias, event category, sequence, time rounded to the minute, witness status, account alias stable only within the case. No free text, emails, client addresses, or proof attachments containing original records.
- Fresh random aliases per case; alias map in custodian-only storage; repeated activity by one account shares an alias within a case and gets independent aliases across cases (test both).
- Access control enforced by an authenticated local server with role tokens (custodian, analyst) plus restrictive file permissions. An analyst using a different CLI flag must still be denied.
- Custodian-signed manifest: case ID, checkpoint reference, export policy version, SHA-256 of the exact minimized file. Analyst-side verification.
- Required tests: analyst denied raw files, alias map, another case's export (each separately); changing one minimized row fails the digest; planted-identifier scanner over the WHOLE analyst-visible bundle including the manifest finds nothing; negative control: custodian access succeeds.
- Approved identity disclosure releases only the requested identity and logs case, requester, reason, approver, time. Also implement a refusal path.

### 4.3 Phase 5 — scoring, drill, risk register

- Score the five SPEC questions for both views across the three fixture cases against the separate answer sheet. Scorer must answer only from the fields present in each view; it must not read the answer sheet or row order hints. Vary the marked account position (already seeded).
- Allowed answer "insufficient evidence" when that is the grounded answer.
- Fill the SPEC submission table: routine answers /12, identity answers /3 before approval, raw identifier values and occurrences by type (email, raw account ID, client address) across every analyst-visible file including manifests, distinct case aliases, remaining linkability (inspect and describe), approval steps and time (`HUMAN_FILL:` for minutes).
- Explain every lost answer and any identifier that escapes the allowlist.
- Apply the declared rule: prefer the view revealing fewer direct identifiers if it preserves the routine answers needed; if it loses an essential answer, name the smallest additional field or escalation that restores it.
- Recovery drill on the outage case: last healthy heartbeat, first gap alert, triage time, service restoration, first verified checkpoint after recovery; compare source signed sequence with collector; identify missing interval; document which events are accounted for; close with owner and remaining uncertainty. Repeat with quiet-healthy source to show no false alarm. Times from real runs; human triage time is `HUMAN_FILL:`.
- Risk register: the three SPEC rows, likelihood and impact (low/medium/high) before and after controls, one sentence of rationale per rating citing a test file or an explicit assumption.
- Policy evidence (SPEC Module 10): one ESSP statement, one ISSP rule with one approved request and one refusal, one SysSP rule with denied-access test results.

### 4.4 Phase 6 — evidence package (core only)

- export.jsonl for the incident range; SHA-256 of that exact file (Part A hash); hash report listing supplementary evidence: Merkle inclusion proofs, signed checkpoint, witness cosignature, witness gap records, chain-of-custody log.
- Incident timeline merging events and witness records with the four classes: definite reporting gap / probable suppression / confirmed tampering (independently verified) / unknown cause. `evidence_unavailable` maps to unknown cause, never suppression.
- Part B left blank. Footer exactly: "Draft — preparation package, not a legal certificate".
- Verifier script that re-checks the whole package from scratch on a clean checkout; run it and save output.
- Skip: RFC 3161/TSA (leave an optional hook), s.63 HTML generator, CERT-In draft generator.

### 4.5 Phase 6R — minimal retention simulation (optional)

Only if everything above is done. Configurable profile (default 180 days, India), fast simulated clock, report retention, integrity and coverage as three separate properties. Skip and record the skip if time is short.

### 4.6 Phase 7 — report support

- docs/WINDOWS_WITNESS.md: exact steps (Python version check — the Mac uses 3.14; confirm the code also runs on 3.11/3.12 by running the test suite under one of them if available, else state not measured), venv, pip install, config file, firewall note, start command, how the Mac points sources and verifiers at it, how to verify the minimized manifest there. Then add a HUMAN_NEEDED.md item for the human to run it and paste output into results/phase7/windows/.
- REPORT_NOTES.md: policy mapping table (ESSP/ISSP/SysSP; GDPR Art. 5(1)(c); DPDP s.8(5) as forward-looking because s.8 commences 13 May 2027; CERT-In Directions and BSA s.63 as "supports workflows" only), limitations from SPEC Section 15, the eight-minute demo script from SPEC Section 14 with exact commands.
- docs/EXPLAIN.md: complete, plus an answer to every viva question in SPEC Section 17 and these extra ones: "why does N1b match N2 on T1–T6?", "couldn't N2 alert on a stale checkpoint?", "why is a failed lookup not counted as suppression?", "why is the witness on a separate machine?", "what does the C2SP comparison actually prove?".
- results/README.md: index of every results file and what it shows.

### 4.7 Phase 8 — report draft and slides outline

- REPORT_DRAFT.md: title, abstract, problem, course mapping (SPEC Section 7), design, threat model, experiments, results tables copied from results files (cite file paths), privacy results, policy and risk, limitations, future work, references from SPEC Section 18. Every number cites its results file.
- Required honest framing:
  - N1b, N2 and H all detect T1–T6; the Merkle log adds compact third-party-verifiable proofs, not extra detection of prefix tampering.
  - The witness's contribution is T7–T10: split view, silent source, dropped events, stalled log.
  - T11b, T12, T13 are stated limitations.
  - Structural repetitions show behaviour across positions, not probabilities.
  - C2SP: signed-note matches the published example; cosignature follows the spec and published examples; full interoperability not measured.
  - Clock offset: receipt-minus-source time is recorded, true offset not measured; detection uses only witness time.
  - Battery override used for Stage A structural runs; state which runs.
- SLIDES_OUTLINE.md: 10–12 slides, one line of content per bullet, which chart goes where.
- Final self-review gate, then write FINAL_STATUS.md: what is done, what is measured, what is not measured, and the full HUMAN_NEEDED.md list.

## 5. Decision rules for common judgment calls

- Ambiguity in SPEC with no safety or scope impact: choose the more conservative/honest option, record in DECISIONS.md, continue.
- A measurement you cannot take: write "not measured" with the reason. Never estimate.
- A test you want to loosen to make it pass: forbidden. Find the cause.
- Runtime pressure: cut in this order — Phase 6R, Phase 8 slides outline, extra charts, structural extension to 100. Never cut negative controls, invalid-run preservation or the self-review gate.
- Two equally good implementations: pick the simpler one the student can explain in a viva.
- If a previous phase's result turns out wrong: fix it, re-run that phase's gate, record in DEVIATIONS.md, and regenerate any downstream results that used it.

## 6. Progress log

Append one line per completed phase to PROGRESS.md: date, phase, commit, gate result, HUMAN_NEEDED count.
