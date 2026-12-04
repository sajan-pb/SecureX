# Autonomous work decisions

## 18 November 2026 — Phase 8 restored before Windows

The user explicitly requested AUTOPILOT Section 4.7 now, superseding the earlier
report/slides cancellation and authorizing a Phase 8 commit. Produce the draft
and outline only from saved results; retain HUMAN_FILL markers for actual Windows
output, student/role names, approval/refusal decisions and minutes, triage and
closure/risk judgments. Do not rerun experiments or fabricate those fields.

Phase 6R status is **SKIPPED**, not done: no retention simulation was implemented
or executed, and retention duration/residency is not measured. It remains the
optional first cut under AUTOPILOT Section 4.5 and the prior runtime-priority
decision. Restoring Phase 8 does not restore Phase 6R.

Historical approved implementation decisions remain in docs/DECISIONS.md.

| Date | Question | Choice | Reason |
|---|---|---|---|
| 2026-11-16 | Do phase boundaries still require “next”? | Follow AUTOPILOT phase order and self-review gates; stop only for its human-only items. | The user explicitly replaced the previous phase-by-phase approval workflow. No phase is declared complete by this change. |
| 2026-11-16 | Must the operator connect AC despite explicitly permitting battery in the same request? | Record the direct user instruction as a new Stage B battery waiver. Do not ask again for charger permission or claim the strict AC preflight passed. | Direct user instructions override local-file restrictions. The actual preflight found battery power, an active idle-sleep assertion and inactive system-wide system-sleep prevention. The live guard has not yet been amended; real sleep/clock monitoring remains required. |
| 2026-11-16 | Does every T8–T10 latency inherit k*2 seconds? | Do not change the protocol or expectations. Stop under AUTOPILOT Section 2 item 5 with executable counterexamples and a proposed correction. | T9 uses coverage eligibility and T10 a fixed stall timer. Applying a heartbeat-silence floor to them conflicts with the approved design. |

| 2026-11-16 | Continue after the concrete latency proposal? | Treat the user’s “continue” as approval of the T8-only latency floor, T9 eligibility and T10 fixed stall timer checks. | This directly follows the requested decision; preserve the prior rule and counterexample evidence in Git and results. |
| 2026-11-16 | Full-matrix repetition count after the dry run? | Run 30 per scenario, serially, with three independent witnesses per matched run. | The saved dry-run forecast is below four hours; the approved reduction rule does not apply. |
| 2026-11-16 | Current power mode for the full matrix? | Start in strict AC mode; preserve the battery waiver on earlier dry runs. | The real preflight found AC and both named assertions held by external caffeinate PID 58352. |
| 2026-11-16 | How to publish combined results without overwriting sealed Stage A files? | Use a fresh versioned combined directory and link it from the results index. | This preserves all original evidence and avoids an unnecessary destructive step. |
| 2026-11-16 | Resume after a brief AC disconnect in T8-r20-a00? | Preserve the invalid strict-mode attempt; resume under the user's existing battery waiver after checking caffeinate. | The later direct instruction already authorizes battery operation. Sleep/wake and clock validity remain mandatory; no new permission or outcome-based exclusion is needed. |
| 2026-11-16 | What to cut after the user asks to finish faster? | Skip optional Phase 6R retention, extra charts and redundant checks; retain mandatory experiments, negative controls and one final gate per phase. | AUTOPILOT lists retention as the first cut. Required measured windows cannot be shortened without changing approved experiments. |
| 2026-11-16 | Old caffeinate exited during bursty-r05? | Preserve the invalid attempt and resume after confirming replacement PID 78157's idle-sleep assertion. | The required sleep-prevention condition was restored; existing valid observations remain usable and no sleep/clock requirement is waived. |
| 2026-11-16 | How to use the remaining live observation time after the request to finish faster? | Prepare independent privacy code while live runs collect; finish phase reviews and acceptance in order, and defer heavy checks until measurement stops. | This removes idle development time without changing experiment schedules, expectations, running service code or required phase gates. |
| 2026-11-16 | Execution mode for frozen privacy fixture schedules? | Exercise genuine production signing, collector and witness code with an explicitly simulated clock and in-process transport; preserve source-only omitted events with authenticated absence evidence. | Module 9 measures disclosure and utility, not latency. Real latency and the required recovery drill remain separate measurements; no simulated timestamp is presented as wall-clock evidence. |
| 2026-11-16 | Secret-scan command matches its own instructions instead of an actual key? | Match complete PEM private-key headers, including optional algorithm/encryption names, rather than the prose phrase. | The original broad pattern returned AUTOPILOT and an old review quoting the command. The corrected scan tests the intended secret boundary and returned no actual private-key headers. No scope or experimental expectation changed. |
| 2026-11-16 | Does a coverage refusal's eligible heartbeat need to equal the latest received counter state? | Verify the signed heartbeat's own sequence claim and require it not to exceed the record's latest state; allow an older grace-eligible heartbeat. | The original equality check in the new offline auditor rejected a genuine omission observation when a newer heartbeat was still inside grace. Production witness behavior was correct; a two-heartbeat regression reproduces it. |
| 2026-11-16 | Can no gap be inferred from an empty redacted observation list? | Require an explicit custodian-signed complete status projection for the frozen window; filter both views to that same window. | Empty evidence alone is insufficient. The projection stays inside the seven allowed columns and carries no raw proofs or identifiers. No attack expectation changes. |
| 2026-11-16 | Five full-matrix T9 attempts dropped a target event signed before filter installation? | Preserve and exclude those protocol-invalid attempts using hash-bound adjudications; coordinate a common first sequence before signing, then replace only the five affected attempts using the existing seed rule. | The frozen procedure explicitly requires installation before the first affected event is signed. All five still detected; exclusion is based on timing evidence, never their detection outcomes. Original run/suite files remain unchanged; the corrected cohort will use a new suite version. |
| 2026-11-17 | The user does not need a report? | Skip Phase 8 report drafting and slides; finish the core software, measurements, evidence package, setup/viva notes and Windows handoff. | Explicit user scope reduction supersedes AUTOPILOT's report task. No REPORT_DRAFT.md or slides are generated. |
| 2026-11-17 | Sleep prevention for the Phase 5 recovery reenactment after the earlier external caffeinate ended outside any active run? | Run the three-minute checker under a temporary harness-owned caffeinate wrapper, verify its actual assertion before services start, retain the existing battery authorization and all clock/sleep checks. | Stage B is sealed and unchanged. This restores measured-run prevention for the recovery drill without changing system preferences or requiring a persistent user Terminal process; the wrapper ends with its child. |
# 17 November 2026 — final scope and workflow

The user explicitly said to stop Git work and do the remaining project work.
No further Git commands or commits are required. Review items about commits and
post-commit cleanliness are waived by this direct instruction; correctness,
measurement and secret checks remain required. Final verification uses a fresh
source-only copy with independently checked source digests rather than completing
a new Git checkout. The user also removed the formal report and slides from scope;
the existing report writer is not executed. Core setup/viva/demo/policy notes and
actual result artifacts remain in scope. Optional retention remains cut.

## 3 December 2026 — close native Windows acceptance

Accept the returned native Windows tests/manifest/LAN/restart evidence after
public-artifact signature, root, proof and record-chain verification. Preserve
initial encoding, copy/setup and connectivity failures; integrate explicit UTF-8
with a regression. Keep setup and planned-restart gap records, and do not pool
this manual functionality check with the seeded attack experiments. Update the
report/brief's Windows status while leaving all human decisions and timings
HUMAN_FILL. No new live experiment or Git housekeeping is needed.

## 4 December 2026 — fresh GitHub publication

The user explicitly discarded the local commit history and waived backups,
superseding the earlier no-Git instruction. The old .git directory was removed;
source and measured files remain on disk. A fresh main branch publishes code,
small test fixtures, selected final results and verified evidence; large raw
run directories, inventories and private runtime data are excluded by .gitignore.
Target: https://github.com/sajan-pb/SecureX.git. Historical commit identifiers
inside measurement manifests remain provenance labels, not new-repository refs.
No measurement or expectation was changed for publication.
