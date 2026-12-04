# Final project status — 3 December 2026

Phase 8 was drafted before Windows, as requested; the native Windows acceptance
amendment is now complete. REPORT_DRAFT.md contains the
measured tables, course/design/threat-model discussion, privacy evaluation,
policy/risk, limitations, future work and SPEC bibliography. SLIDES_OUTLINE.md
contains twelve evidence-linked slide entries with exact chart locations.
The source manifest and content audit are in results/phase8/.

## Completed and measured

Phases 0–6 and Phase 7, including native Windows acceptance, are complete. The report uses the accepted
structural comparison and paired controls, full matched live matrix, privacy
scoring, actual recovery drill and publicly verified evidence package. The
canonical comparison is results/phase3/complete-v2/; original attempts and invalid
runs are preserved. No experiments were rerun to prepare the draft.

The Phase 8 suite passed: **394 passed, 1 warning in 17.31s**
(results/phase8/pytest.txt). The existing warning is Starlette/httpx deprecation.
results/phase8/report-audit-v2.json confirms exact source-table copying and source/
output hashes; recomputed-v2.json independently checks raw-record latency,
healthy alarms and saved privacy grades. Validation-notes.json explains the
preserved initial recomputation schema error. No experiment result changed.

The report states the required limits: N1b/N2/H share retained-prefix detection;
the witness adds split-view and source-reporting observations; T11b/T12/T13 remain
non-detections. Position repetitions are not probability estimates. Same-Mac
processes share an administrator. Source signatures authenticate bytes rather
than content truth; silence does not establish its cause. True clock offset and
full independent C2SP interoperability are not measured. Battery waivers and
per-run evidence are disclosed. The Phase 6 isolated source copy reused installed
dependencies and is not described as a fresh Git checkout.

## Phase 6R — SKIPPED

No retention simulation was implemented or run. Retention duration and Indian
storage residency are **not measured**. The explicit skip is recorded in
DECISIONS.md and DEVIATIONS.md under the optional-extension rule. Restoring the
report does not imply restoring retention, TSA or large performance extensions.

## Full outstanding human list

HUMAN_NEEDED.md now lists only the remaining human submission/decision fields.
These fields are deliberately not fabricated:

- HUMAN_FILL: student/submission details and named service owner, incident lead
  and evidence custodian.
- HUMAN_FILL: justified identity approval and refusal judgments, actual approver,
  reasons, approval steps and elapsed minutes. Existing automated paths are
  scripted lab demonstrations, not a person's decisions or response time.
- HUMAN_FILL: actual triage acknowledgment/time and recovery closure owner/decision,
  with accepted remaining uncertainty.
- HUMAN_FILL: accept or revise the proposed qualitative risk ratings and owners.

Native Windows acceptance is complete. The returned archive and public offline
checks are in `results/phase7/windows/20261203-native/`. Python 3.12.10 passed the
portable subset: **85 passed in 9.90s**, exit 0; the manifest verified with the
pinned custodian key. The Windows witness uses its own key/database and accepted
Mac checkpoints before and after restart. Mac-verified sizes are 749 and 856;
coverage stays at source sequence 1 and the signed chain retains all four records.
These include setup and planned-restart silence/resumption; the initial failures
are preserved. ACL, firewall, addresses and process logs are saved. The public
audit rechecks 856 signed log entries, roots, inclusion/consistency and chains.

The UTF-8 fixture correction is integrated with a regression. The current full
Mac suite passed **395 tests, 1 warning in 17.83s** (`pytest-mac.txt` in that
cohort). No Windows calibrated latency or independent administration is claimed.
No Windows action remains; only the batched human fields above remain pending.
The report is a draft until those fields are supplied, not a source of invented
human decisions. Historical Phase 8 audit files describe the original November
draft; the December native amendment is reviewed separately.

The latest per-file results inventory is results/artifact-index-v4.csv with its
SHA-256 descriptor; prior versions and all historical evidence are preserved. The Phase 8
review is reviews/REVIEW_8.md. The user authorized this Phase 8 commit, superseding
the prior instruction to defer Git work for this checkpoint.
