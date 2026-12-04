# Human actions needed

## Remaining: batched submission details and human judgments

**Native Windows work is complete; no more laptop action is requested.**
The returned evidence, passing tests, verified manifest, key/ACL/firewall captures,
live checkpoints and restart verification are saved under
`results/phase7/windows/20261203-native/`. The public audit passes. Original failures
are preserved; true cross-machine clock offset and independent administration
remain unmeasured. This closes the earlier Windows request.

Fill these together when preparing the final submission; none is inferred from
software timing or scripted decisions:

- HUMAN_FILL: student name, register number, institution/supervisor and submission details.
- HUMAN_FILL: service owner, incident lead and evidence custodian names.
- HUMAN_FILL: justified identity approval and refusal decisions, actual approver,
  reasons, approval steps and elapsed minutes. Existing demonstrations are scripted.
- HUMAN_FILL: actual triage acknowledgment/time, recovery closure owner/decision,
  and accepted remaining uncertainty.
- HUMAN_FILL: accept or revise the proposed qualitative risk ratings and owners.

REPORT_DRAFT.md and PROJECT_REPORT_BRIEF.md now cite actual native Windows
results. They remain drafts only for the human fields above. Optional retention
simulation remains explicitly skipped. No further experiments are requested.

All requests below are historical, superseded or resolved; they are retained
for the decision trail rather than as additional work to repeat.

## Previous checkpoint — superseded

Phase 3 collection and independent review are complete: 180 valid live runs and
zero combined expected/observed mismatches. Phase 4 exports/access checks and Phase 5 scoring passed. The real recovery
drill also passed; the core evidence package is next. No formal report or slides
will be built, as requested. Windows execution and actual role/approval/triage fields will be batched
when their concrete artifacts are ready. There is no pending charger or Git
request; the user's battery waiver remains recorded. Earlier resolved requests
are retained below.

## RESOLVED — Stage B acceptance rule (AUTOPILOT Section 2 item 5)

The user said “continue” on 16 November after the concrete proposal below;
this authorizes the T8-only floor and the T9/T10 protocol-specific checks.

**Requested decision:** approve applying the 4/6/8-second heartbeat latency floor
(with the stated 0.5-second tolerance) to **T8 only**. For T9, verify that the
signed heartbeat is eligible under the 1-second grace rule and that the cited
absence/evidence check fails. For T10, verify the fixed 6-second stall deadline
from the witness's checkpoint-progress/pending-event state. Preserve the approved
attack-dispatch-to-detected_at latency measurement for all three attacks.

**Why:** AUTOPILOT Section 4.1 currently says “Every H latency ≥ its receipt
threshold (4/6/8 s) minus 0.5 s”. The approved experiment design and implemented
witness use those thresholds for source silence only. Coverage refusal (T9)
does not wait for a source to become silent; checkpoint stall (T10) has its own
6-second timer. Enforcing the new blanket floor would require delaying correct
alerts or changing the approved protocol/expectation.

**Evidence:** `tests/test_live_acceptance_contract.py` uses the production witness
with a synthetic clock. Valid T9 absence evidence produces a refusal after 3 s
(2-second modeled delivery plus 1-second grace), at every k. A pending-event T10
example at k=4 produces log_stalled after its correct 6-second deadline. These
are unit-test counterexamples, NOT measured live attack latencies. Healthy
controls produce no records. Saved output:
`results/phase3/live-dryrun/validation/acceptance-contract.txt`.

**Exact response needed:** “Apply the heartbeat latency floor to T8 only; check
T9 eligibility and T10's stall deadline as proposed.” At the blocking checkpoint no expectation had been edited and no live experiment
had started. The approved correction is now recorded in AUTOPILOT.md, and the
authorized dry run is underway; original attack outcomes remain unchanged.

## Recorded power instruction — no charger request

The user's 16 November message explicitly permits battery operation. This takes
precedence over the files' AC-only rule; the override is recorded in DECISIONS.md.
The real preflight found battery power and external caffeinate PID 51272 holding
PreventUserIdleSystemSleep. PreventSystemSleep is listed for that process but
system-wide it is inactive on battery. This is not recorded as an AC/full-system-
sleep preflight pass. The live guard now supports the explicit --allow-battery policy and records its
use for every run. It still requires the external idle-sleep assertion.
Sleep/wake, clock-jump and monitoring checks are not waived.

## Human-only items, now included in the request above

Windows execution and named roles/approval judgments/timings remain pending.
Concrete HUMAN_FILL fields will be collected when their phases are built;
no values or human decisions have been invented.

## Batched human fields — continue automated work first

- Name the service owner, incident lead and evidence custodian.
- Perform the justified identity decision and the refusal judgment; record the
  actual approval steps and elapsed minutes. Existing paths are explicitly scripted
  lab demonstrations, not a measurement of a person's approval.
- Supply actual triage acknowledgment/time and the recovery closure judgment,
  owner and accepted remaining uncertainty. Approve or revise the proposed
  qualitative risk ratings in docs/RISK_REGISTER.md.
- Native Windows service/ACL/manifest output is still needed. Concrete transfer
  and verification artifacts will be listed together when ready.

Do not fill these from automated timing or assume a zero-minute human response.
