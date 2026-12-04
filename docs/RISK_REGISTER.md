# Qualitative lab risk register

These are analyst judgments for the declared campus scenario, not measured
attack frequencies. The before-control assumption is that a log administrator
can change stored history and that routine analysts otherwise receive originals.
Named owners and approval of these judgments remain HUMAN_FILL. Saved test
outcomes support control behavior; they do not establish production likelihood.

| Risk and owner | Before: likelihood / impact, with rationale | Control | After: likelihood / impact, with rationale | Remaining uncertainty |
|---|---|---|---|---|
| Collector history changes; evidence custodian HUMAN_FILL | High / high. Likelihood is high under the explicit assumption of a hostile administrator with log-key access; impact is high because unverified history can mislead an investigation. | Retained off-host references, verified consistency/proofs, independent witness; T1–T7 and no-attack controls in the Phase 3 comparison. | Low / high. Likelihood of an undetected retained-prefix change is low within the tested attacker model (`tests/test_phase3_summary.py`, `tests/test_structural_harness.py` and saved T1–T7 evidence); impact remains high if trusted references or the witness are also compromised, which is outside that model. | Events deleted before source observation remain unknowable (T12); signed false content remains possible (T13). Low is a qualitative assessment conditional on reference/key separation. |
| Routine export exposes identities; incident lead HUMAN_FILL | High / medium. Likelihood is high when originals containing direct identifiers are routinely distributed; impact is medium under the explicit assumption of a small fictional campus case rather than a large sensitive deployment. | Seven-field allowlist, case-local aliases, scoped authenticated server, whole-bundle identifier scanner and targeted disclosure. | Low / medium. Likelihood of direct identifier release through the tested routine path is low given the allowlist, server/CLI denial and scanner checks (`tests/test_privacy.py`, `tests/test_privacy_scan.py`); impact stays medium because timing and activity patterns can identify people despite those controls. | The analyst trusts custodian policy application. The original store, OS administrator and approved email disclosure remain sensitive. |
| Source stops reporting; service owner HUMAN_FILL | Medium / high. Likelihood is medium under the explicit assumption that ordinary network/process interruptions occur; impact is high because lost visibility can conceal activity during an incident. | Direct signed heartbeats, independent timeout, persisted recovery records, real outage reenactment and quiet-healthy control. | Medium / medium. Likelihood of interruptions stays medium because detection does not prevent them; impact is assessed medium when alerts and signed sequence reconciliation shorten unnoticed loss (`tests/test_witness.py`, `tests/test_phase2_restart_delivery.py` and the Phase 5 recovery evidence). | No record establishes the cause of silence or reconstructs events that no trusted source observed. Actual human triage effectiveness is not measured. |

Do not interpret these ratings as a residual-risk guarantee. Human approval of
the assumptions, operational roles and acceptable residual risks is pending.

Measured control evidence: `results/phase3/complete-v2/attacks.md`,
`results/phase4/summary.json`, `results/phase5/scoring/scoring.json` and
`results/phase5/recovery/drill.md`. These support prototype behavior; the risk
ratings remain explicitly qualitative judgments for human acceptance.
