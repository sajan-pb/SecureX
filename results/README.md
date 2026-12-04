# Saved results index

Publication note: `.gitignore` selects a compact subset of this original local
results tree. See [data availability](../docs/DATA_AVAILABILITY.md); full raw run
paths and root global inventories listed historically below are not all included
in a clone. GitHub selection verification is in `phase7/github-publication-20261204/`.

STATE.md is the current phase checkpoint. A result directory is not accepted
merely because preparation code or a process log exists. Original attempts,
failed validation outputs and historical reports are retained alongside later
versions; use the phase's named accepted version.

| Path | What it shows |
|---|---|
| `phase0/reproducibility.json` | Two actually generated seeded fixture trees and their matching digests; no answer sheet is included. |
| `phase1/merkle.json` | Actual Merkle oracle, inclusion and consistency checks. |
| `phase1/c2sp.json` | Exact external example comparisons and interoperability limits. |
| `phase1/healthy-local/`, `phase1/offline-verification.json` | Separate-process signing/cosigning artifacts and public verification. |
| `phase2/live-local/`, `phase2/offline-verification.json` | Actual six observation types, heartbeat/checkpoint exchanges, restart evidence and chain verification. |
| `phase2/refusal-progress-pytest.txt` | Refused checkpoints preserve source coverage; subsequent acceptance rechecks pending sequences. |
| `phase3/attacks.{csv,md}`, `phase3/summary.json` | Accepted historical Stage A structural comparison. These files exclude live runs. |
| `attacks.csv` | Compatibility copy of the historical Stage A CSV; consult the completed combined version for the live comparison. |
| `phase3/controls/controls.{csv,md}` | Every paired structural no-attack control. |
| `phase3/validation/` | Stage A reproducibility audits, sample raw evidence rows, tests and recomputations. |
| `phase3/runs/`, `phase3/controls/runs/` | Structural raw attempts, verifier views, truth separation and preserved invalid runs. |
| `phase3/live-dryrun/` | Separate three-repetition live cohort, including its original observations and versioned reports/audits. It is not pooled with the full matrix. |
| `phase3/live-full/` | Full live cohort: raw signed records per independent witness, timings, schedules, verifier inputs/outputs, process logs and validity evidence. Completion and report version are recorded in STATE.md. |
| `phase3/live-full/suite-v2.json`, `phase3/live-full/report-v1/` | Accepted corrected live index and full per-run report. The original suite predates five procedure exclusions and is preserved as history. |
| `phase3/complete-v2/` | Latest combined four-design comparison, actual intervals, raw evidence references and mandatory charts. `complete-v1/` is an earlier rendering with a duplicated k label. |
| `attacks-full-v1.csv` | Fresh compatibility copy of the complete combined CSV; it preserves the historical `attacks.csv`. |
| `phase3/live-full/audit-v1.json`, `recomputed-v2.json` | Independent signature/proof/coverage/verifier replay audit and three raw-data recomputations. |
| `phase3/live-dryrun/report-v3/`, `audit-v3.json` | Updated dry-run interpretation with exact healthy windows and separate episode/replay counts; older reports and all raw observations remain available. |
| `phase4/summary.json`, `privacy.md` | Actual paired export, real HTTP/CLI permission outcomes and fixture verification. Protocol fixture timestamps are explicitly simulated. |
| `phase4/review-measurements.json`, `filesystem-check.json` | Recomputed denial/authorized/manifest counts, whole-bundle scanner results and actual Mac private-file modes. |
| `phase4/analyst/`, `phase4/authority/` | Three minimized bundles and pinned public custodian key; no original or mapping is included. |
| `phase5/scoring/` | View-only answer grades, direct identifier/alias counts, recommendation, scripted identity-path summary and verified custody head. Restricted answers and raw disclosures stay private. |
| `phase5/recovery/` | Actual three-minute separate-process outage/recovery: raw records, heartbeat bytes, timings, final cosigned note, process logs and clock/power evidence. `reconciliation-v2.json` is the current reconciliation. |
| `phase5/policy-evidence.json`, `review-measurements.json`, `recomputed.json` | Policy-control links and independently retallied scoring/recovery counts. Human judgments/times remain pending. |
| `phase6/package/`, `verification.json`, `recomputed.json` | Exact synthetic incident export, signed hash report, original proofs/cosignature/records, custody and four-class timeline; public verification and independent retally. |
| `phase6/clean-source*.json` | Public verification from an isolated source-only copy, checked import location and source digests; existing dependencies reused, no new Git checkout claimed. |
| `phase7/python312-pytest.txt`, `compatibility-environment.json` | Actual full Mac suite under Python 3.12.13 and exact installed versions; not native Windows evidence. |
| `phase7/mac-manifest-verification.json`, `recomputed.json` | Actual pinned-key manifest verification and independently recomputed handoff digest/fingerprint/counts. |
| `phase7/windows-handoff-v1.zip`, `windows-handoff-v1.json` | Allowlisted code, portable tests, public Phase 2 fixtures and minimized outage bundle for Windows; excludes private state and separately transferred custodian trust anchor. |
| `phase7/windows/20261203-native/` | Accepted native Windows portable tests, pinned manifest, real LAN witness/restart, original returned ZIP, raw records, offline audit and current Mac regression/full-suite output. |
| `artifact-index-v4.csv`, `artifact-index-v4.json` | Fresh inventory after native Windows acceptance; earlier inventories are preserved. |
| `artifact-index-v1.csv`, `artifact-index-v1.json` | Final per-file public-result inventory, byte sizes, SHA-256 digests, artifact roles and index digest; the inventory excludes itself and its descriptor. |
| `phase8/generation.json`, `report-sources-v2.json`, `report-audit-v2.json` | Final draft/slide provenance and exact-table/link/framing checks. v1 generation files and the pre-whitespace-cleanup input remain preserved. No new experiments. |
| `phase8/recompute.py`, `recomputed-v2.json`, `validation-notes.json` | Independent raw-record/scoring spot checks. The empty initial recomputed.json is a preserved validation failure, explained in validation-notes.json; use v2. |
| `phase8/pytest.txt`, `wording-scan.txt`, `source-review.json`, `public-secret-scan.json` | Phase 8 full test gate, wording/secret checks and official legal-source availability; unavailable documents are labeled, not claimed freshly verified. |
| `artifact-index-v2.csv`, `artifact-index-v2.json` | Phase 8 intermediate inventory taken before the final secret-scan JSON finished; preserved, superseded by v3. |
| `artifact-index-v3.csv`, `artifact-index-v3.json`, `phase8/index-notes.json` | Historical November complete inventory including the final scan and prior versions; the current index/descriptor exclude themselves. |
| `phase3/power/`, cohort `clocks/` | Actual assertions/PIDs, power mode, sleep history and host clock monitoring, including invalidation evidence. |
| cohort `code*/`, `provenance*.json`, `environment*.json` | Archived execution source and environment. Later auditor/reporter versions have their own hashes. |
| phase `pytest*.txt`, cohort `validation/` | Test and validation outputs, including first failures and corrected checks. A first failure is not an experiment outcome. |

The versioned SHA-256 artifact index lists every saved result file, its role,
size and digest. `artifact-index-v4.csv` and its descriptor include the native
Windows cohort; prior inventory versions remain preserved. November report
source/hash audits describe their original draft, not the December amendment.

Private keys, source databases, raw Module 9 restricted views, case alias maps,
answer sheets, credentials and restricted identity answers remain under ignored
`var/`; they are not part of this public result tree. Restricted exposure is
reported as counts without publishing identities. Analyst bundles contain only
the allowlisted minimized data, fixed questions and signed manifest.

Structural repetitions cover varied positions and are not detection probability
estimates. Live rates use actual valid denominators; thresholds are matched
configurations, not independent extra repetitions. Undetected/censored results,
false alarms, retry/replay refusals and invalid attempts retain distinct meanings.
