# Policy and demo notes — Phase 8 support

Measured tables must come from the saved phase outputs. The combined Phase 3
table belongs in a fresh versioned directory; do not overwrite accepted Stage A
files. Privacy scoring, real recovery and public package verification are complete;
their exact artifacts are indexed in results/README.md. On 18 November the user
restored Phase 8: REPORT_DRAFT.md and SLIDES_OUTLINE.md are drafted before Windows
checks. Native Windows was accepted on 3 December; see results/phase7/windows/20261203-native/verification.json. Only the actual human fields remain HUMAN_FILL.

## Policy mapping

| Mapping | Project rule | Evidence and boundary |
|---|---|---|
| ESSP | The IT head assigns monitoring responsibility and limits activity disclosure to authorized investigations. | Named service owner, incident lead and custodian are HUMAN_FILL. This is a proposed campus policy statement. |
| ISSP | Open a named case before an analyst receives an export; require a case-specific custodian decision for identity. | Approved/refused software paths and signed custody records; scripted demonstrations are distinguished from pending human judgment and timing. |
| SysSP | Analyst credentials permit only their assigned minimized case. Raw files, alias maps and other cases require denial. | Real server/CLI checks in the Phase 4 output; private filesystem permissions supplement server authorization. |
| GDPR Article 5(1)(c) | Release only fields needed for the fixed triage questions and measure utility lost after minimization. | Compare answer correctness and identifiers across the whole visible bundle. Pseudonyms and timing remain linkable; raw collection/retention need separate justification. [Official text](https://eur-lex.europa.eu/eli/reg/2016/679/oj/eng). |
| DPDP section 8(5), forward-looking | Restrict identifiable originals and mappings; authenticate case access and record justified disclosure. | Educational mapping to reasonable security safeguards, not a claim to satisfy the entire Act. The approved design uses the scheduled 13 May 2027 commencement of section 8; the date is calendar arithmetic from the eighteen-month group in G.S.R. 843(E), not a measured project result. [Act](https://www.meity.gov.in/static/uploads/2024/06/2bf1f0e9f04e6fb4f8fef35e82c42aa5.pdf), [commencement source](https://www.meity.gov.in/static/uploads/2025/11/c56ceae6c383460ca69577428d36828b.pdf). |
| CERT-In Directions | Preserve protected originals and reporting-gap evidence to support retention/reporting workflows. | The prototype does not decide Annexure I applicability or send incident reports. Optional retention simulation is cut; long-term storage and Indian residency are not measured. [Directions](https://www.cert-in.org.in/PDF/CERT-In_Directions_70B_28.04.2022.pdf). |
| BSA section 63 | Hash the exact export, list supplementary verification evidence and preserve custody. | Part B stays blank; footer says preparation package. No legal outcome is established. [Official Act and Schedule](https://www.indiacode.nic.in/indiacode/bitstream/123456789/20063/1/aa202347.pdf). |

The source review retrieved the DPDP Act from MeitY and official indexed
commencement/GDPR/BSA material. Several official full-document URLs timed out or
required browser verification. These notes do not claim a complete fresh legal
review; the approved specification's source links remain supplied. No third-party
legal commentary is treated as the authoritative text.

## Required interpretation of results

N1a is weak by design: a changed whole-file hash is inconclusive during growth.
N1b and N2 detect retained-prefix tampering just as H does; Merkle proofs add
compact third-party verification. The witness's distinctive measurements concern
split views, source silence, dropped signed events and checkpoint stalls.
Structural repetitions cover varied positions, not a distribution of unknown
attacks. Keep T11b, deletion before observation and source-signed false content
as honest limitations. A source signature authenticates bytes rather than truth.

An unavailable lookup remains unknown cause. A valid checkpoint-specific absence
with a signed source claim supports the stated probable-suppression classification,
but delay may also cause it. Preserve healthy false alarms rather than excluding
them. A C2SP cosignature attests checkpoint consistency; source coverage is a
separate custom witness statement.

Signed-note verification matches the published example. Cosignature message
serialization and timestamp envelope were compared to published examples and
reference source; the external Go implementation was not executed. Full
independent cosignature interoperability is not measured. See
`docs/C2SP_REFERENCE.md` for exact comparisons.

## Limitations to retain

- Synthetic tasks measure utility/disclosure for the selected cases. Account
  aliases, service/activity patterns, sequence and minute-level time remain
  linkable, and the restricted store remains sensitive.
- Events removed before signing and false content signed by a compromised source
  are outside the detection boundary.
- Reporting gaps have several possible causes. Recovery does not reconstruct
  activity that no trusted source observed.
- Same-Mac processes share an administrator and resources; separate keys and
  directories do not establish independent control. Native Windows/LAN
  functionality and restart are now verified; independent administration and
  calibrated cross-machine clock error remain unmeasured.
- Absolute lab timings are not production estimates. Invalid runs are retained
  and excluded only under the approved validity rules.
- Desktop/development activity on the shared Mac was not controlled or measured.
  Native delay is retained in observations and is not attributed solely to the
  injected heartbeat jitter.
- Receipt-minus-source time includes delay; true clock offset is not measured.
  Detection timestamps use witness time and the harness records dispatch time.
- Custodian signatures authenticate an export version, not the appropriateness
  of the transformation. Analyst trust in the custodian remains necessary.
- Source records, proofs and signed heads require trusted retained references;
  a record chain alone does not detect deletion of its unretained suffix.
- The package supports evidence preparation workflows. An expert completes
  Part B and the court decides admissibility.

## Eight-minute demonstration

Use saved artifacts for the measured comparison; do not rerun the full matrix.
The demo's timing is a planned allocation, not a measured rehearsal. The command
sheet in `docs/DEMO.md` uses the existing case/configuration paths.

| Demo interval | Show | Command/artifact |
|---|---|---|
| 0–2 min | Healthy checkpoint, then a genuine signed gap record and its limits. | Run `scripts/verify_package.py` with the prepared package and pinned key; open its timeline and saved recovery record. |
| 2–4 min | Minimized timeline, repeated case alias and raw/map denial. | `scripts/start_case_server.py` with the private config; `scripts/case_client.py` with an assigned analyst token and a fresh output path. Repeat with restricted view to show denial. |
| 4–6 min | Case-specific identity request, custodian decision, disclosure record and Windows manifest output. | `scripts/identity_request.py` request/decide; never expose tokens, unrelated identities or the alias map. Show actual Windows verification output when available. |
| 6–8 min | Recovery, measured comparison, remaining risk and policy choice. | Phase 5 scoring/recovery tables and Phase 3 threshold charts; explain the required identity escalation and within-case linkability. |

Exact script flags are documented in `docs/PRIVACY.md` and
`docs/WINDOWS_WITNESS.md`. Actual service URL, marked sequence and request ID come
from the generated case/configuration; placeholders are not evidence of a run.
