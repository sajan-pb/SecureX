# Eight-minute demonstration commands

This is a planned eight-minute allocation, not a measured rehearsal. Run from
the project root with the existing private Phase 4 data available. Use a fresh
output suffix if var/demo-v1 already exists; never replace earlier evidence.
Saved Phase 3 experiments need not be rerun. No report or slides are required.

## Minutes 0–2: verify evidence and show a reporting gap

```sh
.venv/bin/python scripts/verify_package.py --package results/phase6/package --custodian-public-key results/phase4/authority/custodian.pem
```

Show results/phase6/package/timeline.json and
results/phase5/recovery/drill.md. The package verifies source bytes, proofs,
checkpoint/cosignature, observation chain and custody. A silence record establishes
a reporting gap, not its cause. Unsupported timeline classes remain explicitly
absent. Part B is blank and the preparation footer is visible.

## Minutes 2–4: show minimization and server-enforced denial

In a separate terminal, under the custodian account:

```sh
.venv/bin/python scripts/start_case_server.py --config var/phase4/server.json
```

The saved config uses loopback port 64069. In the demo terminal:

```sh
.venv/bin/python scripts/case_client.py --url http://127.0.0.1:64069 --token-file var/phase4/tokens/case-outage.txt --case case-outage --view minimized --output var/demo-v1/minimized --custodian-public-key results/phase4/authority/custodian.pem
.venv/bin/python scripts/verify_minimized.py --bundle var/demo-v1/minimized --custodian-public-key results/phase4/authority/custodian.pem --case case-outage
.venv/bin/python scripts/case_client.py --url http://127.0.0.1:64069 --token-file var/phase4/tokens/case-outage.txt --case case-outage --view restricted --output var/demo-v1/denied-restricted.json
.venv/bin/python scripts/case_client.py --url http://127.0.0.1:64069 --token-file var/phase4/tokens/case-outage.txt --case case-outage --view alias-map --output var/demo-v1/denied-map.json
```

The last two commands must print authorized=false, HTTP 403 and exit nonzero.
They create no raw/map download. Show the repeated account alias at marked
sequences 6 and 4; no raw email is present. Do not display bearer token files,
the private raw export or the alias map.

## Minutes 4–6: justified identity and cross-machine verification

Sequence 6 is the marked email question in the saved outage question sheet.
Create a request and retain its returned ID:

```sh
.venv/bin/python scripts/identity_request.py --url http://127.0.0.1:64069 --token-file var/phase4/tokens/case-outage.txt request --case case-outage --sequence 6 --reason "Identify the marked outage account for authorized incident follow-up"
```

The human custodian supplies the actual necessity decision, name and time.
Replace the placeholders; do not execute with a fabricated approver:

```sh
.venv/bin/python scripts/identity_request.py --url http://127.0.0.1:64069 --token-file var/phase4/tokens/custodian.txt decide --request-id ACTUAL_REQUEST_ID --approve --approver "ACTUAL_CUSTODIAN_NAME" --reason "ACTUAL_NECESSITY_DECISION"
```

Approved output contains the requested email only and belongs in private storage.
For the refusal demonstration, create a separate request and use --refuse with
the actual refusal reason. A decision cannot be replayed. The already measured
scripted approval/refusal paths are documented in results/phase5/scoring/;
they do not substitute for human judgment or approval minutes.

Show results/phase7/windows/manifest-verification.txt only after it has actually
been captured on Windows. Until then say native Windows execution is not measured;
the Mac 3.12 compatibility output is a different check.

## Minutes 6–8: results, recovery and limitations

Open these saved artifacts:

- results/phase3/complete-v2/attacks.md and its charts: structural detection,
  live threshold trade-off, honest T11b/T12/T13 non-detection and invalid attempts.
- results/phase5/scoring/scoring.md: both routine scores 12/12; minimized identity
  requires escalation; the raw-identifier counts cover the entire visible bundle.
- results/phase5/recovery/drill.md: last receipt, alert, restoration, verified
  checkpoint, six reconciled events and remaining unknown interval.
- docs/RISK_REGISTER.md and REPORT_NOTES.md: proposed roles/policy, linkability,
  same-host administrator limitation and pending human acceptance.

Do not rerun the full experiment matrix for this demonstration. A signature
authenticates signed bytes, not the truth of the event or unseen activity.
