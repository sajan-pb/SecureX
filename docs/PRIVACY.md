# Case exports and identity escalation

The custodian verifies source signatures, sequence/hash continuity, log inclusion
and the witness checkpoint/record chain before transforming evidence. An omitted
source event has a different status: its source signature and authenticated
absence observation are retained, without claiming inclusion. Original inclusion
proofs never apply to redacted bytes.

The minimized policy permits exactly case ID, case-local service alias, event
category, sequence, minute-rounded time, projected witness status and case-local
account alias. Witness observations use the same row schema and carry only safe
status information. A fixed question sheet identifies marked sequences; it
contains neither answers nor copied free text. The manifest signs the exact
minimized-file digest, question-sheet digest, case, checkpoint reference and
policy version. Account/service aliases are freshly random per case.
The witness-status column also carries an explicit complete projection of the
frozen case window. No gap is inferred from an empty list without that scope;
observations after the window are excluded from both paired views.

The custodian can call `securetrace.privacy.bundle.reproduce_minimized` with the
private `restricted.json` and `alias-map.json` paths to reproduce the exact file
bytes. The Phase 4 checker compares that result with the signed export before
running the analyst checks. The analyst receives neither private input.

The public outputs are minimized bundles, pinned custodian public key, permission
results and counts. Originals, proof attachments, alias maps, credentials,
restricted answers and the separate answer sheet stay under ignored `var/`.
The actual chosen private/output directories are recorded in the phase checkpoint.
Do not place raw files beside an analyst download.

## Run the local service

After the phase checker has generated a private configuration, start it with:

```sh
.venv/bin/python scripts/start_case_server.py --config var/phase4/server.json
```

The config selects the bind host, port, private root, credential file and
custodian key. Run it under the custodian OS account; files request mode 0600
and directories 0700. Keep analyst users out of that account and private root.
Windows requires explicit directory ACLs instead of relying on POSIX modes.
Bearer tokens represent roles and assigned cases. Use loopback for the local
lab; protect the channel before deploying bearer credentials over another network.

Use the actual URL/port from the private config in these examples:

```sh
.venv/bin/python scripts/case_client.py --url http://127.0.0.1:9400 --token-file var/phase4/tokens/case-outage.txt --case case-outage --view minimized --output var/analyst-download-new --custodian-public-key results/phase4/authority/custodian.pem
.venv/bin/python scripts/verify_minimized.py --bundle var/analyst-download-new --custodian-public-key results/phase4/authority/custodian.pem --case case-outage
```

Changing `--view minimized` to `--view restricted` or `--view alias-map` with
analyst credentials must return a server denial. The same token must be denied
another case. A custodian credential is the positive control. The client writes
only to a fresh destination; it does not replace previous evidence.

## Request a single identity

Use the marked sequence on the case question sheet, not its position in a file:

```sh
.venv/bin/python scripts/identity_request.py --url http://127.0.0.1:9400 --token-file var/phase4/tokens/case-outage.txt request --case case-outage --sequence 2 --reason "Investigate the marked outage event"
.venv/bin/python scripts/identity_request.py --url http://127.0.0.1:9400 --token-file var/phase4/tokens/custodian.txt decide --request-id REQUEST_ID --approve --approver "HUMAN_FILL named custodian" --reason "HUMAN_FILL case-specific necessity decision"
```

Replace the example sequence with the actual marked sequence, REQUEST_ID with
the returned ID, and human fields with the person's actual decision. Use
`--refuse` for an unjustified request. An analyst cannot decide a request or
retrieve the alias map. Each disclosure/refusal is signed and hash-chained and
records case, requester, reason, approver, time and the released fields.
Approval cannot be replayed to obtain a second release from the same request.

The automated scoring checker exercises both paths as **scripted lab
demonstrations**. It does not invent human approval, judgment or minutes.
Those fields remain HUMAN_FILL until the student performs the human step.

## What the measurements mean

The answer-generating process sees one view only. A file-capability check denies
truth and mapping reads. A separate grader reads the answer sheet, permits the
assigned service alias, and scores routine answers separately from exact email
identification. The planted-identifier scanner covers every visible file,
including manifests and decoded event_bytes proof attachments. It is not a
general detector of every possible indirect identifier.

Aliases still link repeated activity inside a case. Service/activity patterns,
sequences and minute-level times remain visible and may identify someone with
outside knowledge. Raw-store collection and retention need separate
justification. Choose the minimized view only if it preserves the routine answers
needed; otherwise request the smallest additional field or justified escalation.
