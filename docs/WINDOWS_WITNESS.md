# Windows witness preparation

Phase 2 provides portable configuration, key provisioning and the full witness
with durable receipt timers, coverage and signed observations. Native Windows
execution, manifest and restart verification completed on 3 December 2026:
[verification.json](../results/phase7/windows/20261203-native/verification.json).
The returned archive preserves actual Python 3.12.10 output (85 passed in 9.90s),
key/ACL/firewall evidence, checkpoints, coverage and raw records. Initial failures
remain saved; this is a functional check, not a Windows latency experiment.
The steps below are a setup/reproduction reference, not work to repeat now.

## Prepare the environment

Use a separately controlled Windows account and a local directory it owns. Keep
the SQLite database on the laptop, not on an SMB share or a Mac-mounted folder.
Obtain Python 3.11 or later, including pip and venv, and a copy of this repository.
For the same interpreter as the recorded Mac run, consult `STATE.md`.

In PowerShell, from the repository root:

```powershell
py -3 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m pytest tests\test_merkle.py tests\test_checkpoint.py tests\test_witness.py tests\test_phase2_integration.py -q
.\.venv\Scripts\python.exe scripts\generate_keys.py --data-root var --witness-only
Copy-Item config\windows-witness.example.toml config\windows-witness.toml
```

The provisioning command creates only the Windows witness key pair. Never copy
source, log-server or custodian private keys to this laptop. It refuses to replace
existing witness keys. Retain the key and database across restarts.

## Exchange public material and configure the LAN

Copy only the Mac's `var/public_keys/sources.json`, its `sources/` public-key
subdirectory, and `log-server.pem` into the matching Windows `var/public_keys/`
paths. Transfer the Windows `var/public_keys/witness.pem` to the verifier through
a trusted channel. Do not overwrite the Windows witness public key with the Mac
local-demo witness key. Keep identities for those deployments separate.

In `config/windows-witness.toml`, replace the example Mac LAN address in
`log_server_url` and the example Windows address in `witness_url`. Paths may stay
relative to that config file. The wildcard bind host accepts LAN traffic; restrict
Windows Firewall TCP port 9100 to the lab Mac/private network. Permit Mac TCP
port 9000 from the witness and set the Mac log bind host accordingly. Configure
Mac source heartbeats to target the Windows witness directly.

Use the Windows folder Security properties to restrict the witness data/key
directory to its service account and necessary administrators. Restrictive POSIX
modes requested by portable Python code are not Windows ACL enforcement. Keep
ordinary users out of the private directory. Check these permissions on the real
laptop; this step has not been measured remotely.

Keep both clocks synchronized. Production defaults are 30-second heartbeats and
three missed heartbeats (90 seconds). For lab runs set the interval to 2 seconds,
select 2/3/4 missed heartbeats, and record the chosen settings. Copy the source
registry with matching initial deadlines; do not reset them by regenerating keys.

## Start the Phase 2 witness

From the repository root, after configuration and public-key exchange:

```powershell
.\.venv\Scripts\python.exe scripts\start_witness.py --config config\windows-witness.toml
```

In another PowerShell window, check readiness:

```powershell
Invoke-RestMethod http://127.0.0.1:9100/health
```

The expected response identifies phase 2, role `witness` and `coverage_checks`
true. This describes the expected API, not a captured Windows result. The Mac
can submit its signed checkpoints and consistency proofs to `/add-checkpoint`;
the witness saves its last accepted checkpoint in its own SQLite file and
cosigns it with its own key. Source heartbeats go directly to `/heartbeat`.
Stop with Ctrl+C, then restart with the same config and data directory. Do not
regenerate the key. Use a fresh Phase 2 data directory if this laptop previously
ran the minimal Phase 1 service; that database is refused without being reset.
`--phase1` can still open the retained Phase 1 database. The independent timer
starts a deadline for every registry source, including never-started agents.
Check `/records` and `/coverage` for signed observations and retained progress.
Set `evidence_retry_count` for additional retries (one initial request plus N
retries); repeated unavailability remains unknown cause.

## Verify a minimized manifest on Windows

The Mac measurement interpreter is Python 3.14.8. The complete suite also ran
under Python 3.12.13 on this Mac: **394 passed, 1 warning in 20.27s**, saved in
`results/phase7/python312-pytest.txt`; exact package versions are in
`compatibility-environment.json`. This is Mac compatibility evidence, not Windows
execution. Python 3.11 was not measured.
On Windows record the actual interpreter; use 3.12 or 3.14 if available:

```powershell
py -0p
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
if (Test-Path results\phase7\windows) { throw 'Prior Windows evidence exists; choose a fresh output directory.' }
New-Item -ItemType Directory results\phase7\windows
.\.venv\Scripts\python.exe -V 2>&1 | Tee-Object results\phase7\windows\python.txt
.\.venv\Scripts\python.exe -m pytest tests\test_merkle.py tests\test_checkpoint.py tests\test_witness.py tests\test_phase2_integration.py -q 2>&1 | Tee-Object results\phase7\windows\pytest-witness.txt
$LASTEXITCODE | Set-Content results\phase7\windows\pytest-exit-code.txt
```

The complete test suite also contains Mac evaluation guards and POSIX file-mode
checks. Windows ACL inspection is a separate human check; a passing portable
witness subset is not a claim that every Mac-specific experiment ran on Windows.

Copy only `results/phase4/analyst/case-outage/` to the Windows checkout. Transfer
`results/phase4/authority/custodian.pem` through a separate trusted channel and
compare its SHA-256 fingerprint with the Mac copy before trusting it. The public
key is the trust anchor; accepting a key supplied by an untrusted export would
allow that sender to replace both the file and its signature. No original,
answer sheet, source/custodian private key or alias map goes to the analyst.

The Mac public PEM SHA-256 fingerprint is
`86c7ef9b48bd7a4b3bea0dca4171441646f502be92e72d10b0de23088c16113c`.
Compare the exact PEM file bytes; do not compare a differently encoded key.
The expected bundle digest is saved in
`results/phase7/mac-manifest-verification.json`. The handoff ZIP contains code,
portable tests, public Phase 2 fixtures and the minimized outage bundle only.
It deliberately excludes the custodian public key so that this trust anchor is
transferred and checked separately, as described above.

```powershell
Get-FileHash results\phase4\authority\custodian.pem -Algorithm SHA256 | Format-List | Out-File results\phase7\windows\custodian-fingerprint.txt
.\.venv\Scripts\python.exe scripts\verify_minimized.py --bundle results\phase4\analyst\case-outage --custodian-public-key results\phase4\authority\custodian.pem --case case-outage 2>&1 | Tee-Object results\phase7\windows\manifest-verification.txt
$LASTEXITCODE | Set-Content results\phase7\windows\manifest-exit-code.txt
Invoke-RestMethod http://127.0.0.1:9100/health | ConvertTo-Json | Tee-Object results\phase7\windows\witness-health.json
Invoke-RestMethod http://127.0.0.1:9100/coverage | ConvertTo-Json -Depth 20 | Out-File results\phase7\windows\witness-coverage.json
```

The verifier's actual output must report `verified: true`, case-outage and the
digest matching the Mac verification. This is an expected check, not a captured
Windows result. Keep the witness running in the other terminal while collecting
its health/coverage output.

On the Mac, the source and log configurations must target the Windows witness
URL. Configure the log's `witness_public_key_path` with the independently
transferred Windows public key. Set the log bind host to `0.0.0.0` for the LAN
test and restrict its port to the witness. Use a fresh lab data directory for
this deployment, rather than reusing measured local experiment databases. The
existing `config/local-log.example.toml` and `config/local-source.example.toml`
show every required path. The production source's `--deliver --heartbeat-loop`
mode sends heartbeats directly to the configured witness URL.

Copy the complete `results/phase7/windows/` output directory back to the Mac,
including nonzero exits if any, and record both machines' LAN addresses, chosen
thresholds and Windows ACL inspection. Those actual outputs are now captured in
`results/phase7/windows/20261203-native/`; no further Windows action is needed.
Preparation instructions alone would not have supplied that evidence.
