# SecureTrace — resume the Windows checks

**Completed 3 December 2026.** The returned archive and public verification are
in [results/phase7/windows/20261203-native/](results/phase7/windows/20261203-native/).
Native tests, manifest, LAN witness and restart passed. No further Windows action
is needed; the instructions below preserve the historical continuation procedure.
Do not regenerate existing keys or repeat completed steps.

Prepared 2 December 2026. This guide starts from your actual paused session,
not from a new installation. Follow the steps in order. Blocks labelled
**Windows** go into PowerShell; blocks labelled **Mac** go into Terminal.
Do not type the `PS C:\...>` prompt shown in your previous output.

## Where you stopped

Your pasted Windows output establishes the following:

| Item | Actual result |
|---|---|
| Project directory | `C:\Users\sajan\SecureTrace-Windows-01` |
| Virtual environment | `.venv`, already created |
| Interpreter | Python **3.12.10** |
| Dependency installation | Succeeded, saved exit code **0** |
| Installed package list | Saved as `results\phase7\windows\pip-freeze.txt` |
| Portable test attempt | **84 passed, 1 failed in 8.23 s**, exit code **1** |
| Failed test | `test_published_c2sp_signed_note_example` |
| Failure explanation | The UTF-8 vector file was read without an explicit encoding; its signature-line dash was decoded incorrectly. |
| Windows manifest verification | Not yet performed |
| Windows witness and Mac LAN connection | Not yet performed |

The raw output you pasted in chat is the source for this table. The matching
files should remain in your Windows evidence directory. This failure is not
evidence that signatures are insecure; it is a portability defect in the test's
fixture loading. A passing rerun is still required. The correction below is
an instruction to execute, **not a claim that it has already been applied**.

You do not need to reinstall Python, recreate the virtual environment, extract
the ZIP again, or upgrade pip. Keep the original failed output.

## 1. The last instruction before the pause

The last instruction was to finish the active transcript before closing:

```powershell
Stop-Transcript
```

If you already did this or restarted the laptop, skip it now. If PowerShell
says no transcript is active, that simply means there is nothing left to stop.
The project and environment survive shutdown. No live witness was running at
the point shown in your pasted output.

## 2. Windows: reopen the existing project and start fresh evidence

Power on the Windows laptop, sign in to the same account, and open normal
PowerShell. Use an administrator window only for the firewall step later.

```powershell
$Project = Join-Path $env:USERPROFILE "SecureTrace-Windows-01"
Set-Location $Project
if (-not (Test-Path .\.venv\Scripts\python.exe)) {
    throw "Existing environment not found. Check the project directory."
}
.\.venv\Scripts\python.exe --version

$WindowsEvidenceRoot = Join-Path $Project "results\phase7\windows"
$SessionID = "resume-" + (Get-Date -Format "yyyyMMdd-HHmmss")
$Evidence = Join-Path $WindowsEvidenceRoot $SessionID
if (Test-Path $Evidence) { throw "Evidence destination already exists." }
New-Item -ItemType Directory -Path $Evidence | Out-Null
Start-Transcript -Path "$Evidence\session.txt"
$Evidence
```

Keep this as **Windows window A**. The new subdirectory preserves the original
installation and failed test files. New PowerShell windows do not inherit these
variables; later blocks explicitly reload the values they need.

## 3. Windows: correct the test fixture's UTF-8 loading

The original code in `tests\test_checkpoint.py` contains:

```python
VECTORS = json.loads((Path(__file__).parent / "vectors/c2sp.json").read_text())
```

Only that fixture read needs `encoding="utf-8"`. This changes neither the
published vector, parser, signature checks nor expected test result.
Python's [Path.read_text documentation](https://docs.python.org/3.12/library/pathlib.html#pathlib.Path.read_text)
documents the encoding argument.

Run this whole block in Windows window A. It saves the original test file and
before/after digests in the new evidence folder before making the correction.

```powershell
$env:ST_WINDOWS_EVIDENCE = $Evidence
@'
import hashlib
import json
import os
from pathlib import Path

path = Path("tests/test_checkpoint.py")
evidence = Path(os.environ["ST_WINDOWS_EVIDENCE"])
original = path.read_bytes()
text = original.decode("utf-8")
old = '(Path(__file__).parent / "vectors/c2sp.json").read_text()'
new = '(Path(__file__).parent / "vectors/c2sp.json").read_text(encoding="utf-8")'
if text.count(old) == 1:
    updated = text.replace(old, new).encode("utf-8")
elif text.count(new) == 1:
    updated = original
else:
    raise SystemExit("Unexpected test contents. Stop and share this message.")
with (evidence / "test_checkpoint.before.py.txt").open("xb") as handle:
    handle.write(original)
compile(updated.decode("utf-8"), str(path), "exec")
path.write_bytes(updated)
result = {
    "file": str(path),
    "change": "Explicit UTF-8 decoding for the published C2SP fixture only",
    "before_sha256": hashlib.sha256(original).hexdigest(),
    "after_sha256": hashlib.sha256(updated).hexdigest(),
    "modified_this_attempt": original != updated,
}
with (evidence / "utf8-correction.json").open("x", encoding="utf-8") as handle:
    json.dump(result, handle, indent=2)
print(json.dumps(result, indent=2))
'@ | .\.venv\Scripts\python.exe -
if ($LASTEXITCODE -ne 0) { throw "UTF-8 correction did not complete." }
```

If the script reports unexpected contents, preserve the output and ask for
help; do not remove the failing assertion or alter the vector to force a pass.
This correction must also be reconciled into the Mac repository before final
acceptance; the guide itself does not change that repository's test code.

## 4. Windows: rerun the same portable test subset

```powershell
.\.venv\Scripts\python.exe --version 2>&1 |
    Tee-Object "$Evidence\python.txt"
.\.venv\Scripts\python.exe -m pip freeze |
    Set-Content "$Evidence\pip-freeze.txt"

.\.venv\Scripts\python.exe -m pytest tests\test_merkle.py tests\test_checkpoint.py tests\test_witness.py tests\test_phase2_integration.py -q 2>&1 |
    Tee-Object "$Evidence\pytest-witness.txt"
$TestExit = $LASTEXITCODE
$TestExit | Set-Content "$Evidence\pytest-exit-code.txt"
Write-Host "Test exit code: $TestExit"
if ($TestExit -ne 0) { throw "Tests still fail. Preserve output and stop here." }
```

Success means all selected tests pass and the exit code is `0`. Record the
actual count and duration printed by this run. This is a portable subset, not
the complete Mac evaluation suite. Do not start a new experiment matrix.

## 5. Windows: verify the minimized export and its trust anchor

The already extracted handoff contains the minimized `case-outage` bundle.
The separately transferred `custodian.pem` should be in Downloads. Check it:

```powershell
$CustodianInput = Join-Path $env:USERPROFILE "Downloads\custodian.pem"
if (-not (Test-Path $CustodianInput)) {
    throw "Copy the separately supplied custodian.pem into Downloads first."
}
$ExpectedKeyHash = "86c7ef9b48bd7a4b3bea0dca4171441646f502be92e72d10b0de23088c16113c"
$ActualKeyHash = (Get-FileHash $CustodianInput -Algorithm SHA256).Hash.ToLowerInvariant()
$ActualKeyHash | Set-Content "$Evidence\custodian-fingerprint.txt"
if ($ActualKeyHash -ne $ExpectedKeyHash) {
    throw "Custodian public-key fingerprint mismatch. Stop."
}
New-Item -ItemType Directory -Path results\phase4\authority -Force | Out-Null
if (Test-Path results\phase4\authority\custodian.pem) {
    $ExistingHash = (Get-FileHash results\phase4\authority\custodian.pem -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($ExistingHash -ne $ExpectedKeyHash) { throw "Existing trust anchor differs." }
} else {
    Copy-Item $CustodianInput results\phase4\authority\custodian.pem
}

.\.venv\Scripts\python.exe scripts\verify_minimized.py --bundle results\phase4\analyst\case-outage --custodian-public-key results\phase4\authority\custodian.pem --case case-outage 2>&1 |
    Tee-Object "$Evidence\manifest-verification.txt"
$ManifestExit = $LASTEXITCODE
$ManifestExit | Set-Content "$Evidence\manifest-exit-code.txt"
if ($ManifestExit -ne 0) { throw "Manifest verification failed. Stop here." }
```

The expected output has `verified: true`, `case_id: case-outage`, and SHA-256:

```text
bed94127591c17b6fe4c00eb6137fd4a9baca8722a20f48f5d372cedd3b98e2a
```

These expected values come from `results/phase7/mac-manifest-verification.json`
and the pinned public key. They are not substitutes for the actual Windows
output. The key must be independently transferred and checked, rather than
trusted merely because an export supplies it.

## 6. Both machines: prepare the LAN and identify the addresses

Connect both laptops to the same trusted home/lab Wi-Fi. Keep both awake with
lids open throughout the functional test. This is a native Windows/LAN check,
not another timed attack experiment; no charger request is needed here.

On the **Mac**, open System Settings → Wi-Fi → Details for the connected
network and note the IPv4 address. On **Windows**, run:

```powershell
ipconfig
Get-NetConnectionProfile | Format-Table Name, InterfaceAlias, NetworkCategory
```

Use the active Wi-Fi adapter's IPv4 address. Do not use `127.0.0.1`, a gateway,
VPN address or an address copied from an example. Guest networks may isolate
clients. On a trusted lab network, set the Windows network profile to Private
through Settings → Network & internet → Wi-Fi → the connected network.

In Windows window A:

```powershell
$MacIP = Read-Host "Enter the Mac Wi-Fi IPv4 address"
$WindowsIP = Read-Host "Enter the Windows Wi-Fi IPv4 address"
@{
    mac_ip = $MacIP
    windows_ip = $WindowsIP
    heartbeat_interval_s = 2
    missed_heartbeats = 3
    initial_heartbeat_deadline_s = 120
    checkpoint_stall_s = 10
    purpose = "Manual native Windows LAN functional and restart check"
} | ConvertTo-Json | Set-Content "$Evidence\lan-settings.json"
Get-Date -Format o | Set-Content "$Evidence\windows-clock.txt"
```

Ensure automatic date/time synchronization is enabled on both machines.
This does not measure their true clock difference. Do not report this manual
LAN session as a calibrated cross-machine latency experiment.

## 7. Mac: use the already prepared single-source lab

Open **Mac Terminal A**:

```bash
cd /Users/sajan/securetrace
.venv/bin/python --version
cat var/windows-lab-01/public_keys/sources.json
```

The prepared registry has one source, `windows-check`, with an initial deadline
of 120 seconds. Keep that registry and its keys. Do not rerun key generation
over the existing lab or copy the old three-source experiment registry.
Unstarted registered sources would otherwise correctly trigger silence alerts.

The prepared public transfer folder is:

```text
/Users/sajan/securetrace/var/windows-lab-01/to-windows/mac-public/
    sources.json
    log-server.pem
    sources/windows-check.pem
```

Copy just `mac-public` to the Windows Downloads folder through your trusted USB
or other chosen transfer method. It should become:

```text
C:\Users\sajan\Downloads\mac-public\
```

No source private key, log private key, alias map or answer sheet goes to Windows.
The existing `to-windows/windows-handoff-v1.zip` need not be extracted again.

## 8. Windows: restrict the private directory and generate its own witness key

In Windows window A:

```powershell
$PublicInput = Join-Path $env:USERPROFILE "Downloads\mac-public"
if (-not (Test-Path "$PublicInput\sources.json")) { throw "mac-public is missing." }
New-Item -ItemType Directory -Path var -Force | Out-Null
$Account = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
icacls .\var /inheritance:r /grant:r "${Account}:(OI)(CI)F" "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" |
    Tee-Object "$Evidence\acl-setup.txt"
if ($LASTEXITCODE -ne 0) { throw "Private-directory ACL setup failed." }
New-Item -ItemType Directory -Path var\public_keys -Force | Out-Null
Copy-Item "$PublicInput\sources.json" var\public_keys\sources.json
Copy-Item "$PublicInput\log-server.pem" var\public_keys\log-server.pem
Copy-Item "$PublicInput\sources" var\public_keys -Recurse

.\.venv\Scripts\python.exe scripts\generate_keys.py --data-root var --witness-only
if ($LASTEXITCODE -ne 0) { throw "Witness key setup did not complete. Do not delete existing keys." }
icacls var\witness /T | Tee-Object "$Evidence\witness-directory-acl.txt"
Get-FileHash var\public_keys\witness.pem -Algorithm SHA256 |
    Format-List | Out-File "$Evidence\witness-public-fingerprint.txt"
Copy-Item var\public_keys\witness.pem "$Evidence\windows-witness-public.pem"
Copy-Item var\public_keys\witness.pem "$env:USERPROFILE\Downloads\windows-witness.pem"
```

The ACL command removes inherited grants and grants access to your service
account, SYSTEM and Administrators. Inspect the saved ACL: unexpected explicit
access for ordinary users must be addressed rather than assuming POSIX mode
bits enforce Windows protection. See Microsoft's [icacls documentation](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/icacls).

If a witness key already exists, the generator deliberately refuses to replace
it. Stop and reconcile that existing deployment; do not reset its database or
key. For a later restart, skip provisioning and reuse both.

Copy **only** `Downloads\windows-witness.pem` back to this Mac path:

```text
/Users/sajan/securetrace/var/windows-lab-01/public_keys/windows-witness.pem
```

On Mac Terminal A, compare the resulting fingerprint with Windows:

```bash
shasum -a 256 var/windows-lab-01/public_keys/windows-witness.pem
```

They must match exactly. The Windows private key stays at
`var\witness\keys\private.pem` on Windows. Do not transfer it.

## 9. Windows: create the witness configuration

In window A, using the addresses entered in step 6:

```powershell
if (Test-Path config\windows-witness.toml) {
    throw "A live configuration already exists. Inspect it before continuing."
}
@"
[service]
host = "0.0.0.0"
port = 9100
data_dir = "../var/witness"
key_path = "../var/witness/keys/private.pem"
source_registry_path = "../var/public_keys/sources.json"
log_public_key_path = "../var/public_keys/log-server.pem"
witness_public_key_path = "../var/public_keys/witness.pem"
log_server_url = "http://${MacIP}:9000"
witness_url = "http://${WindowsIP}:9100"
heartbeat_interval_s = 2.0
missed_heartbeats = 3
initial_heartbeat_deadline_s = 120.0
grace_period_s = 1.0
checkpoint_stall_s = 10.0
monitor_interval_s = 0.1
request_timeout_s = 2.0
evidence_retry_count = 2
evidence_retry_delay_s = 0.1
"@ | Set-Content -Encoding ASCII config\windows-witness.toml
Copy-Item config\windows-witness.toml "$Evidence\windows-witness.toml"
$Evidence | Set-Content var\windows-evidence-path.txt
```

Paths are resolved relative to the config directory. The established-source
silence timeout is 2 × 3 = 6 seconds; the first-heartbeat deadline is separately
120 seconds to allow startup. This manual check uses one ordinary witness.

## 10. Windows: permit only the lab Mac through the firewall

Open a separate **administrator PowerShell** window. Enter the actual Mac IP:

```powershell
$MacIP = Read-Host "Enter the Mac Wi-Fi IPv4 address"
$RuleName = "SecureTrace witness lab 01"
if (Get-NetFirewallRule -DisplayName $RuleName -ErrorAction SilentlyContinue) {
    Get-NetFirewallRule -DisplayName $RuleName | Format-List
} else {
    New-NetFirewallRule -DisplayName $RuleName -Direction Inbound -Action Allow -Protocol TCP -LocalPort 9100 -RemoteAddress $MacIP -Profile Private
}
```

If the rule already exists, inspect its address filter before relying on it:

```powershell
Get-NetFirewallRule -DisplayName $RuleName | Get-NetFirewallAddressFilter
```

Keep the firewall enabled. On the Mac, permit the Python log service to receive
connections from the Windows laptop on TCP 9000, using the Mac firewall settings
or the incoming-connection prompt. This is a trusted-LAN lab connection; it does
not establish hardened internet deployment. See Microsoft's [firewall command documentation](https://learn.microsoft.com/en-us/powershell/module/netsecurity/new-netfirewallrule).

## 11. Mac: create configurations for this Windows witness

In Mac Terminal A, replace both placeholder values with the actual addresses:

```bash
cd /Users/sajan/securetrace
export ST_LAB_MAC_IP="REPLACE_WITH_MAC_IPV4"
export ST_LAB_WINDOWS_IP="REPLACE_WITH_WINDOWS_IPV4"
.venv/bin/python - <<'PY'
import ipaddress
import json
import os
from pathlib import Path

base = Path("var/windows-lab-01").resolve()
mac = str(ipaddress.IPv4Address(os.environ["ST_LAB_MAC_IP"]))
windows = str(ipaddress.IPv4Address(os.environ["ST_LAB_WINDOWS_IP"]))
assert (base / "public_keys/windows-witness.pem").is_file(), "Windows public key is missing"
common = {
    "source_registry_path": str(base / "public_keys/sources.json"),
    "log_public_key_path": str(base / "public_keys/log-server.pem"),
    "witness_public_key_path": str(base / "public_keys/windows-witness.pem"),
    "log_server_url": f"http://{mac}:9000",
    "witness_url": f"http://{windows}:9100",
    "heartbeat_interval_s": 2.0,
    "missed_heartbeats": 3,
    "initial_heartbeat_deadline_s": 120.0,
    "grace_period_s": 1.0,
    "checkpoint_stall_s": 10.0,
    "monitor_interval_s": 0.1,
    "request_timeout_s": 2.0,
    "delivery_retry_s": 0.5,
}
log = dict(common, host="0.0.0.0", port=9000,
           data_dir=str(base / "log_server"),
           key_path=str(base / "log_server/keys/private.pem"),
           automatic_checkpoints=True, checkpoint_interval_s=1.0)
source = dict(common, data_dir=str(base / "sources/windows-check"),
              key_path=str(base / "sources/windows-check/keys/private.pem"))
for filename, values in (("log.toml", log), ("source.toml", source)):
    with (base / filename).open("x", encoding="utf-8") as handle:
        handle.write("[service]\n")
        for key, value in values.items():
            handle.write(f"{key} = {json.dumps(value)}\n")
print("Created log.toml and source.toml; no existing configuration was replaced.")
PY
```

If a file exists, preserve it and inspect it; do not overwrite an earlier run's
configuration. An invalid-address message means a placeholder was not replaced.
The `ST_LAB_` names are deliberate: do not invent `SECURETRACE_` variable names,
because that prefix is reserved for validated application settings.

## 12. Mac: start the log and source, leaving each terminal running

Open **Mac Terminal B**:

```bash
cd /Users/sajan/securetrace
.venv/bin/python scripts/start_log.py --config var/windows-lab-01/log.toml 2>&1 | tee -a var/windows-lab-01/log-process.txt
```

Open **Mac Terminal C**:

```bash
cd /Users/sajan/securetrace
.venv/bin/python -u -c 'import json,time
print(json.dumps({"action":"event","event":{"kind":"windows_lan_check","text":"synthetic verification event"}}),flush=True)
while True:
    print(json.dumps({"action":"heartbeat"}),flush=True)
    time.sleep(2)
' | .venv/bin/python scripts/source_agent.py --config var/windows-lab-01/source.toml --source-id windows-check --deliver | tee -a var/windows-lab-01/source-messages.jsonl
```

The source signs one synthetic event and keeps issuing heartbeats. Delivery
retries while the Windows witness is starting. This is quiet-but-healthy source
activity after the initial event. Keep both terminals running through restart.

## 13. Windows: start the witness and capture the first state

Open **Windows window B**, a normal PowerShell:

```powershell
Set-Location (Join-Path $env:USERPROFILE "SecureTrace-Windows-01")
$Evidence = (Get-Content var\windows-evidence-path.txt -Raw).Trim()
.\.venv\Scripts\python.exe scripts\start_witness.py --config config\windows-witness.toml 2>&1 |
    Tee-Object "$Evidence\witness-process-before.txt"
```

Leave window B running. In Windows window A:

```powershell
Test-NetConnection $MacIP -Port 9000 |
    Format-List | Out-File "$Evidence\mac-connectivity.txt"
Start-Sleep -Seconds 15
Invoke-RestMethod http://127.0.0.1:9100/health |
    ConvertTo-Json | Tee-Object "$Evidence\health-before.json"
Invoke-RestMethod http://127.0.0.1:9100/coverage |
    ConvertTo-Json -Depth 30 | Tee-Object "$Evidence\coverage-before.json"
Invoke-RestMethod http://127.0.0.1:9100/records |
    ConvertTo-Json -Depth 30 | Out-File "$Evidence\records-before.json"
Invoke-WebRequest -UseBasicParsing http://127.0.0.1:9100/checkpoint -OutFile "$Evidence\checkpoint-before.note"
```

Check these actual outputs:

- Health identifies role `witness`, phase `2`, `coverage_checks: true`.
- Coverage contains source `windows-check`, an increasing heartbeat counter,
  verified sequence at least `1`, and an accepted checkpoint.
- `/checkpoint` returns a note rather than a 404 response.
- Inspect every record; an uninterrupted healthy startup should not require a
  silence/stall warning. Preserve any warnings and investigate them.

A health response alone is insufficient: coverage, the signed checkpoint and
the cryptographic verification in the next step are also required.

## 14. Mac: verify the actual Windows cosignature and event evidence

In Mac Terminal A, create this small local verification helper. It writes only
to the ignored lab directory and refuses to replace an existing helper:

```bash
cat <<'PY' | .venv/bin/python -c 'from pathlib import Path; import sys; p=Path("var/windows-lab-01/verify-lan.py"); p.open("x",encoding="utf-8").write(sys.stdin.read())'
"""Verify pinned LAN checkpoints, one signed event, coverage and record chains."""
import json
import sys
from pathlib import Path
import httpx
from securetrace.checkpoint.note import verify_checkpoint, verify_cosignature
from securetrace.config import load_settings
from securetrace.crypto import load_public, unb64
from securetrace.merkle.tree import leaf_hash
from securetrace.merkle.verify import verify_inclusion, verify_consistency
from securetrace.records import verify_record_chain
from securetrace.sources.messages import verify_message, ZERO_HASH

phase = sys.argv[1]
assert phase in {"before", "after"}
base = Path("var/windows-lab-01").resolve()
settings = load_settings(base / "log.toml")
out = base / "mac-evidence" / phase
out.mkdir(parents=True, exist_ok=False)
log_key = load_public(settings.log_public_key_path)
witness_key = load_public(settings.witness_public_key_path)
source_key = load_public(base / "public_keys/sources/windows-check.pem")
with httpx.Client(timeout=10, trust_env=False) as client:
    def get(url, endpoint, **params):
        response = client.get(url.rstrip("/") + endpoint, params=params)
        response.raise_for_status()
        return response
    note = get(settings.witness_url, "/checkpoint").text
    cp = verify_checkpoint(note, settings.log_name, log_key)
    verify_cosignature(note, settings.witness_name, witness_key)
    coverage = get(settings.witness_url, "/coverage").json()
    records = get(settings.witness_url, "/records").json()
    verify_record_chain(records["records"], witness_key, settings.witness_name, records["head"])
    lookup = get(settings.log_server_url, "/lookup", src="windows-check", seq=1, size=cp.size).json()
    assert lookup["found"] and lookup["size"] == cp.size
    proof = get(settings.log_server_url, "/proof/inclusion", index=lookup["index"], size=cp.size).json()
    assert proof["size"] == cp.size and proof["index"] == lookup["index"]
    raw = unb64(proof["event_bytes"])
    event = json.loads(raw)
    assert verify_message(event, source_key) == "event"
    assert event["source_id"] == "windows-check" and event["event_seq"] == 1
    assert event["prev_event_hash"] == ZERO_HASH
    assert verify_inclusion(leaf_hash(raw), lookup["index"], cp.size,
                            [unb64(p) for p in proof["path"]], cp.root)
    assert any(row["src"] == "windows-check" and row["seq"] >= 1 for row in coverage["coverage"])
    artifacts = {"coverage.json": coverage, "records.json": records,
                 "lookup.json": lookup, "inclusion.json": proof}
    if phase == "after":
        previous = base / "mac-evidence/before"
        old_note = (previous / "checkpoint.note").read_text(encoding="utf-8")
        old_cp = verify_checkpoint(old_note, settings.log_name, log_key)
        verify_cosignature(old_note, settings.witness_name, witness_key)
        consistency = get(settings.log_server_url, "/proof/consistency",
                          first=old_cp.size, second=cp.size).json()
        assert verify_consistency(old_cp.size, cp.size, old_cp.root, cp.root,
                                  [unb64(p) for p in consistency["proof"]])
        old_coverage = json.loads((previous / "coverage.json").read_text(encoding="utf-8"))
        old_source = next(row for row in old_coverage["sources"] if row["src"] == "windows-check")
        new_source = next(row for row in coverage["sources"] if row["src"] == "windows-check")
        assert new_source["counter"] > old_source["counter"]
        old_records = json.loads((previous / "records.json").read_text(encoding="utf-8"))["records"]
        assert records["records"][:len(old_records)] == old_records
        artifacts["consistency.json"] = consistency
    (out / "checkpoint.note").write_bytes(note.encode("utf-8"))
    for filename, value in artifacts.items():
        (out / filename).write_text(json.dumps(value, indent=2), encoding="utf-8")
    result = {"checkpoint_and_event_verified": True, "phase": phase,
              "checkpoint_size": cp.size, "source_id": "windows-check",
              "verified_event_seq": 1, "witness_record_count": len(records["records"])}
    (out / "verification.json").write_text(json.dumps(result, indent=2), encoding="utf-8")
    print(json.dumps(result, indent=2))
PY
.venv/bin/python var/windows-lab-01/verify-lan.py before
```

Success prints `checkpoint_and_event_verified: true`. This checks the log
signature, independently pinned Windows witness cosignature, signed record
chain, source signature, source/sequence binding and recomputed inclusion leaf.
It also saves the exact public verification material under
`var/windows-lab-01/mac-evidence/before/`.

If verification fails, retain that output directory. Do not delete it to rerun
over the same path; capture the error and use a new attempt directory after the
cause is understood. This helper is a functional check, not a new benchmark or
a replacement for the production witness's every-sequence coverage verification.

## 15. Windows: restart using the same database and key

Keep the Mac source and log running. In Windows window B, press **Ctrl+C** and
wait for shutdown. Then promptly run:

```powershell
.\.venv\Scripts\python.exe scripts\start_witness.py --config config\windows-witness.toml 2>&1 |
    Tee-Object "$Evidence\witness-process-after.txt"
```

Do not rerun key generation, delete SQLite files or change the data directory.
In window A, after restart:

```powershell
Start-Sleep -Seconds 10
Invoke-RestMethod http://127.0.0.1:9100/health |
    ConvertTo-Json | Out-File "$Evidence\health-after.json"
Invoke-RestMethod http://127.0.0.1:9100/coverage |
    ConvertTo-Json -Depth 30 | Tee-Object "$Evidence\coverage-after.json"
Invoke-RestMethod http://127.0.0.1:9100/records |
    ConvertTo-Json -Depth 30 | Out-File "$Evidence\records-after.json"
Invoke-WebRequest -UseBasicParsing http://127.0.0.1:9100/checkpoint -OutFile "$Evidence\checkpoint-after.note"
Get-FileHash var\public_keys\witness.pem -Algorithm SHA256 |
    Format-List | Out-File "$Evidence\witness-public-fingerprint-after.txt"
```

In **Mac Terminal A**:

```bash
.venv/bin/python var/windows-lab-01/verify-lan.py after
```

The helper also checks consistency from the retained pre-restart checkpoint,
increasing heartbeat state, and preservation of the earlier record-chain
prefix. Inspect coverage before/after: verified source progress must not reset.
If restart exceeds the shortened six-second heartbeat threshold, a silence and
resumption record may be legitimate; keep and explain it, rather than deleting
it or claiming the restart was uninterrupted.

## 16. Stop services, close the transcript and return the evidence

First finish all captures. Then stop Windows window B with Ctrl+C, and stop Mac
Terminals C and B with Ctrl+C. Window A:

```powershell
Get-NetFirewallRule -DisplayName "SecureTrace witness lab 01" |
    Format-List | Out-File "$Evidence\firewall-rule.txt"
Get-NetFirewallRule -DisplayName "SecureTrace witness lab 01" |
    Get-NetFirewallAddressFilter | Format-List |
    Out-File "$Evidence\firewall-address-filter.txt"
Get-Date -Format o | Set-Content "$Evidence\windows-finished-at.txt"
Stop-Transcript

$ReturnZip = Join-Path $env:USERPROFILE ("Downloads\SecureTrace-Windows-Results-" + $SessionID + ".zip")
if (Test-Path $ReturnZip) { throw "Return archive already exists." }
Compress-Archive -Path "$WindowsEvidenceRoot\*" -DestinationPath $ReturnZip
$ReturnZip
```

Copy the resulting ZIP back to the Mac Downloads folder and tell the assistant
its filename. It contains original failed output plus the fresh attempt. Do not
send the whole Windows `var` directory: it contains the witness private key.

The Mac-side evidence is still in `var/windows-lab-01/mac-evidence/`, with process
logs alongside it. On final review, copy the relevant **public** evidence into
a new versioned directory under `results/phase7/windows/`, reconcile the UTF-8
test fix into the repository, run the appropriate checks, and update pending
Windows statements. Do not mark Windows complete before reviewing those files.

## 17. If you need another pause

Before live services start: run `Stop-Transcript`, close PowerShell and shut
down normally. Later, repeat step 2 with a fresh session directory; skip completed
provisioning and reuse keys. Preserve all earlier result files.

During the live test: capture state first, stop the witness/source/log with
Ctrl+C, then stop the transcript. Closing a lid while services run interrupts
the test and can create real reporting-gap observations. On resume, retain the
same keys/databases and label it as a new session; do not silently merge it into
an uninterrupted healthy run.

## 18. Completion checklist and troubleshooting

| Required evidence | What to look for |
|---|---|
| Interpreter and dependency list | Actual Python version and `pip-freeze.txt` |
| Portable tests | Passing summary and exit code 0; original failure preserved |
| Test correction | Original file plus before/after hashes; no weakened checks |
| Manifest | Actual verified output, expected case/digest and exit code 0 |
| Trust anchors | Independently matched custodian and Windows witness fingerprints |
| LAN configuration | Actual two IPs and recorded timing settings |
| Windows private storage | Saved and inspected ACL output |
| Live functionality | Health, coverage, signed checkpoint and raw records |
| Cryptographic checks | Mac `before` and `after` verification material/results |
| Restart | Same key, retained checkpoint/coverage/record chain and increasing heartbeat state |
| Traceability | Both process logs, transcripts and preserved failures |

- **`$Evidence` is empty:** you opened a new window. Re-establish it from the
  saved `var\windows-evidence-path.txt` for the existing session, or start a fresh
  session through step 2. Never write new outputs over old filenames.
- **Connection refused / `TcpTestSucceeded: False`:** confirm the service is
  running, actual IPs, correct ports, trusted Private network and firewall scope.
- **Checkpoint 404:** the witness has not accepted one yet. Check log publication,
  key pins, registry, proof API and process logs; do not count health as success.
- **Silence for other sources:** the wrong registry was copied. The dedicated
  lab registers only `windows-check`; preserve the bad attempt before correcting.
- **Any test or verification fails:** keep stdout, stderr and exit codes; share
  them. Do not fabricate successful output or bypass signature/coverage checks.

Once these checks actually pass, the native Windows requirement can be closed.
Human role names, actual approval/refusal decisions and timings, incident
triage/closure judgments and risk acceptance remain separate report inputs.
