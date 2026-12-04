# Native Windows acceptance — 3 December 2026

**Accepted. No further Windows action is required.** This is one manual native
functionality/restart check, not another seeded attack cohort or a Windows-wide
full-suite/latency measurement. All counts below trace to `verification.json`,
the original files in `received/`, or `pytest-mac.txt`.

- Windows PowerShell 5.1, Python 3.12.10; portable subset **85 passed in 9.90s**,
  exit 0. The original **84 passed, 1 failed in 8.23s**, exit 1, is preserved.
- Explicit UTF-8 fixes the published-note fixture loading; its before/after
  digests are checked against the returned original source. The same correction
  plus a regression is now in the Mac repository. The regression first failed
  under a simulated legacy default and then passed. Complete Mac suite:
  **395 passed, 1 warning in 17.83s**, in `pytest-mac.txt`.
- The Windows manifest verifier returned verified=true for case-outage and the
  exact expected minimized-file digest, exit 0. The independent custodian public
  PEM fingerprint was checked. The offline audit repeats signature/digest
  verification against the original public bundle.
- Windows witness: 192.168.1.34:9100, its own key/database/data directory. Mac
  source/log: 192.168.1.36:9000. Configurations, process logs, actual Private-profile
  firewall and private-directory ACL inspection are retained. The ACL lists
  SYSTEM, Administrators and OWNER RIGHTS; POSIX permissions alone are not
  claimed to enforce Windows ACLs.
- The Windows coverage snapshots retain source event sequence **1**, while
  received heartbeat counters increase **729 to 851**. Registered time and key
  persist. Windows checkpoint captures are **729 and 851**; independently fetched
  Mac captures are **749 and 856**. The sizes differ because these are separate
  captures of a growing log. All notes verify against the exported historical
  tree, and both retained before/after relations pass consistency verification.
- The signed chain grows **2 to 4** records without changing its old prefix.
  Reasons are silent_source/source_resumed for setup interruption, then the same
  pair for the planned restart. Resumption reports **695 then 3 skipped heartbeat
  counters**. These are not missing event sequence numbers or proof of attacker
  intent. Do not call this an uninterrupted healthy-run control.

## Files and reproduction

The original ZIP is preserved byte for byte. Archive SHA-256:
`924aba32391e05253b3570d2aac71c5f48c1f5c81165ed140b360381c3968bee`.
Member backslashes were normalized only in the fresh extracted directory;
absolute/traversal/symlink names were rejected. Existing result files were not
replaced. `received/` has all 44 returned files, including failures/transcripts.

`mac/` contains both verified public captures, the original/Terminal process
logs and configurations, helper, and 856 exact signed log entries exported from
the actual retained lab tree. `public-keys/` pins the independently exchanged
source/log/Windows witness keys. No private key, alias map, credential, Module 9
restricted export or answer sheet was copied into this cohort.

```sh
.venv/bin/python results/phase7/windows/20261203-native/audit.py --output var/windows-audit-recheck.json
```

Use a fresh output filename. `verification.json` and `audit-v2.txt` are the
accepted audit. The first audit had an unused, incorrectly named import; its
source/output are retained as `audit-initial.py` and `audit.txt`. Removing it and
using the real manifest verifier changed no native observation. Red/green
fixture-regression outputs are `encoding-regression-before.txt` and
`encoding-regression-after.txt`.

The assistant-launched Mac copies reported No route to host for Windows while
the user's Terminal could reach it with HTTP 200 and Windows bind/firewall
checks were correct. Starting the same Mac services in that Terminal restored
delivery. This narrows the failure to that execution context; its exact OS cause
was not independently established. The source/log keys and databases were kept.

True cross-machine clock offset, calibrated latency, production behavior and
independent administration remain unmeasured. Human approval/refusal minutes,
roles, triage/closure judgments and risk acceptance remain HUMAN_FILL.

Historical November report/source audits retain their original meaning. The
December report amendment is separately reviewed in `reviews/REVIEW_7_WINDOWS.md`
at repository root and bound by this cohort's report-amendment manifest.
