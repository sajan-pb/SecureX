# SecureTrace

Course project: verifiable incident logs with limited disclosure of personal data.
SecureTrace combines source-signed events, direct signed heartbeats, a Merkle
log and a separately stored witness. It checks retained history and reporting
coverage, and gives investigators a minimized case view with controlled identity
escalation. Signatures establish integrity, not whether event content is true.

The implementation, attack evaluation, privacy comparison, evidence package and
native Windows witness/restart checks are complete. Human submission details,
approval timings and incident judgments remain explicitly marked, rather than
being inferred from scripted demonstrations. See [FINAL_STATUS.md](FINAL_STATUS.md)
and [PROJECT_REPORT_BRIEF.md](PROJECT_REPORT_BRIEF.md).

## Features and results

- Durable source event sequences, previous hashes and separate heartbeat counters.
- Collector signature checks, persisted ordering/replay handling and time-based buffering.
- RFC 9162 inclusion/consistency proofs and signed checkpoints with witness cosignatures.
- Independent source silence, coverage, checkpoint-stall and evidence-availability observations.
- Allowlisted minimized exports, signed manifests, case-scoped access and targeted identity requests.
- Verified incident export, record chain, custody and timeline artifacts.

The [combined attack comparison](results/phase3/complete-v2/attacks.md) reports
the four designs and their limitations. The
[privacy comparison](results/phase5/scoring/scoring.md) measures routine utility
and direct identifier exposure. The [Windows verification](results/phase7/windows/20261203-native/verification.json)
contains the accepted native service/restart evidence.

This GitHub snapshot includes selected results and the small signed fixtures
required by the tests. Large raw run directories, private runtime state and global
inventory files are excluded by `.gitignore`. See
[data availability](docs/DATA_AVAILABILITY.md) for the exact boundary; a saved audit
summary is not a substitute for omitted raw trial files.

## Setup on the Mac

Use Python 3.11 or later and a Git clone of this repository. The full experiment
test suite records `git rev-parse HEAD` for provenance, so it requires a committed
Git checkout. Run from the repository root:

```sh
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python -m pytest -q
```

The requirements install the local package in editable mode. `pymerkle` is
reserved for root-oracle tests; production Merkle code is implemented here.
No Docker, external timestamp service or platform-specific application code is
required. See `STATE.md` for the interpreter and checks actually used.

## Create local keys and fixtures

These commands create new files and refuse to replace existing artifacts:

```sh
.venv/bin/python scripts/generate_keys.py --data-root var --initial-heartbeat-deadline-s 6
.venv/bin/python scripts/generate_fixtures.py --seed 20261114 --output-dir var/fixtures --answer-sheet var/custodian/answer_sheets/answers.json
```

The default registered sources are `login-quiet`, `login-outage` and
`login-omission`. Repeat `--source name` to provision a different source set.
Each source, the log server, witness and custodian receives an independent random
Ed25519 key. Keys are never derived from the fixture seed. Private files request
mode 0600 and newly created directories request mode 0700. Do not commit `var/`.
Do not use an analyst account to run the fixture generator.

The fixture generator creates three cases, a question sheet per case and planned
transport controls. Source records are unsigned at this stage. The separate
answer sheet is expected generator truth, not a record of observed detection.
Schedules and answer sheets are privileged experiment inputs and must never be
exported to an analyst. See `docs/FIXTURES.md` for their meaning.

## Reproduce the Phase 0 check

```sh
.venv/bin/python scripts/check_phase0.py --seed 20261114 --result var/recheck-phase0.json
```

Choose a fresh result filename on subsequent runs. This creates two independent
fixture directories, compares every input and answer-sheet digest, and saves the
seed, configuration, run count, environment and digests. It removes only its own
temporary files. The committed checkpoint is under `results/phase0/`.

## Configuration and process separation

`config/local-log.example.toml` and `config/local-witness.example.toml` use
different ports, keys and SQLite paths. Every `[service]` setting can be
overridden by `SECURETRACE_<UPPERCASE_FIELD_NAME>`. Relative paths are resolved
against the TOML file's directory; without TOML they are relative to the working
directory. Unknown names and invalid settings are rejected. Merely loading
configuration does not create directories, keys or a database.

Documented production timing defaults are a 30-second heartbeat interval,
three missed heartbeats (90 seconds), an initial heartbeat deadline of 90 seconds,
a reorder window of 50 events or 30 seconds, a grace period of 30 seconds and a
checkpoint-stall deadline of 300 seconds. The example local configs use disclosed
shortened lab timings. Registry entries also carry each source's initial
heartbeat deadline; the witness applies it from first registration. The key-generation
command above uses the local six-second deadline.

`scripts/start_log.py` and `scripts/start_witness.py` start the full separate
services. Use fresh Phase 2 data directories; `--phase1` retains the old minimal
mode without migrating or resetting its database.
Windows setup and its one-command start are in `docs/WINDOWS_WITNESS.md`;
native functionality, minimized-manifest and restart verification are saved under
`results/phase7/windows/20261203-native/`. Calibrated cross-machine latency and
independent administration are not measured.

Future claims must use the wording in SPEC Section 6, including: “Proves
integrity, ordering, inclusion and reporting coverage — not truth of content”.
Phase 0 establishes setup reproducibility; Phase 1 additionally verifies signing
and tree consistency. Phase 2 checks reported sequence coverage and preserves signed observations;
these guarantees depend on uncompromised source keys and an independent witness.
