# Data included in the GitHub snapshot

The repository publishes source, scripts, tests/vectors, example configurations,
documentation, selected measured results and small verified evidence packages.
The local commit history was discarded at the owner's request before publishing;
commit identifiers inside historical measurement manifests remain provenance
labels and are not promised to resolve in this fresh Git history.

## Included

- `results/phase0/`, `phase1/`, `phase2/`: small reproducibility and signed service
  fixtures, including saved artifacts required by the automated test suite.
- `results/phase3/complete-v2/`: canonical combined comparison, row-level outcomes,
  latency/false-alarm statistics, seeds/configurations and charts.
- Selected structural summaries, control CSV/summary, validation outputs and
  accepted live report/audit summaries and suite metadata.
- `results/phase4/` and `phase5/`: minimized case bundles, access/utility results,
  policy evidence and the saved recovery-drill evidence.
- `results/phase6/`: small incident evidence package and verification outputs.
- `results/phase7/`: compatibility, handoff and accepted native Windows evidence.
- `results/phase8/`: report-generation provenance and historical validation results.

## Excluded from Git, retained locally

Bulky structural/live per-run directories, full verifier snapshots, intermediate
run/code copies, repeated large manifests and root `artifact-index-v*.csv` files
are ignored. The older full-inventory descriptors also remain outside this Git
snapshot. Historical documents may reference those local-only files. The results
index describes the complete original local experiment tree, so not every listed
raw path is promised to exist in a clone.

No external archive has been published or assigned a download link as part of
this cleanup. The repository does not claim that a reader can independently
replay every original raw trial from the included aggregate tables alone.
The experiment code can generate fresh runs; random keys and real scheduling
mean those runs are not byte-identical reproductions of the original live run.

`var/`, virtual environments, databases, credentials, private keys, original
restricted Module 9 exports, case mappings and answer sheets are never included.
Public verification keys are deliberately retained. Users generate their own
private deployment material with the provided provisioning commands.

## Verification available in a clone

After installing requirements, `python -m pytest -q` exercises the source and
included fixtures. The small public evidence package and native Windows cohort
have their own saved verification material. Audits that require excluded full
raw run directories must be run against the complete local dataset or new runs;
their previously saved summaries are historical results, not a fresh audit of
missing inputs.

No experimental outcome, count or expectation was changed to reduce repository
size. The `.gitignore` rules are the authoritative selection for this snapshot.
