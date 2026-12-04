# Privacy export measurements

Fixture seed: 20261114. Three cases; one paired export per case.

| Case | Original events | Included | Source-only with absence | Minimized identifier occurrences | Manifest |
|---|---:|---:|---:|---:|---|
| case-quiet | 6 | 6 | 0 | 0 | verified |
| case-outage | 6 | 6 | 0 | 0 | verified |
| case-omission | 6 | 5 | 1 | 0 | verified |

Raw/map/other-case requests and CLI view-switch attempts were denied; authorized analyst and custodian controls succeeded. Exact HTTP/CLI outputs are in summary.json.

Fixture clocks were simulated. These are measured export/permission outcomes, not wall-clock detection latency. Restricted originals, source proofs, aliases, credentials and answer sheet remain in ignored private storage.

A custodian account must own the server storage. An analyst uses scoped credentials over HTTP. Tokens do not protect files from an administrator or the custodian OS account.
