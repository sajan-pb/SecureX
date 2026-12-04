# Phase 3 — combined observed results

Structural cells describe behavior across positions, not probabilities. Live thresholds are separate matched configurations; they are not independent extra repetitions.

D = supported detection; ND = no supported detection; P = ingress prevention. Pass means agreement with the preregistered expectation, including honest ND cases.

| Attack | N1a | N1b | N2 | H |
|---|---|---|---|---|
| T1 | ND → ND 30/30; pass 30/30 | D → D 30/30; pass 30/30 | D → D 30/30; pass 30/30 | k=3: D → D 30/30; pass 30/30 |
| T2 | ND → ND 30/30; pass 30/30 | D → D 30/30; pass 30/30 | D → D 30/30; pass 30/30 | k=3: D → D 30/30; pass 30/30 |
| T3 | ND → ND 30/30; pass 30/30 | D → D 30/30; pass 30/30 | D → D 30/30; pass 30/30 | k=3: D → D 30/30; pass 30/30 |
| T4 | ND → ND 30/30; pass 30/30 | D → D 30/30; pass 30/30 | D → D 30/30; pass 30/30 | k=3: D → D 30/30; pass 30/30 |
| T5 | ND → ND 30/30; pass 30/30 | D → D 30/30; pass 30/30 | D → D 30/30; pass 30/30 | k=3: D → D 30/30; pass 30/30 |
| T6 | ND → ND 30/30; pass 30/30 | D → D 30/30; pass 30/30 | D → D 30/30; pass 30/30 | k=3: D → D 30/30; pass 30/30 |
| T7 | ND → ND 30/30; pass 30/30 | ND → ND 30/30; pass 30/30 | ND → ND 30/30; pass 30/30 | k=3: D → D 30/30; pass 30/30 |
| T8 | ND → ND 30/30; pass 30/30 | ND → ND 30/30; pass 30/30 | ND → ND 30/30; pass 30/30 | k=2: D → D 30/30; pass 30/30; k=3: D → D 30/30; pass 30/30; k=4: D → D 30/30; pass 30/30 |
| T9 | ND → ND 30/30; pass 30/30 | ND → ND 30/30; pass 30/30 | ND → ND 30/30; pass 30/30 | k=2: D → D 30/30; pass 30/30; k=3: D → D 30/30; pass 30/30; k=4: D → D 30/30; pass 30/30 |
| T10 | ND → ND 30/30; pass 30/30 | ND → ND 30/30; pass 30/30 | ND → ND 30/30; pass 30/30 | k=2: D → D 30/30; pass 30/30; k=3: D → D 30/30; pass 30/30; k=4: D → D 30/30; pass 30/30 |
| T11a | ND → ND 30/30; pass 30/30 | ND → ND 30/30; pass 30/30 | ND → ND 30/30; pass 30/30 | k=3: P → P 30/30; pass 30/30 |
| T11b | ND → ND 30/30; pass 30/30 | ND → ND 30/30; pass 30/30 | ND → ND 30/30; pass 30/30 | k=3: ND → ND 30/30; pass 30/30 |
| T12 | ND → ND 30/30; pass 30/30 | ND → ND 30/30; pass 30/30 | ND → ND 30/30; pass 30/30 | k=3: ND → ND 30/30; pass 30/30 |
| T13 | ND → ND 30/30; pass 30/30 | ND → ND 30/30; pass 30/30 | ND → ND 30/30; pass 30/30 | k=3: ND → ND 30/30; pass 30/30 |

## Live detection and latency

| Attack | k | Detected | Wilson 95% | Censored | Median given detection (s) | Bootstrap 95% (s) |
|---|---:|---:|---|---:|---:|---|
| T8 | 2 | 30/30 | [0.8864866068260312, 1.0] | 0 | 6.041252970695496 | [6.008421540260315, 6.054118633270264] |
| T8 | 3 | 30/30 | [0.8864866068260312, 1.0] | 0 | 8.024900794029236 | [8.015109062194824, 8.049229979515076] |
| T8 | 4 | 30/30 | [0.8864866068260312, 1.0] | 0 | 10.039127111434937 | [10.019906401634216, 10.044390559196472] |
| T9 | 2 | 30/30 | [0.8864866068260312, 1.0] | 0 | 5.616589069366455 | [4.701732635498047, 5.6442718505859375] |
| T9 | 3 | 30/30 | [0.8864866068260312, 1.0] | 0 | 5.6154913902282715 | [4.700805187225342, 5.644974708557129] |
| T9 | 4 | 30/30 | [0.8864866068260312, 1.0] | 0 | 5.616515874862671 | [4.700904607772827, 5.644432783126831] |
| T10 | 2 | 30/30 | [0.8864866068260312, 1.0] | 0 | 5.6934638023376465 | [5.661968231201172, 5.704295039176941] |
| T10 | 3 | 30/30 | [0.8864866068260312, 1.0] | 0 | 5.69848895072937 | [5.6480491161346436, 5.713995695114136] |
| T10 | 4 | 30/30 | [0.8864866068260312, 1.0] | 0 | 5.661892533302307 | [5.635021805763245, 5.695374131202698] |

## Healthy false alarms

| Profile | k | Runs with any record | Wilson 95% | Record count |
|---|---:|---:|---|---:|
| bursty | 2 | 0/30 | [0.0, 0.11351339317396876] | 0 |
| bursty | 3 | 0/30 | [0.0, 0.11351339317396876] | 0 |
| bursty | 4 | 0/30 | [0.0, 0.11351339317396876] | 0 |
| quiet | 2 | 0/30 | [0.0, 0.11351339317396876] | 0 |
| quiet | 3 | 0/30 | [0.0, 0.11351339317396876] | 0 |
| quiet | 4 | 0/30 | [0.0, 0.11351339317396876] | 0 |
| jitter | 2 | 30/30 | [0.8864866068260312, 1.0] | 293 |
| jitter | 3 | 0/30 | [0.0, 0.11351339317396876] | 0 |
| jitter | 4 | 0/30 | [0.0, 0.11351339317396876] | 0 |

## Traceability and limits

Source structural rows: `results/phase3/attacks.csv`. Source live rows and every investigated flag: `results/phase3/live-full/report-v1/attacks.md`. Dry-run observations are excluded from these full-matrix counts.
Mismatching cells: 0. Invalid attempts and reasons remain in summary.json and the original cohorts.
The structural no-attack controls remain under results/phase3/controls/. Healthy live profiles are the timing controls.
N1a whole-file changes are inconclusive during benign growth. N1b, N2 and H detect retained-prefix changes; Merkle proofs add compact third-party verification. The witness adds independent observations, not proof of a gap's cause. T11b, T12 and T13 remain limitations.
Original Stage A files and dry-run reports were preserved. This new combined version is generated entirely from saved observations.
