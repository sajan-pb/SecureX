# Phase 3 Stage A — observed structural results

Structural repetitions demonstrate behavior across varied attack positions; they are not a probability estimate.

Each cell is expected → observed counts; pass counts mean agreement with the fixed design,
including expected non-detection. D=detection, ND=no supported detection, P=ingress prevention.
No live runs or probability estimates are included. Evidence for every row is in attacks.csv.

| Attack | N1a | N1b | N2 | H |
|---|---|---|---|---|
| T1 | ND → ND 30/30; pass 30/30 | D → D 30/30; pass 30/30 | D → D 30/30; pass 30/30 | D → D 30/30; pass 30/30 |
| T2 | ND → ND 30/30; pass 30/30 | D → D 30/30; pass 30/30 | D → D 30/30; pass 30/30 | D → D 30/30; pass 30/30 |
| T3 | ND → ND 30/30; pass 30/30 | D → D 30/30; pass 30/30 | D → D 30/30; pass 30/30 | D → D 30/30; pass 30/30 |
| T4 | ND → ND 30/30; pass 30/30 | D → D 30/30; pass 30/30 | D → D 30/30; pass 30/30 | D → D 30/30; pass 30/30 |
| T5 | ND → ND 30/30; pass 30/30 | D → D 30/30; pass 30/30 | D → D 30/30; pass 30/30 | D → D 30/30; pass 30/30 |
| T6 | ND → ND 30/30; pass 30/30 | D → D 30/30; pass 30/30 | D → D 30/30; pass 30/30 | D → D 30/30; pass 30/30 |
| T7 | ND → ND 30/30; pass 30/30 | ND → ND 30/30; pass 30/30 | ND → ND 30/30; pass 30/30 | D → D 30/30; pass 30/30 |
| T11a | ND → ND 30/30; pass 30/30 | ND → ND 30/30; pass 30/30 | ND → ND 30/30; pass 30/30 | P → P 30/30; pass 30/30 |
| T11b | ND → ND 30/30; pass 30/30 | ND → ND 30/30; pass 30/30 | ND → ND 30/30; pass 30/30 | ND → ND 30/30; pass 30/30 |
| T12 | ND → ND 30/30; pass 30/30 | ND → ND 30/30; pass 30/30 | ND → ND 30/30; pass 30/30 | ND → ND 30/30; pass 30/30 |
| T13 | ND → ND 30/30; pass 30/30 | ND → ND 30/30; pass 30/30 | ND → ND 30/30; pass 30/30 | ND → ND 30/30; pass 30/30 |

## Position coverage

| Attack | Unique exercised positions |
|---|---|
| T1 | i: [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16] |
| T2 | i: [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16] |
| T3 | i: [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16]; range starts: [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14] |
| T4 | i: [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16]; 16 directed pairs / 15 distinct swaps |
| T5 | q: [0, 1, 2, 3, 4, 5, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31]; retained rows: [0, 1, 2, 3, 4, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31] |
| T6 | Whole-history rewrite each time; i is recorded but is not a mutation target. |
| T7 | Both fork order parities: [0, 1]; i is metadata, not a mutation target. |
| T11a | i: [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16] |
| T11b | i: [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16] |
| T12 | i: [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16] |
| T13 | i: [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16] |

Invalid attempts: 3. Raw attempts and reasons are preserved in invalid-attempts.json.
Mismatching observed rows: 0.

T11a is prevention at normal ingress; T11b demonstrates a host bypass.
T12/T13 are successful verification outside the signing/truth boundary.
T1–T6 detections in N1b/N2/H concern retained history. N1a changed outputs remain inconclusive.
No witness observation is attributed to a baseline or a non-detection.

Runtime and the 30-to-100 decision are recorded in runtime.json; this report contains measured counts only.
