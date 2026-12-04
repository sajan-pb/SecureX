# Approved implementation decisions

These decisions record the user's approval after the initial full-spec review.
They supplement the unchanged specification. Future phases must retain them.

1. Phase 0 reproduces unsigned fixture records, scenario schedules and expected
   answers from a seed. Fresh export aliases arrive in Phase 4. The answer sheet
   remains separate from both exports.
2. Phase 1 implements only the minimal separate-process sign/cosign path needed
   for its checkpoint. Full collector and source-coverage logic stays in Phase 2.
3. Inclusion responses may include exact signed event bytes. Record the extension
   in `DEVIATIONS.md`; verify those bytes against the leaf and source signature.
4. An unreachable, timed-out, errored or malformed log response is
   `evidence_unavailable`, after configurable retries. Persistent unavailability
   remains `unknown cause` and is never automatically upgraded to suppression.
5. `unlogged_events` requires a valid response for a specified checkpoint size,
   a signed source heartbeat claiming the sequence exists, and either a valid
   absent-sequence response or returned bytes failing leaf-hash, signature,
   source or sequence checks. Add unit tests for each failure and success outcome.
6. T7 serves two different checkpoints of the same size to two verifiers. The
   single witness cosigns only one; comparison with its checkpoint exposes the
   conflicting view. Do not add multiple witnesses.
7. Before Phase 3, write `docs/EXPERIMENT_DESIGN.md` and obtain explicit approval.
   The attacker controls the log host, its files, database and log key, but not
   source keys, witness state or verifier references. N1 retains only its last
   off-host whole-file hash; N2 retains only its last off-host signed checkpoint.
   State detection boundaries for each attack without adding baseline assistance.
8. In that design, declare heartbeat interval 2 seconds and missed thresholds
   2, 3 and 4. Each heartbeat's delay is 2 seconds plus a uniform perturbation
   in [-2, +2] seconds. Run 30 distinct seeds per configuration, extending to
   100 only if cheap. Use Wilson intervals for rates and bootstrap intervals
   for latencies. Freeze the bootstrap details and observation windows before runs.
9. Register sources using their public-key registry and start an initial deadline
   per source, so never-seen sources are monitored too. Persist source counters,
   chain hashes, reorder state, witness state and verified coverage across restarts.
10. Commit coverage progress atomically with checkpoint acceptance. Recovery
    records distinguish skipped counters from elapsed time with no skipped counters.
11. Correct the approved sketch gaps listed in `DEVIATIONS.md`, including Merkle
    bounds, reorder expiry, event hash/chain validation and timer initialization.
12. Record collection receipt time minus signed source time as `clock_delta_ms`.
    This includes network delay. True `clock_offset_ms` is not measured; do not
    infer it from a one-way receipt. Approved during Phase 2.
13. Include minimal retention simulation only after Phase 6. It is last priority
    and the first item cut if time is short, with the cut explicitly documented.

The local default is two Mac processes with separate ports, keys and storage.
The same witness code will run on Windows with an independent account/key/store.
Actual Windows execution and manifest verification require the user's second
machine; leave those results unmeasured until its output is available.

14. Phase 3 version 2 reports N1a (spec-literal whole-file hash, weak by design),
    N1b (the same baseline plus retained byte length/prefix rehash), N2 and H
    side by side. N1b receives no other additional help.
15. Vary structural targets/cut points by recorded seed, including boundaries.
    Describe structural repetitions as coverage across positions, not probability
    estimates. T11a/T11b and other version 1 decisions remain approved.
16. For live timing evaluation only, use independent k=2/3/4 witness instances
    with separate keys/databases and shared input schedules/checkpoints, not a
    quorum. T7 uses one witness. Stop after all decisions, keeping the full
    window for undetected cases. Keep 30 repetitions per configuration.
17. Before timed runs, use caffeinate and verify power/assertions; invalidate
    runs with sleep or clock jumps and preserve reasons/evidence. Version 2 is
    a documentation-only review gate; no harness or experiments in this step.
