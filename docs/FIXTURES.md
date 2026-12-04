# Phase 0 fixture contract

The generator version, seed and fixed UTC fixture clock determine the exact
UTF-8 bytes of records, question sheets, schedules and expected answers. These
timestamps are synthetic inputs, not execution timestamps. The generator does
not read the wall clock, sign events or fabricate witness observations. Changing
the generator contract requires a generator-version change and a recorded reason.

Each case has two fictional accounts, repeated activity, reserved
`example.invalid` emails and TEST-NET client addresses. Events are ordered by
their intended source sequence. Account assignment is shuffled and the marked
event occupies a different position in each case. Some paired account questions
are true and some false. No identity answer is encoded in a fixed first row.

`events.jsonl` supplies unsigned source inputs. `schedule.json` describes intended
heartbeat transmissions and fault controls; it is not receipt evidence.
`case.json` supplies the incident window, role labels and five questions without
their answers. `fixture.json` identifies the generator and seed. These are
privileged inputs for future runners, not prebuilt analyst exports.

The quiet case has initial account activity and then no new events while
heartbeats continue. The outage case blocks the source's event and heartbeat
channels from 62 seconds inclusive to 96 seconds exclusive; produced events are
retried at recovery while old heartbeat messages are not replayed. The omission
case directs the collector to omit sequence 4 while direct heartbeats continue.
These are plans. Execution and verification of the controls belong to later phases.

The answer sheet is written outside the complete fixture directory. It contains
expected answers and generator references, with an explicit unobserved status
and empty observation references. It is never passed to either exporter. The
scorer will receive the question sheet and a view first; the answer sheet is used
only to evaluate its answers in Phase 5.

For the gap question, the outage's last pre-outage heartbeat and first blocked
transmission are in the same UTC minute. With each required missed-heartbeat
threshold, its first timeout also lies in that minute. Omission begins in the
minute containing sequence 4. These expected categories are not measured witness
classifications. During the network outage, direct source observations do not
establish a discrepancy with the collected log: the expected answer is
`undetermined`. Later backfill does not prove what the log received during silence.

The answer sheet, all transport controls and all originals stay under custodian
control. There are no export aliases in Phase 0. Phase 4 generates fresh random
case aliases and saves their maps separately; aliases are never seed-derived.
