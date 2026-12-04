# Recovery drill — actual separate processes

Seed 20261114; one 180-second outage reenactment. Wall timestamps below are rendered in Asia/Calcutta (UTC+05:30). Raw epoch seconds and monotonic trace are retained.

| Milestone | Clock owner | Time |
|---|---|---|
| Last healthy heartbeat receipt | witness time.time() | 2026-11-17T08:04:11.478298+05:30 |
| First gap alert | witness time.time() | 2026-11-17T08:04:17.515333+05:30 |
| Restoration dispatch | harness time.time() | 2026-11-17T08:04:47.469242+05:30 |
| First post-recovery checkpoint acceptance | witness time.time() | 2026-11-17T08:04:49.443483+05:30 |
| First checkpoint verification observed | harness time.time() | 2026-11-17T08:04:49.474680+05:30 |

Human triage acknowledgment/time: **HUMAN_FILL**. Restoration was a harness action; it is not a measured human response.

All source sequences [1, 2, 3, 4, 5, 6] have verified signatures, hash continuity and inclusion at the final cosigned checkpoint. Source claim and witness verified coverage both end at 6. The buffered event was retried after restoration. Source_resumed reports 17 skipped heartbeat counters, not skipped event counters.

Coverage is incomplete from the last observed receipt at 2026-11-17T08:04:11.478298+05:30 to receipt resumption at 2026-11-17T08:04:47.477696+05:30. Recovery accounts for preserved signed events; it cannot establish unobserved activity or the cause of a real outage.

The real Phase 3 quiet control cited in summary.json raised zero records. Its preregistered healthy window is sixty seconds; extra captured time is preserved separately.

Closure owner/decision and accepted remaining uncertainty: **HUMAN_FILL**. Raw witness observations, heartbeat bytes, final cosigned note, process logs and power/clock evidence accompany this table. Restricted source payloads and proofs remain in private storage.
