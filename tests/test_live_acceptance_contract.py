"""Check timing-rule compatibility using synthetic clocks, not live experiments.

Coverage refusal is driven by eligible signed evidence; log stall uses its own
fixed timer. Neither inherits the configurable source-silence timeout.
"""

from dataclasses import replace
import json

import pytest

from tests.phase2_support import Clock, EvidenceLog, lab, reasons
from securetrace.witness.store import Refusal


@pytest.mark.parametrize('missed', [2, 3, 4])
def test_t9_coverage_refusal_does_not_wait_for_heartbeat_silence_threshold(tmp_path, missed):
    settings, source = lab(tmp_path)
    settings = replace(settings, missed_heartbeats=missed, grace_period_s=1)
    log, clock = EvidenceLog(settings), Clock()
    witness = log.witness(clock)
    try:
        witness.add_checkpoint(log.note(), [])
        dispatch = clock()
        source.event({'example':'dropped after signing'})
        heartbeat = source.heartbeat()
        clock.advance(2)  # Approved constant network delay, synthetic clock only.
        witness.heartbeat(heartbeat)
        clock.advance(1)  # Approved grace period; next candidate audit.
        with pytest.raises(Refusal, match='unlogged_events'):
            witness.add_checkpoint(log.note(), [])
        record = witness.records()['records'][0]['body']
        latency = record['detected_at'] - dispatch
        assert record['reason'] == 'unlogged_events'
        assert record['failure'] == 'valid_absence_response'
        assert latency == 3
        assert latency < settings.heartbeat_timeout_s - .5
        print(json.dumps({'case':'T9', 'k':missed, 'synthetic_elapsed_s':latency,
                          'autopilot_floor_s':settings.heartbeat_timeout_s-.5,
                          'live_measurement':False}))
    finally:
        witness.close()


def test_t10_stall_uses_six_seconds_not_k4_eight_second_silence_threshold(tmp_path):
    settings, source = lab(tmp_path)
    settings = replace(settings, missed_heartbeats=4, grace_period_s=1)
    log, clock = EvidenceLog(settings), Clock()
    witness = log.witness(clock)
    try:
        witness.add_checkpoint(log.note(), [])
        source.event({'example':'pending at checkpoint freeze'})
        witness.heartbeat(source.heartbeat())
        dispatch = clock()
        for _ in range(3):
            clock.advance(2)
            witness.heartbeat(source.heartbeat())
            witness.tick()
        assert reasons(witness) == ['log_stalled']
        record = witness.records()['records'][0]['body']
        latency = record['detected_at'] - dispatch
        assert latency == settings.checkpoint_stall_s == 6
        assert latency < settings.heartbeat_timeout_s - .5
        print(json.dumps({'case':'T10', 'k':4, 'synthetic_elapsed_s':latency,
                          'autopilot_floor_s':settings.heartbeat_timeout_s-.5,
                          'live_measurement':False}))
    finally:
        witness.close()


@pytest.mark.parametrize('missed', [2, 3, 4])
def test_healthy_coverage_and_heartbeats_do_not_raise_records(tmp_path, missed):
    settings, source = lab(tmp_path)
    settings = replace(settings, missed_heartbeats=missed, grace_period_s=1)
    log, clock = EvidenceLog(settings), Clock()
    witness = log.witness(clock)
    try:
        log.messages = [source.event({'example':'present'})]
        witness.heartbeat(source.heartbeat())
        clock.advance(1)
        witness.add_checkpoint(log.note(), [])
        for _ in range(5):
            clock.advance(2)
            witness.heartbeat(source.heartbeat())
            witness.tick()
        assert reasons(witness) == []
        assert witness.state()['coverage'][0]['seq'] == 1
    finally:
        witness.close()
