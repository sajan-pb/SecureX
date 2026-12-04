"""Reproduce fixture observations through production code using simulated time."""
import json

import pytest

from securetrace.fixtures.generator import write_fixture
from securetrace.privacy.cases import run_case
from securetrace.privacy.original import verify_original


@pytest.mark.parametrize('kind',['quiet','outage','omission'])
def test_fixture_case_observations_and_original_verification(tmp_path,kind):
    write_fixture(20261114,tmp_path/'inputs',tmp_path/'answers.json')
    case,evidence,execution=run_case(tmp_path/'inputs'/f'case-{kind}',tmp_path/'runtime')
    assert len(evidence['events'])==6
    assert verify_original(evidence)['verified']
    reasons=[r['body']['reason'] for r in evidence['witness_records']]
    if kind=='quiet':
        assert reasons==[]
    elif kind=='outage':
        assert 'silent_source' in reasons and 'source_resumed' in reasons
        assert 'unlogged_events' not in reasons
        assert len(evidence['inclusions'])==6
    else:
        assert 'unlogged_events' in reasons
        assert len(evidence['inclusions'])==5
        first=next(r['body'] for r in evidence['witness_records'] if r['body']['reason']=='unlogged_events')
        assert first['sequence']==4
    assert execution['wall_latency']=='not measured'
    assert execution['mode']=='in_process_real_protocol_with_simulated_clock'
