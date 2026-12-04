"""Check durable collection, conflict rejection, timed gaps and signed-byte chains."""

from dataclasses import replace
from datetime import datetime, timezone
import json

from securetrace.collector.store import Collector
from securetrace.crypto import b64, canon
from securetrace.database import database
from securetrace.sources.agent import SourceAgent
from tests.phase2_support import Clock, lab


def setup(tmp_path, **changes):
    settings, source = lab(tmp_path)
    settings = replace(settings, data_dir=tmp_path/'log_server', key_path=tmp_path/'log_server/keys/private.pem', **changes)
    clock = Clock()
    return Collector(settings, clock), source, clock


def test_collector_persisted_high_water_duplicate_and_replay_or_rollback(tmp_path):
    collector, source, clock = setup(tmp_path)
    first, second = source.event({'n': 1}), source.event({'n': 2})
    assert collector.ingest(first)['high_water_mark'] == 1
    assert collector.ingest(second)['high_water_mark'] == 2
    collector = Collector(collector.settings, clock)
    assert collector.ingest(first)['status'] == 'duplicate'
    fork = SourceAgent('test-source', source.path.parent/'keys/private.pem', tmp_path/'fork')
    assert collector.ingest(fork.event({'changed': True}))['reason'] == 'replay_or_rollback'
    assert collector.records()['records'][-1]['body']['high_water_mark'] == 2


def test_conflicting_buffered_sequence_keeps_first_bytes(tmp_path):
    collector, source, clock = setup(tmp_path)
    first, second = source.event({'n': 1}), source.event({'n': 2})
    collector.ingest(second)
    fork = SourceAgent('test-source', source.path.parent/'keys/private.pem', tmp_path/'fork')
    fork.event({'different': 1})
    assert collector.ingest(fork.event({'different': 2}))['reason'] == 'buffer_conflict'
    assert collector.ingest(second)['status'] == 'duplicate'
    collector.ingest(first)
    response = collector.inclusion(2, 3)  # conflict record precedes the two events
    assert json.loads(__import__('base64').b64decode(response['event_bytes'])) == second


def test_reorder_time_expiry_without_new_traffic_survives_restart(tmp_path):
    collector, source, clock = setup(tmp_path)
    source.event({'missing': True})
    second = source.event({'retained': True})
    collector.ingest(second)
    clock.advance(2)
    collector = Collector(collector.settings, clock)
    collector.expire()
    record = collector.records()['records'][0]['body']
    assert (record['reason'], record['from_seq'], record['to_seq']) == ('sequence_gap', 1, 1)
    assert collector.lookup('test-source', 2, 2)['found']


def test_reorder_size_window_expires_and_late_missing_event_is_rejected(tmp_path):
    collector, source, clock = setup(tmp_path, reorder_window_events=1)
    first, second = source.event({'n': 1}), source.event({'n': 2})
    collector.ingest(second)
    assert collector.ingest(first)['reason'] == 'replay_or_rollback'
    assert collector.records()['records'][0]['body']['reason'] == 'sequence_gap'


def test_collector_recomputes_hash_and_checks_prev_hash_continuity(tmp_path):
    collector, source, clock = setup(tmp_path)
    first = source.event({'n': 1})
    bad = dict(first, event_hash='f'*64)
    assert collector.ingest(bad)['reason'] == 'invalid_source_message'
    collector.ingest(first)
    second = source.event({'n': 2})
    body = {k: v for k, v in second.items() if k not in {'signature', 'event_hash'}}
    body['prev_event_hash'] = 'e'*64
    import hashlib
    forged = {**body, 'event_hash': hashlib.sha256(canon(body)).hexdigest(), 'signature': b64(source.key.sign(canon(body)))}
    assert collector.ingest(forged)['status'] == 'rejected'
    assert collector.records()['records'][-1]['body']['reason'] == 'chain_break'
    assert not collector.lookup('test-source', 2)['found']


def test_collector_records_receipt_time_and_labeled_clock_delta(tmp_path):
    collector, source, clock = setup(tmp_path)
    timestamp = datetime.fromtimestamp(clock.now-1.25, timezone.utc).isoformat()
    collector.ingest(source.event({'n': 1}, timestamp))
    with database(collector.path) as db:
        row = db.execute('SELECT * FROM entries').fetchone()
        assert row['collected_at'] == clock.now
        assert row['clock_delta_ms'] == 1250
        assert row['clock_offset_ms'] is None  # one-way observations cannot separate delay from clock skew


def test_duplicate_older_heartbeat_copy_is_idempotent(tmp_path):
    collector, source, clock = setup(tmp_path)
    first, second = source.heartbeat(), source.heartbeat()
    collector.ingest(first)
    collector.ingest(second)
    assert collector.ingest(first)['status'] == 'duplicate'
