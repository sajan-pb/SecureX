"""Check integrated publication, grace, concurrent timers and frozen live evidence."""

from dataclasses import replace
import json
from pathlib import Path
from threading import Event, Thread

import httpx
import pytest

from securetrace.checkpoint.note import verify_checkpoint, verify_cosignature
from securetrace.collector.store import Collector
from securetrace.crypto import load_public
from securetrace.database import database
from securetrace.log_server.app import publish_checkpoint
from securetrace.records import verify_record_chain
from securetrace.witness.store import Refusal
from tests.phase2_support import Clock, EvidenceLog, lab, reasons


def test_coverage_grace_and_next_checkpoint_start_after_last_verified_sequence(tmp_path):
    settings, source = lab(tmp_path)
    settings = replace(settings, grace_period_s=1)
    log, clock = EvidenceLog(settings), Clock()
    witness = log.witness(clock)
    try:
        first = source.event({'n': 1})
        witness.heartbeat(source.heartbeat())
        log.messages = [first]
        witness.add_checkpoint(log.note(), [])
        assert witness.state()['coverage'][0]['seq'] == 0
        clock.advance(1)
        witness.add_checkpoint(log.note(), [])
        assert witness.state()['coverage'][0]['seq'] == 1
        log.requests.clear()
        log.messages.append(source.event({'n': 2}))
        witness.heartbeat(source.heartbeat())
        clock.advance(1)
        from securetrace.crypto import b64
        proof = [b64(p) for p in log.tree.consistency_proof(1, 2)]
        witness.add_checkpoint(log.note(), proof)
        assert [int(r.url.params['seq']) for r in log.requests if r.url.path == '/lookup'] == [2]
        assert witness.state()['coverage'][0]['seq'] == 2
    finally:
        witness.close()


def test_independent_timer_runs_during_blocked_evidence_fetch(tmp_path):
    settings, source = lab(tmp_path)
    clock = Clock()
    log = EvidenceLog(settings, [source.event({'n': 1})])
    witness = log.witness(clock)
    witness.heartbeat(source.heartbeat())
    started, release = Event(), Event()
    failure = []
    def block(request):
        started.set()
        assert release.wait(5)
        raise httpx.ReadTimeout('network delay', request=request)
    log.failure = block
    def checking():
        try:
            witness.add_checkpoint(log.note(), [])
        except Refusal as exc:
            failure.append(exc.code)
    thread = Thread(target=checking)
    thread.start()
    try:
        assert started.wait(3)
        clock.advance(6)
        witness.tick()  # A network request must not hold a write lock.
        assert 'silent_source' in reasons(witness)
        assert 'log_stalled' in reasons(witness)
    finally:
        release.set()
        thread.join(5)
        witness.close()
    assert failure == ['evidence_unavailable']


def test_repeated_same_size_checkpoint_does_not_reset_stall_timer(tmp_path):
    settings, source = lab(tmp_path)
    settings = replace(settings, grace_period_s=100)
    clock, log = Clock(), EvidenceLog(settings)
    witness = log.witness(clock)
    try:
        witness.add_checkpoint(log.note(), [])
        source.event({'n': 1})
        witness.heartbeat(source.heartbeat())
        clock.advance(5)
        witness.add_checkpoint(log.note(), [])
        clock.advance(1)
        witness.tick()
        assert 'log_stalled' in reasons(witness)
    finally:
        witness.close()


def test_malformed_inclusion_response_is_unavailable_but_invalid_json_event_bytes_are_unlogged(tmp_path):
    settings, source = lab(tmp_path)
    clock, log = Clock(), EvidenceLog(settings, [source.event({'n': 1})])
    witness = log.witness(clock)
    witness.heartbeat(source.heartbeat())
    try:
        log.proof_override = lambda d: {**d, 'path': 'not-a-list'}
        with pytest.raises(Refusal, match='evidence_unavailable'):
            witness.add_checkpoint(log.note(), [])
        log.proof_override = lambda d: {**d, 'event_bytes': 'eA=='}  # valid base64, bytes fail leaf binding
        with pytest.raises(Refusal, match='unlogged_events'):
            witness.add_checkpoint(log.note(), [])
        assert reasons(witness) == ['evidence_unavailable', 'unlogged_events']
    finally:
        witness.close()


def test_checkpoint_publication_verifies_full_collector_to_witness_round_trip(tmp_path, monkeypatch):
    settings, source = lab(tmp_path)
    clock = Clock()
    log_settings = replace(settings, data_dir=tmp_path/'log_server', key_path=tmp_path/'log_server/keys/private.pem')
    collector = Collector(log_settings, clock)
    event = source.event({'n': 1})
    collector.ingest(event)
    def evidence(request):
        p = request.url.params
        value = (collector.lookup(p['src'], int(p['seq']), int(p['size'])) if request.url.path == '/lookup'
                 else collector.inclusion(int(p['index']), int(p['size'])))
        return httpx.Response(200, json=value)
    from securetrace.witness.store import Witness
    witness = Witness(settings, clock, client=httpx.Client(base_url='http://log', transport=httpx.MockTransport(evidence)))
    witness.heartbeat(source.heartbeat())
    collector.checkpoint()
    real_client = httpx.Client
    def transport(request):
        if request.method == 'GET':
            note = witness.latest_checkpoint()
            return httpx.Response(404) if note is None else httpx.Response(200, text=note)
        data = json.loads(request.content)
        return httpx.Response(200, json=witness.add_checkpoint(data['note'], data['consistency_proof']))
    monkeypatch.setattr('securetrace.log_server.app.httpx.Client', lambda **kwargs: real_client(transport=httpx.MockTransport(transport)))
    try:
        assert publish_checkpoint(collector, log_settings) is None
        assert publish_checkpoint(collector, log_settings) is None  # pinned existing witness checkpoint
        assert witness.state()['coverage'][0]['seq'] == 1
        with database(collector.path) as db:
            assert db.execute('SELECT error FROM delivery_status').fetchone()[0] is None
    finally:
        witness.close()


def test_saved_live_run_contains_raw_verified_records_for_all_six_types():
    directory = Path(__file__).resolve().parents[1]/'results/phase2/live-local'
    records = [json.loads(line) for line in (directory/'witness-records.jsonl').read_text().splitlines()]
    head = json.loads((directory/'witness-head.json').read_text())
    assert verify_record_chain(records, load_public(directory/'public_keys/witness.pem'), 'securetrace.example/witness', head)['verified']
    assert {r['body']['reason'] for r in records} == {'silent_source','source_resumed','log_stalled','inconsistent_checkpoint','unlogged_events','evidence_unavailable'}
    stalls = [r['body']['before_first_checkpoint'] for r in records if r['body']['reason']=='log_stalled']
    assert set(stalls) == {True, False}
    for r in records:
        if r['body']['reason']=='evidence_unavailable':
            assert r['body']['classification']=='unknown cause'
            assert r['body']['unavailable']['attempt_count']==3
    exchanges = json.loads((directory/'checkpoint-exchanges.json').read_text())
    for exchange in exchanges:
        if exchange['status']==200:
            note = exchange['response']['note']
            verify_checkpoint(note, 'securetrace.example/log', load_public(directory/'public_keys/log-server.pem'))
            verify_cosignature(note, 'securetrace.example/witness', load_public(directory/'public_keys/witness.pem'))
            assert exchange['response']['coverage_checked']
