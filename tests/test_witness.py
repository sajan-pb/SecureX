"""Exercise every Phase 2 observation and atomic full-range source coverage."""

from copy import deepcopy
from dataclasses import replace
import hashlib

import httpx
import pytest

from securetrace.checkpoint.note import checkpoint_text, sign_note, verify_cosignature
from securetrace.crypto import b64, canon, load_private, load_public
from securetrace.database import database
from securetrace.records import verify_record_chain
from securetrace.witness.store import Refusal
from tests.phase2_support import Clock, EvidenceLog, lab, reasons


@pytest.fixture
def system(tmp_path):
    settings, source = lab(tmp_path)
    log, clock = EvidenceLog(settings), Clock()
    witness = log.witness(clock)
    yield settings, source, log, witness, clock
    witness.close()


def expect_refusal(witness, log, reason, proof=None):
    with pytest.raises(Refusal) as caught:
        witness.add_checkpoint(log.note(), [] if proof is None else proof)
    assert caught.value.code == reason
    return witness.records()['records'][-1]['body']


@pytest.mark.parametrize('deleted', [(2,), (3,)], ids=['deleted_middle_event', 'deleted_last_event'])
def test_deleted_middle_event_and_deleted_last_event(system, deleted):
    settings, source, log, witness, clock = system
    events = [source.event({'n': n}) for n in range(1, 4)]
    witness.heartbeat(source.heartbeat())
    log.messages = [m for m in events if m['event_seq'] not in deleted]
    body = expect_refusal(witness, log, 'unlogged_events')
    assert body['sequence'] == deleted[0]
    assert body['classification'] == 'probable suppression'
    assert witness.state()['coverage'][0]['seq'] == 0
    assert witness.latest_checkpoint() is None
    with database(witness.path) as db:
        assert db.execute('SELECT count(*) FROM verified_events').fetchone()[0] == 0
    log.messages = events
    assert witness.add_checkpoint(log.note(), [])['coverage_checked']
    assert witness.state()['coverage'][0]['seq'] == 3
    lookups = [r for r in log.requests if r.url.path == '/lookup']
    assert [int(r.url.params['seq']) for r in lookups[-3:]] == [1, 2, 3]


def test_deleted_range_plus_renumber_is_rejected(system):
    settings, source, log, witness, clock = system
    events = [source.event({'n': n}) for n in range(1, 6)]
    witness.heartbeat(source.heartbeat())
    renumbered = dict(events[-1], event_seq=2)
    # Even recomputing the hash cannot repair the source signature.
    body = {k: v for k, v in renumbered.items() if k not in {'signature', 'event_hash'}}
    renumbered['event_hash'] = hashlib.sha256(canon(body)).hexdigest()
    log.messages = [events[0], renumbered]
    record = expect_refusal(witness, log, 'unlogged_events')
    assert record['sequence'] == 2 and 'signature' in record['failure']


@pytest.mark.parametrize('fault', ['leaf_hash', 'proof', 'signature', 'source', 'sequence', 'previous_hash', 'heartbeat_anchor'])
def test_each_event_evidence_check_rejects_valid_envelope_with_bad_evidence(system, fault):
    settings, source, log, witness, clock = system
    event = source.event({'n': 1})
    hb = source.heartbeat()
    if fault == 'heartbeat_anchor':
        hb['last_event_hash'] = 'e'*64
        body = {k:v for k,v in hb.items() if k != 'signature'}
        hb['signature'] = b64(source.key.sign(canon(body)))
    witness.heartbeat(hb)
    bad = deepcopy(event)
    if fault in {'signature', 'source', 'sequence', 'previous_hash'}:
        field, value = {'signature': ('signature', b64(bytes(64))), 'source': ('source_id', 'other-source'),
                        'sequence': ('event_seq', 2), 'previous_hash': ('prev_event_hash', 'e'*64)}[fault]
        bad[field] = value
        if fault in {'source', 'sequence', 'previous_hash'}:
            body = {k:v for k,v in bad.items() if k not in {'signature', 'event_hash'}}
            bad.update(event_hash=hashlib.sha256(canon(body)).hexdigest(), signature=b64(source.key.sign(canon(body))))
    log.messages = [bad]
    if fault in {'source', 'sequence'}:
        log.lookup_override = lambda d: {**d, 'found': True, 'index': 0}
    if fault == 'leaf_hash':
        log.proof_override = lambda d: {**d, 'leaf_hash': b64(bytes(32))}
    if fault == 'proof':
        log.proof_override = lambda d: {**d, 'path': [b64(bytes(32))]}
    record = expect_refusal(witness, log, 'unlogged_events')
    assert record['sequence'] == 1
    assert 'evidence_unavailable' not in reasons(witness)


def test_replayed_heartbeat_does_not_refresh_deadline(system):
    settings, source, log, witness, clock = system
    hb = source.heartbeat()
    witness.heartbeat(hb)
    clock.advance(5)
    with pytest.raises(Refusal, match='replayed_heartbeat'):
        witness.heartbeat(hb)
    clock.advance(1)
    witness.tick()
    assert reasons(witness) == ['silent_source']
    assert witness.state()['sources'][0]['rx_time'] == 1000


def test_silent_source_that_never_sent_first_heartbeat(system):
    settings, source, log, witness, clock = system
    clock.advance(6)
    witness.tick()
    witness.tick()
    body = witness.records()['records'][0]['body']
    assert body['reason'] == 'silent_source' and body['never_received']
    assert body['last_hb_counter'] == 0 and len(reasons(witness)) == 1


@pytest.mark.parametrize('skipped', [0, 2])
def test_source_resumes_after_silence_reports_skipped_counters_or_time_only(system, skipped):
    settings, source, log, witness, clock = system
    witness.heartbeat(source.heartbeat())
    clock.advance(6)
    witness.tick()
    for _ in range(skipped):
        source.heartbeat()
    witness.heartbeat(source.heartbeat())
    body = witness.records()['records'][-1]['body']
    assert body['reason'] == 'source_resumed'
    assert body['skipped_count'] == skipped
    assert body['counters_skipped'] is (skipped > 0)
    assert body['only_time_elapsed'] is (skipped == 0)


@pytest.mark.parametrize('first_checkpoint', [False, True], ids=['before_first_checkpoint', 'after_first_checkpoint'])
def test_log_stalled_before_and_after_first_checkpoint(system, first_checkpoint):
    settings, source, log, witness, clock = system
    if first_checkpoint:
        witness.add_checkpoint(log.note(), [])
    source.event({'n': 1})
    witness.heartbeat(source.heartbeat())
    clock.advance(6)
    witness.tick()
    body = [r['body'] for r in witness.records()['records'] if r['body']['reason'] == 'log_stalled'][0]
    assert body['before_first_checkpoint'] is (not first_checkpoint)
    assert body['pending_sources'] == ['test-source']


def test_inconsistent_checkpoint_is_signed_and_retains_previous_checkpoint(system):
    settings, source, log, witness, clock = system
    log.messages = [source.event({'n': 1})]
    witness.heartbeat(source.heartbeat())
    accepted = witness.add_checkpoint(log.note(), [])['note']
    forged = sign_note(checkpoint_text(settings.log_name, 1, bytes(32)), settings.log_name,
                       load_private(settings.key_path.parent.parent.parent/'log_server/keys/private.pem'))
    with pytest.raises(Refusal, match='inconsistent_checkpoint'):
        witness.add_checkpoint(forged, [])
    assert witness.latest_checkpoint() == accepted
    assert reasons(witness) == ['inconsistent_checkpoint']


@pytest.mark.parametrize('fault', ['unreachable', 'timeout', 'server_error', 'malformed_json', 'malformed_envelope', 'wrong_size'])
def test_unreachable_timeout_error_or_malformed_log_is_evidence_unavailable_not_unlogged_events(tmp_path, fault):
    settings, source = lab(tmp_path)
    settings = replace(settings, evidence_retry_count=2)
    log, clock = EvidenceLog(settings, [source.event({'n': 1})]), Clock()
    def fail(request):
        if fault == 'unreachable':
            raise httpx.ConnectError('offline', request=request)
        if fault == 'timeout':
            raise httpx.ReadTimeout('deadline', request=request)
        if fault == 'server_error':
            return httpx.Response(503)
        if fault == 'malformed_json':
            return httpx.Response(200, content=b'not json')
        if fault == 'wrong_size':
            return httpx.Response(200, json={'size': 99, 'source_id': 'test-source', 'event_seq': 1, 'found': False, 'index': None})
        return httpx.Response(200, json={'nonsense': True})
    log.failure = fail
    witness = log.witness(clock)
    try:
        witness.heartbeat(source.heartbeat())
        for _ in range(2):  # Persistence never automatically becomes suppression.
            body = expect_refusal(witness, log, 'evidence_unavailable')
            assert body['unavailable']['attempt_count'] == 3
            assert body['classification'] == 'unknown cause'
        assert len(log.requests) == 6
        assert set(reasons(witness)) == {'evidence_unavailable'}
        assert witness.state()['coverage'][0]['seq'] == 0
    finally:
        witness.close()


def test_transient_evidence_failure_then_success_does_not_record_unavailability(system):
    settings, source, log, witness, clock = system
    log.messages = [source.event({'n': 1})]
    witness.evidence.retry_count = 2
    witness.heartbeat(source.heartbeat())
    def once(request):
        log.failure = None
        return httpx.Response(503)
    log.failure = once
    accepted = witness.add_checkpoint(log.note(), [])
    verify_cosignature(accepted['note'], settings.witness_name, load_public(settings.witness_public_key_path))
    assert reasons(witness) == []


@pytest.mark.parametrize('mutation', ['edit', 'delete_middle', 'delete_tail', 'reorder'])
def test_tampered_witness_record_or_deletion_breaks_verification(system, mutation):
    settings, source, log, witness, clock = system
    clock.advance(6)
    witness.tick()
    witness.heartbeat(source.heartbeat())
    clock.advance(6)
    witness.tick()
    bundle = witness.records()
    public = load_public(settings.witness_public_key_path)
    assert verify_record_chain(bundle['records'], public, settings.witness_name, bundle['head'])['verified']
    changed = deepcopy(bundle['records'])
    if mutation == 'edit':
        changed[0]['body']['detected_at'] += 1
    elif mutation == 'delete_middle':
        del changed[1]
    elif mutation == 'delete_tail':
        changed.pop()
    else:
        changed.reverse()
    with pytest.raises(ValueError):
        verify_record_chain(changed, public, settings.witness_name, bundle['head'])


@pytest.mark.parametrize('refusal_reason', ['unlogged_events', 'evidence_unavailable', 'inconsistent_checkpoint'])
def test_refused_checkpoint_preserves_all_source_coverage_and_retry_reverifies_same_sequences(tmp_path, refusal_reason):
    """No refused candidate advances any source, even after others were checked."""
    from securetrace.sources.agent import SourceAgent
    settings, source = lab(tmp_path, sources=('test-source', 'other-source'))
    other_dir = tmp_path/'sources/other-source'
    other = SourceAgent('other-source', other_dir/'keys/private.pem', other_dir)
    clock, log = Clock(), EvidenceLog(settings)
    failure_enabled = False
    log.client.close()

    def transport(request):
        if (failure_enabled and refusal_reason == 'evidence_unavailable'
                and request.url.path == '/lookup' and request.url.params['src'] == 'test-source'
                and request.url.params['seq'] == '3'):
            log.requests.append(request)
            raise httpx.ReadTimeout('event 3 evidence unavailable', request=request)
        return log.handle(request)

    log.client = httpx.Client(base_url='http://test', transport=httpx.MockTransport(transport))
    witness = log.witness(clock)

    def retained_progress():
        with database(witness.path) as db:
            return {table: [dict(row) for row in db.execute(f'SELECT * FROM {table} ORDER BY 1, 2')]
                    for table in ('coverage', 'cp_state', 'verified_events')}

    try:
        log.messages = [source.event({'n': 1}), other.event({'n': 1})]
        witness.heartbeat(source.heartbeat())
        witness.heartbeat(other.heartbeat())
        accepted = witness.add_checkpoint(log.note(), [])['note']
        before = retained_progress()
        assert {row['src']: (row['seq'], row['hb_counter']) for row in before['coverage']} == {
            'other-source': (1, 1), 'test-source': (1, 1)}

        # The other source and event 2 are verified before event 3 fails. Their
        # staged progress must also be discarded, not just the failing sequence.
        log.messages += [other.event({'n': 2}), other.event({'n': 3}),
                         source.event({'n': 2}), source.event({'n': 3})]
        witness.heartbeat(source.heartbeat())
        witness.heartbeat(other.heartbeat())
        candidate = log.note()
        proof = [b64(p) for p in log.tree.consistency_proof(2, 6)]
        failure_enabled = True
        if refusal_reason == 'unlogged_events':
            log.lookup_override = lambda d: ({**d, 'found': False, 'index': None}
                                            if d['source_id'] == 'test-source' and d['event_seq'] == 3 else d)
        elif refusal_reason == 'inconsistent_checkpoint':
            candidate = sign_note(checkpoint_text(settings.log_name, 6, bytes(32)), settings.log_name,
                                  load_private(tmp_path/'log_server/keys/private.pem'))
        log.requests.clear()
        with pytest.raises(Refusal) as caught:
            witness.add_checkpoint(candidate, proof)
        assert caught.value.code == refusal_reason
        assert retained_progress() == before
        assert witness.latest_checkpoint() == accepted
        assert reasons(witness) == [refusal_reason]  # refusal itself is durably recorded
        pending = [('other-source', 2), ('other-source', 3), ('test-source', 2), ('test-source', 3)]
        looked_up = [(r.url.params['src'], int(r.url.params['seq']))
                     for r in log.requests if r.url.path == '/lookup']
        assert looked_up == ([] if refusal_reason == 'inconsistent_checkpoint' else pending)

        failure_enabled, log.lookup_override = False, None
        log.requests.clear()
        witness.add_checkpoint(log.note(), proof)
        retried = [(r.url.params['src'], int(r.url.params['seq']))
                   for r in log.requests if r.url.path == '/lookup']
        assert retried == pending  # starts at 2 again for BOTH sources, never at 3 or 4
        after = retained_progress()
        assert {row['src']: (row['seq'], row['hb_counter']) for row in after['coverage']} == {
            'other-source': (3, 2), 'test-source': (3, 2)}
        assert len(after['verified_events']) == 6
    finally:
        witness.close()
