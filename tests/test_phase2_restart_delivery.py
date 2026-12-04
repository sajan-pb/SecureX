"""Force-kill witness persistence and isolate failed/blocked delivery channels."""

from dataclasses import fields, replace
import hashlib
import json
from queue import Queue
import subprocess
import sys
from threading import Event, Thread

from fastapi.testclient import TestClient
import httpx

from securetrace.crypto import load_public
from securetrace.database import database
from securetrace.log_server.app import create_log_app
from securetrace.phase1.processes import child_environment, stop, write_config
from securetrace.records import verify_record_chain
from securetrace.sources.delivery import SourceDelivery, deliver_channel
from tests.phase2_support import Clock, EvidenceLog, lab


class WitnessProcess:
    def __init__(self, config, events):
        self.process = subprocess.Popen([sys.executable, '-m', 'tests.witness_process', '--config', str(config), '--events', str(events)],
                                        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                        text=True, env=child_environment())
        self.responses = Queue()
        def read():
            for line in self.process.stdout:
                self.responses.put(line)
            self.responses.put(None)
        self.reader = Thread(target=read, daemon=True)
        self.reader.start()

    def command(self, **value):
        self.process.stdin.write(json.dumps(value)+'\n')
        self.process.stdin.flush()
        response = self.responses.get(timeout=10)
        if response is None:
            raise RuntimeError(self.process.stderr.read())
        return json.loads(response)

    def close(self):
        stop(self.process)
        self.reader.join(timeout=5)
        for stream in (self.process.stdin, self.process.stdout, self.process.stderr):
            stream.close()


def test_real_kill_restart_persists_witness_checkpoint_coverage_replay_deadlines_and_record_chain(tmp_path):
    settings, source = lab(tmp_path)
    event = source.event({'n': 1})
    hb = source.heartbeat()
    config, events = tmp_path/'witness.toml', tmp_path/'events.json'
    write_config(config, {f.name: getattr(settings, f.name) for f in fields(settings)})
    events.write_text(json.dumps([event]))
    first = WitnessProcess(config, events)
    try:
        first.command(action='heartbeat', message=hb)
        first.command(action='checkpoint')
        source.event({'pending_after_checkpoint': True})
        first.command(action='heartbeat', message=source.heartbeat())
        first.command(action='tick', now=1006)
        before = first.command(action='snapshot')
        first.process.kill()
        first.process.wait(timeout=5)
        assert first.process.returncode != 0
    finally:
        first.close()
    restarted = WitnessProcess(config, events)
    try:
        after = restarted.command(action='snapshot', now=1006)
        assert before == after
        restarted.command(action='tick', now=1006)
        assert restarted.command(action='snapshot', now=1006) == after  # no duplicate silence/stall records
        assert after['state']['coverage'][0]['seq'] == 1
        assert after['state']['sources'][0]['open_gap'] == 1
        assert restarted.command(action='heartbeat', message=hb, now=1007)['refusal'] == 'replayed_heartbeat'
        source.heartbeat()  # lost counter
        restarted.command(action='heartbeat', message=source.heartbeat(), now=1008)
        final = restarted.command(action='snapshot', now=1008)
    finally:
        restarted.close()
    records = final['records']
    assert [r['body']['reason'] for r in records['records']] == ['silent_source', 'log_stalled', 'source_resumed']
    assert records['records'][-1]['body']['skipped_count'] == 1
    assert verify_record_chain(records['records'], load_public(settings.witness_public_key_path), settings.witness_name, records['head'])['verified']


def test_witness_restart_preserves_never_seen_initial_deadline(tmp_path):
    settings, source = lab(tmp_path)
    clock = Clock()
    witness = EvidenceLog(settings).witness(clock)
    witness.close()
    clock.advance(5)
    witness = EvidenceLog(settings).witness(clock)
    try:
        clock.advance(1)
        witness.tick()
        assert witness.records()['records'][0]['body']['never_received']
    finally:
        witness.close()


def test_agent_witness_failure_leaves_outbox_and_does_not_crash(tmp_path):
    settings, source = lab(tmp_path)
    source.event({'n': 1})
    source.heartbeat()
    def fail(request):
        raise httpx.ConnectError('witness offline', request=request)
    with httpx.Client(transport=httpx.MockTransport(fail)) as client:
        result = deliver_channel(source, 'witness', 'http://witness', client=client)
    assert result['delivered'] == 0 and 'ConnectError' in result['error']
    assert source.event({'n': 2})['event_seq'] == 2
    assert source.heartbeat()['hb_counter'] == 2
    with database(source.path) as db:
        assert db.execute("SELECT count(*) FROM outbox WHERE kind='heartbeat' AND witness_sent=0").fetchone()[0] == 2


def test_blocked_witness_delivery_does_not_stall_agent_emission_or_log_channel(tmp_path, monkeypatch):
    settings, source = lab(tmp_path)
    source.event({'n': 1})
    source.heartbeat()
    blocked, release, logged = Event(), Event(), Event()
    from securetrace.sources import delivery
    original = delivery.deliver_channel
    def transport(request):
        if request.url.path == '/heartbeat':
            blocked.set()
            assert release.wait(5)
            raise httpx.ReadTimeout('delayed witness', request=request)
        logged.set()
        return httpx.Response(200, json={'status': 'accepted'})
    def mocked(agent, channel, url, timeout_s):
        with httpx.Client(transport=httpx.MockTransport(transport)) as client:
            return original(agent, channel, url, timeout_s, client=client)
    monkeypatch.setattr(delivery, 'deliver_channel', mocked)
    with SourceDelivery(source, settings) as workers:
        try:
            assert blocked.wait(3)
            # This would deadlock if either delivery held a SQLite transaction.
            assert source.event({'during_outage': True})['event_seq'] == 2
            assert source.heartbeat()['hb_counter'] == 2
            workers.notify()
            assert logged.wait(3)
        finally:
            release.set()


def test_latest_heartbeat_delivery_supersedes_stale_queue_and_exact_replay_ack(tmp_path):
    settings, source = lab(tmp_path)
    source.heartbeat()
    latest = source.heartbeat()
    seen = []
    def acknowledge(request):
        seen.append(json.loads(request.content))
        return httpx.Response(409, json={'detail': {'code': 'replayed_heartbeat',
                                                   'stored_hash': hashlib.sha256(request.content).hexdigest()}})
    with httpx.Client(transport=httpx.MockTransport(acknowledge)) as client:
        assert deliver_channel(source, 'witness', 'http://witness', client=client)['delivered'] == 1
    assert seen == [latest]
    with database(source.path) as db:
        assert [r[0] for r in db.execute('SELECT witness_sent FROM outbox ORDER BY id')] == [2, 1]


def test_blocked_witness_publication_does_not_stall_log_ingestion(tmp_path, monkeypatch):
    settings, source = lab(tmp_path)
    settings = replace(settings, data_dir=tmp_path/'log_server', key_path=tmp_path/'log_server/keys/private.pem',
                       automatic_checkpoints=True, delivery_retry_s=.01)
    blocked, release = Event(), Event()
    def publication(collector, settings):
        blocked.set()
        assert release.wait(5)
    monkeypatch.setattr('securetrace.log_server.app.publish_checkpoint', publication)
    with TestClient(create_log_app(settings)) as client:
        try:
            assert blocked.wait(3)
            assert client.post('/ingest', json=source.event({'n': 1})).status_code == 200
            assert client.post('/ingest', json=source.heartbeat()).status_code == 200
            assert client.get('/checkpoint').status_code == 200
        finally:
            release.set()


def test_failed_checkpoint_publication_retains_error_and_log_remains_usable(tmp_path, monkeypatch):
    settings, source = lab(tmp_path)
    settings = replace(settings, data_dir=tmp_path/'log_server', key_path=tmp_path/'log_server/keys/private.pem')
    app = create_log_app(settings)
    collector = app.state.collector
    collector.checkpoint()
    from securetrace.log_server import app as log_module
    real_client = httpx.Client
    def fail(request):
        raise httpx.ConnectError('witness unavailable', request=request)
    monkeypatch.setattr(log_module.httpx, 'Client', lambda **kwargs: real_client(transport=httpx.MockTransport(fail)))
    assert 'ConnectError' in log_module.publish_checkpoint(collector, settings)
    assert collector.ingest(source.event({'n': 1}))['status'] == 'accepted_or_buffered'
    with database(collector.path) as db:
        assert 'ConnectError' in db.execute('SELECT error FROM delivery_status').fetchone()[0]
