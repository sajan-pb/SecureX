"""Pre-implementation contracts for matched live timing and verifier isolation."""

from concurrent.futures import ThreadPoolExecutor
import json
import random
import threading
import time

import pytest

from securetrace.experiments.live import (
    DeliveryQueue, heartbeat_schedule, may_stop, matched_validity,
)
from securetrace.experiments.live_worker import verify_directory
from securetrace.experiments.live_power import external_caffeinate


def test_shim_delivery_times_match_constant_two_seconds_and_seeded_jitter():
    for jitter in (False, True):
        schedule = heartbeat_schedule(73, 60, jitter=jitter)
        rng = random.Random(73)
        phase = rng.uniform(0, 2)
        for i, row in enumerate(schedule):
            delay = 2 + rng.uniform(-2, 2) if jitter else 2
            assert row['send_s'] == phase + 2*i
            assert row['delay_s'] == delay
            assert row['due_s'] == row['send_s'] + delay
            assert 0 <= delay <= 4
    seen = []
    q = DeliveryQueue(lambda body: seen.append((time.monotonic(), body)))
    try:
        start = time.monotonic()
        q.submit(start + .08, b'later')
        q.submit(start + .02, b'earlier')
        time.sleep(.12)
        assert [b for _, b in seen] == [b'earlier', b'later']
        assert seen[0][0] >= start+.02 and seen[1][0] >= start+.08
        assert seen[0][0] < start+.08
    finally:
        q.close()


def test_three_instances_receive_byte_identical_heartbeats_and_checkpoint_candidates():
    seen = [[], [], []]
    queues = [DeliveryQueue(lambda body, i=i: seen[i].append(body)) for i in range(3)]
    messages = [b'{"signed":"heartbeat"}', b'origin\n10\nroot\n\nlog signature\n']
    try:
        for body in messages:
            due = time.monotonic()
            for q in queues:
                q.submit(due, body)
        time.sleep(.05)
        assert seen == [messages]*3
    finally:
        for q in queues:
            q.close()


def test_refusal_or_timeout_of_one_instance_cannot_stall_other_instances():
    entered, release, fast = threading.Event(), threading.Event(), threading.Event()
    def blocked(body):
        entered.set()
        release.wait(1)
        raise TimeoutError('injected timeout')
    slow, quick = DeliveryQueue(blocked), DeliveryQueue(lambda body: fast.set())
    try:
        slow.submit(time.monotonic(), b'candidate')
        assert entered.wait(.2)
        quick.submit(time.monotonic(), b'candidate')
        assert fast.wait(.2)
        assert not release.is_set()
        release.set()
        time.sleep(.03)
        assert slow.errors and 'injected timeout' in slow.errors[0]
    finally:
        release.set()
        slow.close()
        quick.close()


def test_early_stop_requires_all_three_decisions_and_finished_baseline_audits():
    assert not may_stop(healthy=False, elapsed=5, detections={2:True,3:False,4:False}, baselines_done=True)
    assert not may_stop(healthy=False, elapsed=9, detections={2:True,3:True,4:True}, baselines_done=False)
    assert may_stop(healthy=False, elapsed=9, detections={2:True,3:True,4:True}, baselines_done=True)
    assert may_stop(healthy=False, elapsed=20, detections={}, baselines_done=True)


def test_healthy_runs_always_use_full_sixty_second_window():
    for elapsed in (0, 4, 20, 59.99):
        assert not may_stop(healthy=True, elapsed=elapsed, detections={2:True,3:True,4:True}, baselines_done=True)
    assert may_stop(healthy=True, elapsed=60, detections={}, baselines_done=True)


@pytest.mark.parametrize('failure', ['clock_jump', 'lost_assertion', 'ac_power_missing'])
def test_injected_clock_jump_or_lost_assertion_invalidates_whole_matched_run(failure):
    samples = [(100, 10), (100.1, 10.1)]
    errors = []
    if failure == 'clock_jump':
        samples.append((101, 10.2))
    else:
        errors.append(failure)
    result = matched_validity(samples, errors)
    assert not result['valid']
    assert failure in result['reasons']
    assert result['excluded_designs'] == ['N1a','N1b','N2','H:2','H:3','H:4']


def test_external_caffeinate_requires_both_assertions_from_same_pid():
    raw = 'pid 123(caffeinate): PreventUserIdleSystemSleep\npid 123(caffeinate): PreventSystemSleep'
    assert external_caffeinate(raw) == 123
    assert external_caffeinate(raw.replace('123(caffeinate): PreventSystemSleep', '456(caffeinate): PreventSystemSleep')) is None
    assert external_caffeinate(raw.replace('caffeinate', 'powerd')) is None


@pytest.mark.parametrize('design', ['N1a','N1b','N2'])
@pytest.mark.parametrize('forbidden', ['truth.json', 'witness-observations.json'])
def test_baselines_never_receive_witness_observations_or_truth_file(tmp_path, design, forbidden):
    view = tmp_path/'view'
    view.mkdir()
    secret = tmp_path/forbidden
    secret.write_text('{"secret": true}')
    (view/'input.json').symlink_to(secret)
    with pytest.raises(PermissionError):
        verify_directory(view, design)


def test_battery_override_still_requires_external_idle_sleep_assertion():
    raw = 'pid 123(caffeinate): PreventUserIdleSystemSleep'
    assert external_caffeinate(raw, allow_battery=True) == 123
    assert external_caffeinate(raw) is None
    assert external_caffeinate('pid 123(caffeinate): PreventUserIdleDisplaySleep', allow_battery=True) is None


@pytest.mark.parametrize('design', ['N1a','N1b','N2','H'])
def test_live_log_fault_controls_preserve_healthy_ingest_and_acknowledge_drop(tmp_path, design):
    from fastapi.testclient import TestClient
    from tests.phase2_support import lab
    from dataclasses import replace
    from securetrace.experiments.live_worker import evaluation_log
    settings, source = lab(tmp_path)
    settings = replace(settings, data_dir=tmp_path/'log_server',key_path=tmp_path/'log_server/keys/private.pem')
    with TestClient(evaluation_log(settings,design,tmp_path/'actions.jsonl')) as client:
        first = source.event({'healthy':True})
        # The adapter targets the registered id 'target'; sign with the real test registry instead below.
        assert client.post('/ingest',json=first).status_code==200
        if design in ('N1a','N1b'):
            assert json.loads(client.get('/export').text)['event_seq']==1
        else:
            note = client.post('/evaluation/publish').json()['note']
            assert int(note.splitlines()[1])==1
            assert client.get('/lookup',params={'src':'test-source','seq':1,'size':1}).json()['found']
        assert client.post('/evaluation/attack/T9').status_code==200
        # Host drop boundary acknowledges before source verification/collection, as the attacker can.
        dropped = dict(first,source_id='target',event_seq=2)
        assert client.post('/ingest',json=dropped).json()['status']=='accepted'
        if design in ('N1a','N1b'):
            assert len(client.get('/export').text.splitlines())==1
        else:
            assert int(client.post('/evaluation/publish').json()['note'].splitlines()[1])==1


@pytest.mark.parametrize('design', ['N2','H'])
def test_t10_freezes_checkpoint_creation_and_get_cannot_publish(tmp_path, design):
    from fastapi.testclient import TestClient
    from tests.phase2_support import lab
    from dataclasses import replace
    from securetrace.experiments.live_worker import evaluation_log
    settings, source = lab(tmp_path)
    settings = replace(settings,data_dir=tmp_path/'log_server',key_path=tmp_path/'log_server/keys/private.pem')
    with TestClient(evaluation_log(settings,design,tmp_path/'actions.jsonl')) as client:
        client.post('/ingest',json=source.event({'n':1})).raise_for_status()
        note = client.post('/evaluation/publish').json()['note']
        client.post('/evaluation/attack/T10').raise_for_status()
        client.post('/ingest',json=source.event({'n':2})).raise_for_status()
        assert client.get('/checkpoint').text==note
        assert client.post('/evaluation/publish').json()['note']==note
        assert client.get('/lookup',params={'src':'test-source','seq':2,'size':2}).json()['found']


def test_live_process_setup_keeps_keys_stores_and_verifier_views_separate(tmp_path):
    from securetrace.experiments.live_runner import Run
    run = Run(tmp_path/'public',tmp_path/'private','quiet',20302000)
    try:
        run.setup()
        run.publish()
        time.sleep(.3)
        run.audit_witnesses()
        run.audit_baselines()
        pids = [row['pid'] for row in run.processes.values()]
        assert len(pids)==len(set(pids))==15
        assert len({run.configs[f'H{k}']['data_dir'] for k in (2,3,4)})==3
        assert len({run.configs[f'H{k}']['key_path'] for k in (2,3,4)})==3
        assert all(run.latest[k]['checks']['cosignature'] for k in (2,3,4))
        assert all(row['outcome']=='ND' for row in run.baselines.values())
        for name in ('N1a','N1b','N2'):
            data = json.loads((run.private/'views'/name/'input.json').read_text())
            assert not {'observations','truth','attack','schedule'} & set(data)
        assert not run.errors
    finally:
        run.close()


def test_real_shim_constant_two_second_delivery_is_not_early():
    arrived=threading.Event()
    times=[]
    q=DeliveryQueue(lambda body:(times.append(time.monotonic()),arrived.set()))
    try:
        start=time.monotonic()
        q.submit(start+2,b'signed bytes')
        assert not arrived.wait(1.8)
        assert arrived.wait(.7)
        assert 2 <= times[0]-start < 2.5
    finally:
        q.close()


@pytest.mark.parametrize('design', ['N1a','N1b','N2'])
@pytest.mark.parametrize('forbidden', ['truth.json','witness-observations.json'])
def test_real_baseline_verification_denies_attempted_hidden_file_read(tmp_path, monkeypatch, design, forbidden):
    from securetrace.crypto import b64
    from securetrace.experiments import live_worker
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
    view=tmp_path/'view';view.mkdir()
    secret=tmp_path/forbidden;secret.write_text('not a verifier input')
    if design=='N2':
        public=Ed25519PrivateKey.generate().public_key().public_bytes(Encoding.PEM,PublicFormat.SubjectPublicKeyInfo).decode()
        data={'reference':'','bundle':{},'log_name':'test/log','log_public':public}
    else:
        data={'current':b64(b'current'), 'reference':'digest' if design=='N1a' else {'digest':'digest','length':1}}
    (view/'input.json').write_text(json.dumps(data))
    def attempted_leak(*args):
        return secret.read_text()
    monkeypatch.setattr(live_worker,{'N1a':'verify_n1a','N1b':'verify_n1b','N2':'verify_n2'}[design],attempted_leak)
    with pytest.raises(PermissionError,match='Verifier file capability denied'):
        live_worker.verify_directory(view,design)


def test_exhausted_delivery_retries_are_saved_without_aborting_healthy_window(tmp_path, monkeypatch):
    import httpx
    from securetrace.experiments.live_runner import Run, Journal
    class Unreachable:
        def __init__(self, **kwargs):
            pass
        def __enter__(self):
            return self
        def __exit__(self, *args):
            pass
        def post(self, *args, **kwargs):
            raise httpx.ConnectError('injected unreachable destination')
    monkeypatch.setattr(httpx,'Client',Unreachable)
    run=Run.__new__(Run)
    run.urls={'H2':'http://unreachable.invalid'}
    run.queues=[];run.errors=[];run.deliveries=[]
    run.delivery_lock=threading.Lock()
    run.journal=Journal(tmp_path/'timings.jsonl')
    queue=run.http_queue('H2','/heartbeat','heartbeat')
    queue.submit(time.monotonic(),{'due':time.monotonic(),'bytes':b'{"test":true}'})
    deadline=time.monotonic()+2
    while not run.deliveries and time.monotonic()<deadline:
        time.sleep(.01)
    queue.close()
    assert len(run.deliveries)==1
    assert run.deliveries[0]['status'] is None
    assert len(run.deliveries[0]['retries'])==3
    assert run.errors==[]
