"""Prevent T9 from dropping an event signed before all filters are enabled."""

from dataclasses import replace
import threading
import json

from fastapi.testclient import TestClient
import pytest


def test_t9_boundary_enables_all_filters_before_the_next_target_event_is_signed():
    from securetrace.experiments.live_faults import EventBoundary
    boundary=EventBoundary(16)
    assert boundary.sign(lambda:{'event_seq':17})['event_seq']==17
    attempted=threading.Event();signed=threading.Event();order=[];threads=[]
    def enable(first_sequence):
        assert first_sequence==18
        def producer():
            attempted.set()
            boundary.sign(lambda:(order.append('signed'),signed.set(),{'event_seq':18})[-1])
        worker=threading.Thread(target=producer);threads.append(worker);worker.start()
        assert attempted.wait(1)
        assert not signed.wait(.05)
        order.extend(['N1a_enabled','N1b_enabled','N2_enabled','H_enabled'])
        return 'all acknowledged'
    assert boundary.arm(enable)==(18,'all acknowledged')
    threads[0].join(1)
    assert order==['N1a_enabled','N1b_enabled','N2_enabled','H_enabled','signed']


@pytest.mark.parametrize('design',['N1a','N1b','N2','H'])
def test_t9_filter_accepts_inflight_older_event_and_drops_only_new_signed_sequence(tmp_path,design):
    from tests.phase2_support import lab
    from securetrace.sources.agent import SourceAgent
    from securetrace.experiments.live_worker import evaluation_log
    settings,_=lab(tmp_path,('test-source','target'))
    settings=replace(settings,data_dir=tmp_path/'log_server',key_path=tmp_path/'log_server/keys/private.pem')
    source=SourceAgent('target',tmp_path/'sources/target/keys/private.pem',tmp_path/'sources/target')
    already_signed=source.event({'in_flight':True})
    with TestClient(evaluation_log(settings,design,tmp_path/'actions.jsonl')) as client:
        ack=client.post('/evaluation/attack/T9',json={'first_sequence':2})
        assert ack.status_code==200
        new_event=source.event({'after_enable':True})
        assert client.post('/ingest',json=already_signed).status_code==200
        assert client.post('/ingest',json=new_event).status_code==200
        if design in ('N1a','N1b'):
            assert len(client.get('/export').text.splitlines())==1
        else:
            note=client.post('/evaluation/publish').json()['note']
            assert int(note.splitlines()[1])==1
            assert client.get('/lookup',params={'src':'target','seq':1,'size':1}).json()['found']
            assert not client.get('/lookup',params={'src':'target','seq':2,'size':1}).json()['found']


@pytest.mark.parametrize('signed_after_enable',[False,True])
def test_t9_procedure_rejects_pre_enable_signing_independent_of_detection_outcomes(tmp_path,signed_after_enable):
    from tests.phase2_support import lab
    from securetrace.sources.agent import SourceAgent
    from securetrace.experiments.live_faults import verify_t9_procedure
    from securetrace.crypto import canon
    _,_=lab(tmp_path/'keys',('test-source','target'))
    source=SourceAgent('target',tmp_path/'keys/sources/target/keys/private.pem',tmp_path/'keys/sources/target')
    public=tmp_path/'raw/public_keys/sources/target.pem'
    public.parent.mkdir(parents=True)
    public.write_bytes((tmp_path/'keys/public_keys/sources/target.pem').read_bytes())
    stamp='2026-11-14T09:00:02Z' if signed_after_enable else '2026-11-14T09:00:00Z'
    event=source.event({'test':True},stamp)
    attack={'acknowledgements':{name:{'effective_wall_s':1794646801} for name in ('N1a','N1b','N2','H')},
            'first_drop_sequence':1}
    for name in attack['acknowledgements']:
        (tmp_path/f'raw/{name}-log-actions.jsonl').write_bytes(canon({'action':'acknowledge_and_drop','event':event,'wall_s':1794646803})+b'\n')
    if signed_after_enable:
        assert verify_t9_procedure(tmp_path,attack)['verified']
    else:
        with pytest.raises(ValueError,match='filters must precede signing'):
            verify_t9_procedure(tmp_path,attack)


def test_stale_suite_cannot_reinclude_adjudicated_attempt_or_hide_raw_edits(tmp_path):
    import hashlib
    from securetrace.experiments.live_faults import verify_adjudications
    raw=tmp_path/'runs/attempt/run.json';raw.parent.mkdir(parents=True);raw.write_text('{}')
    review={'attempt':{'original_sha256':hashlib.sha256(raw.read_bytes()).hexdigest(),'valid':False}}
    (tmp_path/'adjudications.json').write_text(json.dumps(review))
    stale={'attempts':[{'run_id':'attempt','valid':True}]}
    with pytest.raises(ValueError,match='predates'):
        verify_adjudications(tmp_path,stale)
    corrected={'attempts':[{'run_id':'attempt','valid':False}]}
    verify_adjudications(tmp_path,corrected)
    raw.write_text('{"edited":true}')
    with pytest.raises(ValueError,match='changed'):
        verify_adjudications(tmp_path,corrected)
