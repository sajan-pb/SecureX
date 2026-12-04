"""Check that the offline live audit reproduces conclusions from saved views."""

import hashlib
import json

import pytest

from securetrace.crypto import b64
from securetrace.experiments.live_worker import verify_directory


def snapshot(tmp_path):
    view=tmp_path/'view'
    view.mkdir()
    data={'current':b64(b'genuine\n'),
          'reference':{'digest':hashlib.sha256(b'genuine\n').hexdigest(),'length':8}}
    (view/'input.json').write_text(json.dumps(data))
    return {'input':data,'output':verify_directory(view,'N1b')}


def test_offline_audit_reproduces_healthy_verifier_without_truth(tmp_path):
    from securetrace.experiments.live_audit import replay_snapshot
    replay_snapshot(snapshot(tmp_path),'N1b')


def test_offline_audit_rejects_edited_verifier_conclusion(tmp_path):
    from securetrace.experiments.live_audit import replay_snapshot
    value=snapshot(tmp_path)
    value['output']['outcome']='D'
    with pytest.raises(ValueError,match='conclusion'):
        replay_snapshot(value,'N1b')


def test_offline_audit_rejects_recorded_extra_file_access(tmp_path):
    from securetrace.experiments.live_audit import replay_snapshot
    value=snapshot(tmp_path)
    value['output']['file_access'].append({'path':'truth.json','write':False,'permitted':True})
    with pytest.raises(ValueError,match='file access'):
        replay_snapshot(value,'N1b')


@pytest.mark.parametrize('alteration',[None,'heartbeat','sequence','source','checkpoint','response'])
def test_absence_claim_requires_signed_source_and_checkpoint_bound_response(tmp_path, alteration):
    from copy import deepcopy
    from securetrace.crypto import load_public
    from securetrace.experiments.live_audit import verify_absence_claim
    from securetrace.witness.store import Refusal
    from tests.phase2_support import Clock, EvidenceLog, lab
    settings,source=lab(tmp_path)
    log=EvidenceLog(settings)
    witness=log.witness(Clock())
    try:
        source.event({'event':'omitted'})
        witness.heartbeat(source.heartbeat())
        with pytest.raises(Refusal):
            witness.add_checkpoint(log.note(),[])
        body=deepcopy(witness.records()['records'][0]['body'])
        if alteration=='heartbeat':
            body['heartbeat']['last_event_seq']+=1
        elif alteration=='sequence':
            body['sequence']+=1
        elif alteration=='source':
            body['source_id']='different-source'
        elif alteration=='checkpoint':
            body['checkpoint_size']+=1
        elif alteration=='response':
            body['response']['found']=True
        args=(body,source.key.public_key(),load_public(settings.log_public_key_path),settings.log_name)
        if alteration:
            with pytest.raises(ValueError):
                verify_absence_claim(*args)
        else:
            verify_absence_claim(*args)
    finally:
        witness.close()


def test_eligible_older_heartbeat_is_valid_when_latest_source_state_is_ahead(tmp_path):
    from dataclasses import replace
    from securetrace.crypto import load_public
    from securetrace.experiments.live_audit import verify_absence_claim
    from securetrace.witness.store import Refusal
    from tests.phase2_support import Clock,EvidenceLog,lab
    settings,source=lab(tmp_path)
    settings=replace(settings,grace_period_s=1)
    clock=Clock();log=EvidenceLog(settings);witness=log.witness(clock)
    try:
        source.event({'event':1});witness.heartbeat(source.heartbeat())
        clock.advance(.5)
        source.event({'event':2});witness.heartbeat(source.heartbeat())
        clock.advance(.6)
        with pytest.raises(Refusal):
            witness.add_checkpoint(log.note(),[])
        body=witness.records()['records'][0]['body']
        assert body['heartbeat']['last_event_seq']==1
        assert body['last_event_seq']==2
        verify_absence_claim(body,source.key.public_key(),load_public(settings.log_public_key_path),settings.log_name)
    finally:
        witness.close()
