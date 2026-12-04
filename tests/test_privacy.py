"""Exercise the privacy boundary with genuine signed source and witness material."""

from dataclasses import replace
import json
import os

import pytest
from fastapi.testclient import TestClient

from securetrace.crypto import canon, load_private
from securetrace.sources.messages import ZERO_HASH
from tests.phase2_support import Clock, EvidenceLog, lab


@pytest.fixture
def original(tmp_path):
    settings,source=lab(tmp_path/'keys')
    clock=Clock(1794646800)
    messages=[source.event({'service_id':'campus-login','category':'login_attempt',
                            'account_id':'planted-account','email':'planted@example.invalid',
                            'client_address':'192.0.2.99','free_text':'private planted note'},
                           '2026-11-14T09:00:05Z') for _ in range(2)]
    log=EvidenceLog(settings,messages)
    witness=log.witness(clock)
    try:
        witness.heartbeat(source.heartbeat())
        note=log.note()
        witness.add_checkpoint(note,[])
        clock.advance(5)
        witness.heartbeat(source.heartbeat())
        tree=log.tree
        from securetrace.crypto import b64
        from securetrace.merkle.tree import leaf_hash
        from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
        return {'events':messages,'window':{'start':'2026-11-14T09:00:00Z','end':'2026-11-14T09:00:05Z'},
                'checkpoint_note':note,'witness_checkpoint_note':witness.latest_checkpoint(),
                'consistency_proof':[],'log_name':settings.log_name,'witness_name':settings.witness_name,
                'log_public_key':settings.log_public_key_path.read_text(),
                'witness_public_key':settings.witness_public_key_path.read_text(),
                'source_public_keys':{'test-source':source.key.public_key().public_bytes(Encoding.PEM,PublicFormat.SubjectPublicKeyInfo).decode()},
                'witness_records':witness.records()['records'],'witness_head':witness.records()['head'],
                'inclusions':[{'index':i,'size':len(tree),'event_bytes':b64(canon(m)),
                               'leaf_hash':b64(leaf_hash(canon(m))),
                               'path':[b64(p) for p in tree.inclusion_proof(i,len(tree))]} for i,m in enumerate(messages)]}
    finally:
        witness.close()


def case(tmp_path, original, name='case-one'):
    from securetrace.privacy.bundle import create_bundle
    key=load_private(tmp_path/'keys/custodian/keys/private.pem')
    return create_bundle(tmp_path/'private',name,original,
                         [{'id':'same_account','event_sequences':[1,2]}],key)


def test_minimized_manifest_verifies_and_changed_row_fails(tmp_path,original):
    from securetrace.privacy.manifest import verify_bundle
    path=case(tmp_path,original)
    public=load_private(tmp_path/'keys/custodian/keys/private.pem').public_key()
    assert verify_bundle(path/'analyst',public)['verified']
    with (path/'analyst/minimized.jsonl').open('ab') as stream:
        stream.write(b'{}\n')
    with pytest.raises(ValueError,match='digest'):
        verify_bundle(path/'analyst',public)


def test_minimized_whole_bundle_has_only_allowed_fields_and_no_planted_identifiers(tmp_path,original):
    from securetrace.privacy.bundle import MINIMIZED_FIELDS
    path=case(tmp_path,original)
    rows=[json.loads(line) for line in (path/'analyst/minimized.jsonl').read_text().splitlines()]
    assert rows and all(set(row)==MINIMIZED_FIELDS for row in rows)
    for file in (path/'analyst').iterdir():
        content=file.read_text()
        for planted in ('planted-account','planted@example.invalid','192.0.2.99','private planted note'):
            assert planted not in content
    assert rows[0]['account_alias']==rows[1]['account_alias']
    assert rows[0]['time_minute']=='2026-11-14T09:00:00Z'


def test_fresh_case_aliases_cannot_link_identical_accounts(tmp_path,original):
    first=case(tmp_path,original)
    second=case(tmp_path,original,'case-two')
    def aliases(path):
        return {r['account_alias'] for r in map(json.loads,(path/'analyst/minimized.jsonl').read_text().splitlines()) if r['account_alias']}
    assert aliases(first).isdisjoint(aliases(second))


def test_custodian_reproduces_exact_minimized_bytes_from_saved_mapping(tmp_path,original):
    from securetrace.privacy.bundle import reproduce_minimized
    path=case(tmp_path,original)
    assert reproduce_minimized(path/'restricted.json',path/'alias-map.json')==(path/'analyst/minimized.jsonl').read_bytes()
    mapping=json.loads((path/'alias-map.json').read_text())
    mapping['accounts'].clear()
    (path/'alias-map.json').write_text(json.dumps(mapping))
    with pytest.raises(ValueError,match='mapping lacks'):
        reproduce_minimized(path/'restricted.json',path/'alias-map.json')


def test_unverified_original_is_refused_before_export(tmp_path,original):
    original['events'][0]['event']['email']='edited@example.invalid'
    with pytest.raises(ValueError):
        case(tmp_path,original)
    assert not (tmp_path/'private/case-one/analyst/minimized.jsonl').exists()


@pytest.fixture
def client(tmp_path,original):
    from securetrace.privacy.server import create_privacy_app
    case(tmp_path,original)
    case(tmp_path,original,'case-two')
    app=create_privacy_app(tmp_path/'private',{
        'analyst-secret':{'role':'analyst','cases':['case-one']},
        'custodian-secret':{'role':'custodian','cases':[]}},
        load_private(tmp_path/'keys/custodian/keys/private.pem'))
    with TestClient(app) as value:
        yield value


@pytest.mark.parametrize('resource',['restricted','alias-map'])
def test_analyst_denied_raw_files_and_alias_map_separately(client,resource):
    assert client.get(f'/cases/case-one/{resource}',headers={'Authorization':'Bearer analyst-secret'}).status_code==403


def test_analyst_denied_another_case(client):
    assert client.get('/cases/case-two/export',headers={'Authorization':'Bearer analyst-secret'}).status_code==403


def test_analyst_cannot_bypass_with_restricted_view_flag(client):
    assert client.get('/cases/case-one/export?view=restricted',headers={'Authorization':'Bearer analyst-secret'}).status_code==403


def test_authorized_analyst_and_custodian_access_succeed(client):
    for token,path in [('analyst-secret','export'),('custodian-secret','restricted'),('custodian-secret','alias-map')]:
        assert client.get(f'/cases/case-one/{path}',headers={'Authorization':f'Bearer {token}'}).status_code==200
    assert client.get('/cases/case-one/export').status_code==401


def test_private_bundle_permissions(tmp_path,original):
    path=case(tmp_path,original)
    assert path.stat().st_mode & 0o077==0
    assert (path/'restricted.json').stat().st_mode & 0o077==0
    assert (path/'alias-map.json').stat().st_mode & 0o077==0


def test_identity_approval_releases_only_requested_email_and_refusal_releases_none(client):
    analyst={'Authorization':'Bearer analyst-secret'}
    custodian={'Authorization':'Bearer custodian-secret'}
    decisions=[]
    for approved in (True,False):
        request=client.post('/cases/case-one/identity-requests',headers=analyst,
                            json={'event_sequence':1,'reason':'Investigate the marked fictional login'}).json()
        body={'approved':approved,'approver':'Test custodian','reason':'Lab decision','mode':'scripted_test'}
        denied=client.post(f'/identity-requests/{request["request_id"]}/decision',headers=analyst,json=body)
        assert denied.status_code==403
        response=client.post(f'/identity-requests/{request["request_id"]}/decision',headers=custodian,json=body)
        assert response.status_code==200
        value=response.json()
        if approved:
            assert value['email']=='planted@example.invalid'
            assert set(value)=={'request_id','case_id','approved','event_sequence','email'}
        else:
            assert 'email' not in value
        assert client.post(f'/identity-requests/{request["request_id"]}/decision',headers=custodian,json=body).status_code==409
        decisions.append(value)
    chain=client.get('/custody-records',headers=custodian).json()
    reasons=[r['body']['reason'] for r in chain['records']]
    assert 'identity_disclosed' in reasons and 'identity_refused' in reasons


def test_changed_questions_fail_manifest_and_wrong_case_is_rejected(tmp_path,original):
    from securetrace.privacy.manifest import verify_bundle
    path=case(tmp_path,original)
    public=load_private(tmp_path/'keys/custodian/keys/private.pem').public_key()
    with pytest.raises(ValueError,match='case'):
        verify_bundle(path/'analyst',public,'case-two')
    (path/'analyst/questions.json').write_text('{}')
    with pytest.raises(ValueError,match='digest'):
        verify_bundle(path/'analyst',public)


def test_question_projection_does_not_copy_free_text_or_identifiers(tmp_path,original):
    from securetrace.privacy.bundle import create_bundle
    key=load_private(tmp_path/'keys/custodian/keys/private.pem')
    path=create_bundle(tmp_path/'private','case-one',original,
                       [{'id':'email','event_sequence':1,'prompt':'planted@example.invalid',
                         'answer':'planted-account','free_text':'private note'}],key)
    text=(path/'analyst/questions.json').read_text()
    assert 'planted' not in text and 'private note' not in text
    assert json.loads(text)['questions'][0]['event_sequence']==1


def test_manifest_rejects_unsigned_extra_fields(tmp_path,original):
    from securetrace.privacy.manifest import verify_bundle
    path=case(tmp_path,original)
    manifest=path/'analyst/manifest.json'
    value=json.loads(manifest.read_text());value['extra_identity']='planted@example.invalid'
    manifest.write_text(json.dumps(value))
    with pytest.raises(ValueError,match='fields'):
        verify_bundle(path/'analyst',load_private(tmp_path/'keys/custodian/keys/private.pem').public_key())


def test_source_only_event_without_authenticated_absence_is_rejected(tmp_path,original):
    original['inclusions']=original['inclusions'][:1]
    with pytest.raises(ValueError,match='inclusion or authenticated absence'):
        case(tmp_path,original)


def test_analyst_bundle_symlink_does_not_expose_restricted_file(client,tmp_path):
    file=tmp_path/'private/case-one/analyst/minimized.jsonl'
    file.unlink()
    try:
        file.symlink_to(tmp_path/'private/case-one/restricted.json')
    except OSError:
        pytest.skip('Symlink creation is unavailable on this platform/account')
    response=client.get('/cases/case-one/export',headers={'Authorization':'Bearer analyst-secret'})
    assert response.status_code==409
    assert 'planted' not in response.text


def test_frozen_case_window_excludes_later_alert_in_both_views(tmp_path,original):
    from copy import deepcopy
    import sqlite3
    from securetrace.records import append_record,initialize_records,signed_head
    from securetrace.privacy.scoring import answer_view
    key=load_private(tmp_path/'keys/witness/keys/private.pem')
    with sqlite3.connect(':memory:') as db:
        db.row_factory=sqlite3.Row
        initialize_records(db)
        record=append_record(db,key,original['witness_name'],'silent_source',1794646810,
                             classification='definite reporting gap',gap_start=1794646808)
        original['witness_records']=[record]
        original['witness_head']=signed_head(db,key,original['witness_name'],1794646810)
    for name,end,expected in [('case-before','2026-11-14T09:00:05Z','no_gap'),
                               ('case-including','2026-11-14T09:00:10Z','definite_reporting_gap')]:
        evidence=deepcopy(original);evidence['window']['end']=end
        path=case(tmp_path,evidence,name)
        rows=[json.loads(line) for line in (path/'analyst/minimized.jsonl').read_text().splitlines()]
        questions=json.loads((path/'analyst/questions.json').read_text())['questions']
        minimized=answer_view({'view':'minimized','rows':rows,'questions':questions})
        restricted=answer_view({'view':'restricted','data':json.loads((path/'restricted.json').read_text())})
        assert minimized['gap']['answer']['category']==expected
        assert restricted['gap']['answer']==minimized['gap']['answer']
        summary=next(r for r in rows if r['event_category']=='case_status')
        assert summary['witness_status']['witness_record_count']==(end.endswith('10Z'))
