"""Detect edited export bytes and supplemental evidence without legal claims."""
import json

import pytest

from tests.test_privacy import original
from securetrace.crypto import load_private


def test_package_verifies_from_public_artifacts_and_leaves_part_b_blank(tmp_path,original):
    from securetrace.evidence.package import prepare_package,verify_package
    key=load_private(tmp_path/'keys/custodian/keys/private.pem')
    path=tmp_path/'package'
    prepare_package(path,original,key,{'seed':20261114,'run_count':1,'case_id':'test-case'})
    assert verify_package(path,key.public_key())['verified']
    part=json.loads((path/'part-a.json').read_text())
    assert part['part_b']==''
    assert part['footer']=='Draft — preparation package, not a legal certificate'


@pytest.mark.parametrize('file',['export.jsonl','supplementary.json','timeline.json','custody.json'])
def test_package_rejects_edited_primary_or_supplemental_file(tmp_path,original,file):
    from securetrace.evidence.package import prepare_package,verify_package
    key=load_private(tmp_path/'keys/custodian/keys/private.pem')
    path=tmp_path/'package'
    prepare_package(path,original,key,{'seed':20261114,'run_count':1})
    with (path/file).open('ab') as stream:
        stream.write(b' ')
    with pytest.raises(ValueError,match='digest'):
        verify_package(path,key.public_key())


def test_evidence_unavailable_is_unknown_cause_never_suppression():
    from securetrace.evidence.timeline import classify_record
    assert classify_record({'reason':'evidence_unavailable'})=='unknown cause'
    assert classify_record({'reason':'inconsistent_checkpoint'})=='unknown cause'
    assert classify_record({'reason':'silent_source'})=='definite reporting gap'
    assert classify_record({'reason':'unlogged_events'})=='probable suppression'


def test_confirmed_history_change_needs_recomputed_contradiction_and_has_growth_control():
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
    from securetrace.checkpoint.note import checkpoint_text,sign_note
    from securetrace.crypto import b64
    from securetrace.merkle.tree import MerkleLog
    from securetrace.evidence.timeline import verify_history_change
    key=Ed25519PrivateKey.generate();origin='example/log'
    old=MerkleLog([b'first',b'second'])
    def comparison(entries):
        tree=MerkleLog(entries)
        return {'log_name':origin,'log_public_key':key.public_key().public_bytes(Encoding.PEM,PublicFormat.SubjectPublicKeyInfo).decode(),
                'retained_note':sign_note(checkpoint_text(origin,len(old),old.root()),origin,key),
                'current_note':sign_note(checkpoint_text(origin,len(tree),tree.root()),origin,key),
                'current_entries':[b64(e) for e in entries]}
    assert not verify_history_change(comparison([b'first',b'second',b'growth']))
    assert verify_history_change(comparison([b'edited',b'second',b'growth']))
    value=comparison([b'first',b'second',b'growth']);value['current_entries'][0]=b64(b'not matching root')
    with pytest.raises(ValueError):
        verify_history_change(value)
