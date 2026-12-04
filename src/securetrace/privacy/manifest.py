"""Verify a custodian-signed minimized file against an independently pinned key.

The signature binds case, policy and exact file digest. It does not prove that
redaction was appropriate; that requires custodian access to originals and map.
"""

import hashlib
import json
from pathlib import Path

from cryptography.exceptions import InvalidSignature

from securetrace.crypto import canon,unb64


def verify_bytes(files, public, expected_case=None):
    manifest=json.loads(files['manifest.json'])
    if set(manifest)!={'body','signature'}:
        raise ValueError('Unexpected unsigned manifest fields')
    body=manifest['body']
    if set(body)!={'case_id','checkpoint_ref','policy_version','file_name','sha256','questions_sha256'}:
        raise ValueError('Unexpected signed manifest fields')
    try:
        public.verify(unb64(manifest['signature']),canon(body))
    except InvalidSignature as exc:
        raise ValueError('Invalid custodian manifest signature') from exc
    if expected_case is not None and body['case_id']!=expected_case:
        raise ValueError('Wrong case in manifest')
    if body['file_name']!='minimized.jsonl' or body['policy_version']!='minimized-v1':
        raise ValueError('Unsupported minimized policy or file')
    if hashlib.sha256(files['minimized.jsonl']).hexdigest()!=body['sha256']:
        raise ValueError('Minimized file digest mismatch')
    if hashlib.sha256(files['questions.json']).hexdigest()!=body['questions_sha256']:
        raise ValueError('Question sheet digest mismatch')
    return {'verified':True,'case_id':body['case_id'],'sha256':body['sha256'],
            'checkpoint_ref':body['checkpoint_ref'],'policy_version':body['policy_version']}


def verify_bundle(directory, public, expected_case=None):
    directory=Path(directory)
    return verify_bytes({name:(directory/name).read_bytes() for name in
                         ('minimized.jsonl','questions.json','manifest.json')},public,expected_case)
