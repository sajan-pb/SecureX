"""Prepare and independently verify an exact-file hash evidence package.

The custodian-signed hash report binds every supplementary file. A caller must
pin the custodian key outside the package. Part B stays blank; verification does
not establish legal admissibility, content truth or pre-observation completeness.
"""

import hashlib
import json
from pathlib import Path
import sqlite3
import time

from cryptography.exceptions import InvalidSignature

from securetrace.crypto import b64,canon,unb64
from securetrace.evidence.timeline import build_timeline
from securetrace.privacy.original import verify_original
from securetrace.records import append_record,initialize_records,signed_head,verify_record_chain
from securetrace.storage import write_new


FOOTER='Draft — preparation package, not a legal certificate'


def prepare_package(directory,evidence,custodian_key,metadata):
    verification=verify_original(evidence)
    directory=Path(directory)
    if directory.exists():
        raise FileExistsError('Package already exists; choose a fresh destination')
    export=b''.join(canon(event)+b'\n' for event in evidence['events'])
    digest=hashlib.sha256(export).hexdigest()
    with sqlite3.connect(':memory:') as db:
        db.row_factory=sqlite3.Row
        initialize_records(db)
        record=append_record(db,custodian_key,'securetrace.example/custodian','package_prepared',time.time(),
                             export_sha256=digest,metadata=metadata,custodian='HUMAN_FILL: named evidence custodian')
        custody={'records':[record],'head':signed_head(db,custodian_key,'securetrace.example/custodian',time.time())}
    parts={'export.jsonl':export,'supplementary.json':canon(evidence)+b'\n',
           'timeline.json':canon(build_timeline(evidence))+b'\n','custody.json':canon(custody)+b'\n',
           'part-a.json':canon({'record_description':'Synthetic signed incident events in the declared verified range',
                                'algorithm':'SHA-256','export_file':'export.jsonl','export_sha256':digest,
                                'metadata':metadata,'part_b':'','footer':FOOTER,
                                'optional_timestamp_hook':None,'timestamp_status':'not measured; optional service not used'})+b'\n'}
    for name,content in parts.items():
        write_new(directory/name,content)
    body={'format':'securetrace-preparation-v1','primary_file':'export.jsonl','primary_sha256':digest,
          'files':{name:hashlib.sha256(content).hexdigest() for name,content in parts.items()},
          'metadata':metadata,'original_verification':verification,'footer':FOOTER}
    write_new(directory/'hash-report.json',canon({'body':body,'signature':b64(custodian_key.sign(canon(body)))})+b'\n')
    return {'export_sha256':digest,'files':len(parts),'verification':verification}


def verify_package(directory,custodian_public):
    directory=Path(directory)
    report=json.loads((directory/'hash-report.json').read_text());body=report['body']
    try:
        custodian_public.verify(unb64(report['signature']),canon(body))
    except InvalidSignature as exc:
        raise ValueError('Invalid hash-report signature') from exc
    expected={'export.jsonl','supplementary.json','timeline.json','custody.json','part-a.json'}
    if body['format']!='securetrace-preparation-v1' or set(body['files'])!=expected:
        raise ValueError('Unexpected package format or files')
    if {path.name for path in directory.iterdir()}!=expected|{'hash-report.json'}:
        raise ValueError('Unexpected extra files in package')
    for name,digest in body['files'].items():
        path=directory/name
        if path.is_symlink() or hashlib.sha256(path.read_bytes()).hexdigest()!=digest:
            raise ValueError(f'Package file digest mismatch: {name}')
    raw=(directory/'export.jsonl').read_bytes();digest=hashlib.sha256(raw).hexdigest()
    if body['primary_file']!='export.jsonl' or digest!=body['primary_sha256']:
        raise ValueError('Primary export digest mismatch')
    evidence=json.loads((directory/'supplementary.json').read_text())
    if raw!=b''.join(canon(event)+b'\n' for event in evidence['events']):
        raise ValueError('Primary bytes differ from verified originals')
    verification=verify_original(evidence)
    if body['original_verification']!=verification:
        raise ValueError('Hash report verification summary does not reproduce')
    custody=json.loads((directory/'custody.json').read_text())
    verify_record_chain(custody['records'],custodian_public,'securetrace.example/custodian',custody['head'])
    if custody['records'][0]['body']['export_sha256']!=digest:
        raise ValueError('Custody record does not bind the primary file')
    if json.loads((directory/'timeline.json').read_text())!=build_timeline(evidence):
        raise ValueError('Timeline does not reproduce from signed evidence')
    part=json.loads((directory/'part-a.json').read_text())
    if (part['part_b']!='' or part['footer']!=FOOTER or part['export_sha256']!=digest or body['footer']!=FOOTER
            or part['metadata']!=body['metadata'] or part['algorithm']!='SHA-256' or part['export_file']!='export.jsonl'):
        raise ValueError('Part A/Part B preparation boundary is invalid')
    return {'verified':True,'export_sha256':digest,'source_events':verification['events'],
            'witness_records':len(evidence['witness_records']),'metadata':body['metadata'],'footer':FOOTER}
