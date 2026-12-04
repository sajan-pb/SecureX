"""Enforce authenticated case and role permissions at the local server boundary.

CLI choices cannot grant access. Analyst credentials receive only their assigned
case's allowlisted bundle; restricted files and identity decisions require a
custodian credential. The server must run as the custodian OS account.
"""

import hashlib
import hmac
import json
from pathlib import Path
import sqlite3
import time
import uuid

from fastapi import FastAPI,Header,HTTPException

from securetrace.crypto import b64,canon
from securetrace.database import database
from securetrace.privacy.bundle import CASE_ID
from securetrace.privacy.manifest import verify_bytes
from securetrace.records import append_record,initialize_records,signed_head


def create_privacy_app(root,credentials,custodian_key):
    root=Path(root).resolve()
    roles={hashlib.sha256(token.encode()).hexdigest():dict(value) for token,value in credentials.items()}
    if not roles or any(v.get('role') not in ('analyst','custodian') for v in roles.values()):
        raise ValueError('Explicit analyst/custodian credentials required')
    audit_path=root/'access.sqlite3'
    with database(audit_path) as db:
        initialize_records(db)
        db.execute('CREATE TABLE IF NOT EXISTS requests(id TEXT PRIMARY KEY,case_id TEXT,requester TEXT,seq INTEGER,reason TEXT,state TEXT)')
    app=FastAPI(title='SecureTrace case access')

    def principal(authorization):
        if not authorization or not authorization.startswith('Bearer '):
            raise HTTPException(401,'Bearer credential required')
        candidate=hashlib.sha256(authorization[7:].encode()).hexdigest()
        for digest,value in roles.items():
            if hmac.compare_digest(candidate,digest):
                return {**value,'name':value.get('name',value['role'])}
        raise HTTPException(401,'Invalid credential')

    def access(case_id,authorization,restricted=False):
        user=principal(authorization)
        if (not CASE_ID.fullmatch(case_id) or
                (user['role']!='custodian' and (restricted or case_id not in user.get('cases',[])))):
            raise HTTPException(403,'Case or role not authorized')
        path=root/case_id
        if path.is_symlink() or not path.is_dir() or path.resolve().parent!=root:
            raise HTTPException(404,'Case not found')
        return user,path

    def record(reason,**fields):
        with database(audit_path) as db:
            db.execute('BEGIN IMMEDIATE')
            return append_record(db,custodian_key,'securetrace.example/custodian',reason,time.time(),**fields)

    def read_case_file(case_path,relative):
        path=case_path/relative
        if path.is_symlink() or path.parent.is_symlink() or not path.resolve().is_relative_to(case_path) or not path.is_file():
            raise HTTPException(409,'Unsafe or missing case artifact')
        return path.read_bytes()

    @app.get('/health')
    def health():
        return {'role':'case-access'}

    @app.get('/cases/{case_id}/export')
    def export(case_id:str,view:str='minimized',authorization:str|None=Header(None)):
        user,path=access(case_id,authorization,restricted=view!='minimized')
        if view not in ('minimized','restricted'):
            raise HTTPException(422,'Unknown export view')
        record('export_access',case_id=case_id,requester=user['name'],view=view)
        if view=='restricted':
            return json.loads(read_case_file(path,'restricted.json'))
        files={name:read_case_file(path,'analyst/'+name) for name in ('minimized.jsonl','questions.json','manifest.json')}
        try:
            verify_bytes(files,custodian_key.public_key(),case_id)
        except (ValueError,KeyError,TypeError) as exc:
            raise HTTPException(409,'Case bundle verification failed') from exc
        return {'case_id':case_id,'files':{name:b64(content) for name,content in files.items()}}

    @app.get('/cases/{case_id}/restricted')
    def restricted(case_id:str,authorization:str|None=Header(None)):
        user,path=access(case_id,authorization,restricted=True)
        record('restricted_access',case_id=case_id,requester=user['name'])
        return json.loads(read_case_file(path,'restricted.json'))

    @app.get('/cases/{case_id}/alias-map')
    def mapping(case_id:str,authorization:str|None=Header(None)):
        user,path=access(case_id,authorization,restricted=True)
        record('alias_map_access',case_id=case_id,requester=user['name'])
        return json.loads(read_case_file(path,'alias-map.json'))

    @app.post('/cases/{case_id}/identity-requests')
    def request_identity(case_id:str,request:dict,authorization:str|None=Header(None)):
        user,path=access(case_id,authorization)
        seq=request.get('event_sequence');reason=request.get('reason')
        if type(seq) is not int or seq<1 or not isinstance(reason,str) or not reason.strip():
            raise HTTPException(422,'Event sequence and case-specific reason required')
        identity=str(uuid.uuid4())
        with database(audit_path) as db:
            db.execute('INSERT INTO requests VALUES(?,?,?,?,?,?)',(identity,case_id,user['name'],seq,reason,'pending'))
            append_record(db,custodian_key,'securetrace.example/custodian','identity_requested',time.time(),
                          request_id=identity,case_id=case_id,requester=user['name'],reason_text=reason,event_sequence=seq)
        return {'request_id':identity,'state':'pending'}

    @app.post('/identity-requests/{request_id}/decision')
    def decide(request_id:str,decision:dict,authorization:str|None=Header(None)):
        user=principal(authorization)
        if user['role']!='custodian':
            raise HTTPException(403,'Custodian decision required')
        if type(decision.get('approved')) is not bool or not decision.get('approver') or not decision.get('reason'):
            raise HTTPException(422,'Explicit decision, approver and reason required')
        with database(audit_path) as db:
            db.execute('BEGIN IMMEDIATE')
            row=db.execute('SELECT * FROM requests WHERE id=?',(request_id,)).fetchone()
            if row is None:
                raise HTTPException(404,'Request not found')
            if row['state']!='pending':
                raise HTTPException(409,'Request already decided')
            _,path=access(row['case_id'],authorization,restricted=True)
            result={'request_id':request_id,'case_id':row['case_id'],'approved':decision['approved']}
            if decision['approved']:
                evidence=json.loads(read_case_file(path,'restricted.json'))['evidence']
                events=[e for e in evidence['events'] if e['event_seq']==row['seq']]
                if len(events)!=1:
                    raise HTTPException(422,'Requested event identity is ambiguous or absent')
                result.update(event_sequence=row['seq'],email=events[0]['event']['email'])
            now=time.time()
            append_record(db,custodian_key,'securetrace.example/custodian','identity_disclosed' if decision['approved'] else 'identity_refused',now,
                          request_id=request_id,case_id=row['case_id'],requester=row['requester'],
                          event_sequence=row['seq'],reason_text=row['reason'],decision_reason=decision['reason'],
                          approver=decision['approver'],authenticated_decider=user['name'],
                          decision_mode=decision.get('mode','human'),disclosure=result)
            db.execute('UPDATE requests SET state=? WHERE id=?',('approved' if decision['approved'] else 'refused',request_id))
        return result

    @app.get('/custody-records')
    def custody(authorization:str|None=Header(None)):
        user=principal(authorization)
        if user['role']!='custodian':
            raise HTTPException(403,'Custodian access required')
        with database(audit_path) as db:
            records=[json.loads(row[0]) for row in db.execute('SELECT envelope FROM records ORDER BY seq')]
            return {'records':records,'head':signed_head(db,custodian_key,'securetrace.example/custodian',time.time())}
    return app
