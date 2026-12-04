"""Build restricted and allowlisted views with fresh, case-local random aliases.

Original evidence is verified before output. Only safe columns and projected
witness statuses enter the analyst bundle; mappings and original proofs stay
in a private custodian directory. Same-account linkage remains within a case.
"""

from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
import secrets

from securetrace.crypto import b64,canon
from securetrace.fixtures.generator import QUESTIONS
from securetrace.privacy.original import verify_original
from securetrace.storage import make_private_dir,write_new


MINIMIZED_FIELDS={'case_id','service_alias','event_category','sequence','time_minute','witness_status','account_alias'}
CASE_ID=re.compile(r'case-[a-z0-9][a-z0-9-]{0,63}\Z')


def minute(value):
    stamp=datetime.fromtimestamp(value,timezone.utc) if isinstance(value,(float,int)) else datetime.fromisoformat(value.replace('Z','+00:00'))
    return stamp.astimezone(timezone.utc).replace(second=0,microsecond=0).isoformat().replace('+00:00','Z')


def window_records(evidence):
    """Select observations in the frozen window, retaining their original indices."""
    if 'window' not in evidence:
        return evidence['witness_records']
    window=evidence['window']
    start=datetime.fromisoformat(window['start'].replace('Z','+00:00')).timestamp()
    end=datetime.fromisoformat(window['end'].replace('Z','+00:00')).timestamp()
    return [record for record in evidence['witness_records']
            if start<=record['body']['detected_at']<=end]


def _project_rows(case_id,evidence,accounts,services,create_aliases=False):
    rows=[]
    for message in sorted(evidence['events'],key=lambda e:(e['source_id'],e['event_seq'])):
        event=message['event'];raw_account=event['account_id'];service=event['service_id']
        if raw_account not in accounts:
            if not create_aliases:
                raise ValueError('Saved case mapping lacks an account')
            accounts[raw_account]={'alias':'a_'+secrets.token_hex(12),'email':event['email']}
        elif accounts[raw_account]['email']!=event['email']:
            raise ValueError('Conflicting identity for an account')
        if service not in services:
            if not create_aliases:
                raise ValueError('Saved case mapping lacks a service')
            services[service]='s_'+secrets.token_hex(12)
        category=event['category']
        if category not in ('login_attempt','login_success','login_failure'):
            raise ValueError('Event category is outside the export allowlist')
        rows.append({'case_id':case_id,'service_alias':services[service],
                     'event_category':category,'sequence':message['event_seq'],
                     'time_minute':minute(message['event_time']),'witness_status':'signed_source_event',
                     'account_alias':accounts[raw_account]['alias']})
    if len(services)!=1:
        raise ValueError('This policy supports one service per incident case')
    observations=window_records(evidence)
    for envelope in observations:
        body=envelope['body']
        if (body['reason'] not in ('silent_source','source_resumed','log_stalled','unlogged_events',
                                   'evidence_unavailable','inconsistent_checkpoint')
                or body['classification'] not in ('definite reporting gap','probable suppression','confirmed tampering','unknown cause')):
            raise ValueError('Witness status is outside the minimized policy')
        status={'reason':body['reason'],'classification':body['classification'],
                'gap_minute':minute(body['gap_start']) if body.get('gap_start') is not None else None}
        # Absence uses the first independently reported sequence's minute;
        # no raw heartbeat, source ID, free text or proof enters this projection.
        if body['reason']=='unlogged_events':
            event=next((e for e in evidence['events'] if e['source_id']==body['source_id'] and e['event_seq']==body['sequence']),None)
            status['gap_minute']=minute(event['event_time']) if event else None
        rows.append({'case_id':case_id,'service_alias':next(iter(services.values())),
                     'event_category':'witness_observation','sequence':body['rec_seq'],
                     'time_minute':minute(body['detected_at']),'witness_status':status,'account_alias':None})
    rows.append({'case_id':case_id,'service_alias':next(iter(services.values())),
                 'event_category':'case_status','sequence':0,'time_minute':minute(evidence['window']['end']),
                 'account_alias':None,'witness_status':{'reason':'case_summary','complete_projection':True,
                   'window_start_minute':minute(evidence['window']['start']),
                   'window_end_minute':minute(evidence['window']['end']),
                   'witness_record_count':len(observations)}})
    return b''.join(canon(row)+b'\n' for row in rows)


def reproduce_minimized(restricted_file,mapping_file):
    """Reproduce exact redacted bytes using custodian-only originals and mapping."""
    original=json.loads(Path(restricted_file).read_text())
    mapping=json.loads(Path(mapping_file).read_text())
    if original['case_id']!=mapping['case_id']:
        raise ValueError('Saved mapping belongs to another case')
    verify_original(original['evidence'])
    return _project_rows(original['case_id'],original['evidence'],mapping['accounts'],mapping['services'])


def create_bundle(root,case_id,evidence,questions,custodian_key):
    if not CASE_ID.fullmatch(case_id):
        raise ValueError('Invalid case ID')
    verification=verify_original(evidence)
    if 'window' not in evidence:
        raise ValueError('A frozen incident window is required for a complete status projection')
    path=Path(root)/case_id
    if path.exists() or path.is_symlink():
        raise FileExistsError('Case export already exists; no files replaced')
    accounts={};services={}
    minimized=_project_rows(case_id,evidence,accounts,services,create_aliases=True)
    prompts=dict(QUESTIONS);safe_questions=[]
    for question in questions:
        identity=question['id']
        if identity not in prompts:
            raise ValueError('Unknown investigation question')
        safe={'id':identity,'prompt':prompts[identity]}
        for field in ('event_sequence','event_sequences'):
            if field in question:
                values=question[field] if field=='event_sequences' else [question[field]]
                if not isinstance(values,list) or any(type(v) is not int or v<1 for v in values):
                    raise ValueError('Questions require positive event sequences')
                safe[field]=values if field=='event_sequences' else values[0]
        safe_questions.append(safe)
    question_bytes=canon({'case_id':case_id,'questions':safe_questions})+b'\n'
    manifest={'case_id':case_id,'checkpoint_ref':hashlib.sha256(evidence['checkpoint_note'].encode()).hexdigest(),
              'policy_version':'minimized-v1','file_name':'minimized.jsonl',
              'sha256':hashlib.sha256(minimized).hexdigest(),
              'questions_sha256':hashlib.sha256(question_bytes).hexdigest()}
    make_private_dir(path)
    write_new(path/'restricted.json',canon({'case_id':case_id,'evidence':evidence,'questions':questions,'verification':verification})+b'\n')
    write_new(path/'alias-map.json',canon({'case_id':case_id,'accounts':accounts,'services':services})+b'\n')
    write_new(path/'analyst/minimized.jsonl',minimized)
    write_new(path/'analyst/questions.json',question_bytes)
    write_new(path/'analyst/manifest.json',canon({'body':manifest,'signature':b64(custodian_key.sign(canon(manifest)))})+b'\n')
    return path
