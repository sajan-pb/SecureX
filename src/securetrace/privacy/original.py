"""Verify restricted originals before applying a disclosure policy.

Source signatures, exact inclusion bytes, checkpoint consistency and witness
records are checked independently. A signed event lacking inclusion is admitted
only with a matching authenticated absence observation; that is not event truth.
"""

from datetime import datetime
import json

from cryptography.hazmat.primitives.serialization import load_pem_public_key

from securetrace.checkpoint.note import verify_checkpoint, verify_cosignature
from securetrace.crypto import canon, unb64
from securetrace.merkle.tree import leaf_hash
from securetrace.merkle.verify import verify_consistency, verify_inclusion
from securetrace.records import verify_record_chain
from securetrace.sources.messages import ZERO_HASH, verify_message


def public(pem):
    return load_pem_public_key(pem.encode())


def verify_original(evidence):
    log_public=public(evidence['log_public_key'])
    witness_public=public(evidence['witness_public_key'])
    cp=verify_checkpoint(evidence['checkpoint_note'],evidence['log_name'],log_public)
    old=verify_checkpoint(evidence['witness_checkpoint_note'],evidence['log_name'],log_public)
    verify_cosignature(evidence['witness_checkpoint_note'],evidence['witness_name'],witness_public)
    if not verify_consistency(old.size,cp.size,old.root,cp.root,[unb64(p) for p in evidence['consistency_proof']]):
        raise ValueError('Original checkpoint does not extend witness reference')
    verify_record_chain(evidence['witness_records'],witness_public,evidence['witness_name'],evidence['witness_head'])
    if 'window' in evidence:
        start=datetime.fromisoformat(evidence['window']['start'].replace('Z','+00:00')).timestamp()
        end=datetime.fromisoformat(evidence['window']['end'].replace('Z','+00:00')).timestamp()
        if start>end or evidence['witness_head']['body']['signed_at']<end:
            raise ValueError('Witness projection does not reach the declared case window')
    events={};previous={};sequences={}
    for event in sorted(evidence['events'],key=lambda e:(e['source_id'],e['event_seq'])):
        src,seq=event['source_id'],event['event_seq']
        if verify_message(event,public(evidence['source_public_keys'][src]))!='event':
            raise ValueError('Expected signed source event')
        if 'window' in evidence and not start<=datetime.fromisoformat(event['event_time'].replace('Z','+00:00')).timestamp()<=end:
            raise ValueError('Original event lies outside the declared case window')
        if seq!=sequences.get(src,0)+1 or event['prev_event_hash']!=previous.get(src,ZERO_HASH):
            raise ValueError('Original source sequence or hash chain is broken')
        events[(src,seq)]=event
        sequences[src]=seq;previous[src]=event['event_hash']
    included=set()
    for proof in evidence['inclusions']:
        raw=unb64(proof['event_bytes']);event=json.loads(raw)
        key=(event['source_id'],event['event_seq'])
        if (key not in events or canon(events[key])!=raw or proof['size']!=cp.size
                or leaf_hash(raw)!=unb64(proof['leaf_hash'])
                or not verify_inclusion(leaf_hash(raw),proof['index'],cp.size,[unb64(p) for p in proof['path']],cp.root)):
            raise ValueError('Original event does not match its inclusion proof')
        included.add(key)
    absent=set()
    for envelope in evidence['witness_records']:
        body=envelope['body']
        if body['reason']!='unlogged_events' or body.get('failure')!='valid_absence_response':
            continue
        src=body['source_id'];hb=body['heartbeat'];seq=body['sequence'];response=body['response']
        claim_cp=verify_checkpoint(body['checkpoint_note'],evidence['log_name'],log_public)
        if (verify_message(hb,public(evidence['source_public_keys'][src]))!='heartbeat'
                or hb['source_id']!=src or not 1<=seq<=hb['last_event_seq']
                or response['found'] is not False or response['event_seq']!=seq
                or response['source_id']!=src or response['size']!=claim_cp.size
                or body['checkpoint_size']!=claim_cp.size or response['index'] is not None
                or hb['last_event_seq']>body['last_event_seq']):
            raise ValueError('Invalid authenticated absence evidence')
        anchor=events.get((src,hb['last_event_seq']))
        if anchor is not None and anchor['event_hash']!=hb['last_event_hash']:
            raise ValueError('Absence heartbeat does not anchor the preserved source chain')
        absent.add((src,seq))
    missing=set(events)-included
    if not missing<=absent:
        raise ValueError('Original event lacks inclusion or authenticated absence evidence')
    return {'verified':True,'events':len(events),'included':len(included),
            'source_only_with_absence':len(missing),'checkpoint_size':cp.size,
            'limit':'Source signatures authenticate bytes, not content truth; absence response is a log assertion.'}
