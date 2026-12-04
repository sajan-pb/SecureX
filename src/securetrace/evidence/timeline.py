"""Merge signed event times and witness observations without inventing a cause.

Unavailable evidence and an uncorroborated failed checkpoint check remain unknown.
Confirmed tampering requires an independently verified contradiction; this
timeline never promotes an observation into that class automatically.
"""

from datetime import datetime

from securetrace.checkpoint.note import verify_checkpoint
from securetrace.crypto import unb64
from securetrace.merkle.tree import MerkleLog
from securetrace.privacy.original import public


CLASSES=('definite reporting gap','probable suppression','confirmed tampering','unknown cause')


def classify_record(body):
    return {'silent_source':'definite reporting gap','source_resumed':'definite reporting gap',
            'log_stalled':'definite reporting gap','unlogged_events':'probable suppression',
            'evidence_unavailable':'unknown cause','inconsistent_checkpoint':'unknown cause'}[body['reason']]


def verify_history_change(comparison):
    """Require complete current leaves and two authenticated checkpoint roots.

The old checkpoint must be independently retained under the declared trust
model. A bad consistency path alone is insufficient for this classification.
"""
    key=public(comparison['log_public_key']);origin=comparison['log_name']
    old=verify_checkpoint(comparison['retained_note'],origin,key)
    new=verify_checkpoint(comparison['current_note'],origin,key)
    tree=MerkleLog(unb64(entry) for entry in comparison['current_entries'])
    if len(tree)!=new.size or tree.root()!=new.root or new.size<old.size:
        raise ValueError('History comparison is incomplete or does not match the current root')
    return tree.root(old.size)!=old.root


def build_timeline(evidence):
    entries=[]
    for event in evidence['events']:
        entries.append({'kind':'source_event','time':datetime.fromisoformat(event['event_time'].replace('Z','+00:00')).timestamp(),
                        'source_id':event['source_id'],'event_seq':event['event_seq'],
                        'classification':None,'evidence':'export.jsonl'})
    for envelope in evidence['witness_records']:
        body=envelope['body']
        entries.append({'kind':'witness_record','time':body['detected_at'],
                        'source_id':body.get('source_id'),'record_seq':body['rec_seq'],
                        'classification':classify_record(body),'reason':body['reason'],
                        'record_hash':envelope['record_hash'],'evidence':'supplementary.json#witness_records'})
    for index,comparison in enumerate(evidence.get('history_comparisons',[])):
        changed=verify_history_change(comparison)
        if changed:
            entries.append({'kind':'independent_history_check','time':comparison['observed_at'],
                            'classification':'confirmed tampering',
                            'evidence':f'supplementary.json#history_comparisons/{index}'})
    entries.sort(key=lambda r:(r['time'],r['kind']))
    used={r['classification'] for r in entries}
    return {'classes':list(CLASSES),'entries':entries,
            'classes_without_evidence_in_this_package':[c for c in CLASSES if c not in used],
            'confirmed_tampering_rule':'Requires an independently verified contradiction, not a failed lookup or unavailable proof.',
            'clock_limit':'Event times are source assertions; witness detections use its own clock. True cross-machine offset is not measured.'}
