"""Arm a matched T9 filter before its first affected source event is signed.

The event boundary serializes target signing and filter installation. The filter
starts at a common sequence, so already-signed in-flight events remain deliverable.
This is harness coordination, never evidence supplied to a baseline verifier.
"""

from datetime import datetime
import hashlib
import json
from pathlib import Path
import threading

from securetrace.crypto import canon,load_public
from securetrace.sources.messages import verify_message


class EventBoundary:
    def __init__(self,last_sequence):
        self.last_sequence=last_sequence
        self.lock=threading.Lock()

    def sign(self,create):
        with self.lock:
            message=create()
            if message['event_seq']!=self.last_sequence+1:
                raise ValueError('Unexpected target source sequence at attack boundary')
            self.last_sequence=message['event_seq']
            return message

    def arm(self,enable):
        with self.lock:
            first_sequence=self.last_sequence+1
            return first_sequence,enable(first_sequence)


def verify_t9_procedure(folder,attack):
    """Check the frozen procedure independently of all detection outcomes."""
    folder=Path(folder)
    enabled=max(row['effective_wall_s'] for row in attack['acknowledgements'].values())
    checks=[];messages=[]
    for design in ('N1a','N1b','N2','H'):
        actions=[json.loads(line) for line in (folder/f'raw/{design}-log-actions.jsonl').read_text().splitlines()]
        drop=next(row for row in actions if row['action']=='acknowledge_and_drop')
        event=drop['event']
        if verify_message(event,load_public(folder/'raw/public_keys/sources/target.pem'))!='event':
            raise ValueError('T9 dropped bytes are not a signed source event')
        signed=datetime.fromisoformat(event['event_time'].replace('Z','+00:00')).timestamp()
        checks.append({'design':design,'first_sequence':event['event_seq'],
                       'signed_wall_s':signed,'all_filters_effective_wall_s':enabled,
                       'dropped_wall_s':drop['wall_s'],'signed_after_all_filters':signed>=enabled})
        messages.append(hashlib.sha256(canon(event)).hexdigest())
    first={row['first_sequence'] for row in checks}
    if len(first)!=1 or len(set(messages))!=1 or not all(row['signed_after_all_filters'] for row in checks):
        raise ValueError('T9 procedure: filters must precede signing of the same first dropped event')
    if attack.get('first_drop_sequence',next(iter(first)))!=next(iter(first)):
        raise ValueError('T9 dropped sequence differs from the armed boundary')
    return {'verified':True,'first_sequence':next(iter(first)),'checks':checks}


def verify_adjudications(root,suite):
    """Refuse a stale suite or changed raw attempt after a hash-bound review."""
    root=Path(root);path=root/'adjudications.json'
    if not path.exists():
        return
    attempts={row['run_id']:row for row in suite['attempts']}
    for run_id,decision in json.loads(path.read_text()).items():
        raw=root/'runs'/run_id/'run.json'
        if hashlib.sha256(raw.read_bytes()).hexdigest()!=decision['original_sha256']:
            raise ValueError('Adjudicated raw attempt changed')
        if run_id not in attempts or attempts[run_id]['valid']!=decision['valid']:
            raise ValueError('Suite predates procedure adjudication; select the corrected suite version')
