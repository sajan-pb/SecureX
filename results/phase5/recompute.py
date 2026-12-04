"""Recompute review counts from saved grades and authenticated recovery records."""
import json
from pathlib import Path
from securetrace.crypto import load_public
from securetrace.records import verify_record_chain

root=Path(__file__).resolve().parent
s=json.loads((root/'scoring/scoring.json').read_text())
o=json.loads((root/'recovery/witness-observations.json').read_text())
verify_record_chain(o['records'],load_public(root/'recovery/public_keys/witness.pem'),
                    'securetrace.example/witness',o['head'])
resume=next(r['body'] for r in o['records'] if r['body']['reason']=='source_resumed')
print(json.dumps({'restricted_routine_correct':sum(g['correct'] for g in s['grades'] if g['view']=='restricted' and g['question']!='email'),
                  'minimized_routine_correct':sum(g['correct'] for g in s['grades'] if g['view']=='minimized' and g['question']!='email'),
                  'restricted_identity_correct':sum(g['correct'] for g in s['grades'] if g['view']=='restricted' and g['question']=='email'),
                  'skipped_heartbeat_counters':resume['resumed_counter']-resume['last_hb_counter']-1},indent=2))
