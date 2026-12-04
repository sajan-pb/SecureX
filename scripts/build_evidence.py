"""Prepare a public synthetic evidence example from a stopped valid live run.

Read the log database only to reconstruct proofs at the independently retained
witness checkpoint. Export only witness-verified source ranges. The selected
Phase 3 payloads contain no Module 9 direct identifiers or alias map.
"""

import argparse
import json
from pathlib import Path
import sqlite3

from securetrace.checkpoint.note import verify_checkpoint,verify_cosignature
from securetrace.crypto import b64,canon,load_private,load_public
from securetrace.evidence.package import prepare_package
from securetrace.merkle.tree import MerkleLog,leaf_hash


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--run',type=Path,required=True)
    parser.add_argument('--private-run',type=Path,required=True)
    parser.add_argument('--custodian-key',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    parser.add_argument('--k',type=int,choices=(2,3,4),default=3)
    args=parser.parse_args()
    run=json.loads((args.run/'run.json').read_text())
    if not run['valid']:
        raise ValueError('Cannot prepare evidence from an invalid run')
    root=args.run/'experiment';name=f'H{args.k}'
    snapshot=json.loads((root/run['result']['snapshots'][name]).read_text())
    note=snapshot['input']['note']
    public=root/'raw/public_keys'
    cp=verify_checkpoint(note,'securetrace.example/log',load_public(public/'H.pem'))
    verify_cosignature(note,f'securetrace.example/witness-k{args.k}',load_public(public/f'{name}.pem'))
    database=args.private_run/'H/log_server/state.sqlite3'
    with sqlite3.connect(f'file:{database.resolve()}?mode=ro',uri=True) as db:
        entries=[bytes(row[0]) for row in db.execute('SELECT body FROM entries WHERE idx<? ORDER BY idx',(cp.size,))]
    tree=MerkleLog(entries)
    if len(tree)!=cp.size or tree.root()!=cp.root:
        raise ValueError('Stored prefix differs from independently retained witness root')
    coverage=json.loads((root/'witness'/name/'state.json').read_text())['coverage']
    limits={r['src']:r['seq'] for r in coverage}
    events=[];proofs=[]
    for index,raw in enumerate(entries):
        event=json.loads(raw)
        if 'event_seq' not in event or event['event_seq']>limits.get(event['source_id'],0):
            continue
        events.append(event)
        proofs.append({'index':index,'size':cp.size,'event_bytes':b64(raw),'leaf_hash':b64(leaf_hash(raw)),
                       'path':[b64(p) for p in tree.inclusion_proof(index,cp.size)]})
    events.sort(key=lambda e:(e['source_id'],e['event_seq']))
    exported_limits={src:max(e['event_seq'] for e in events if e['source_id']==src)
                     for src in {e['source_id'] for e in events}}
    records=[json.loads(line) for line in (root/'witness'/name/'records.jsonl').read_text().splitlines()]
    head=json.loads((root/'witness'/name/'head.json').read_text())
    evidence={'events':events,'checkpoint_note':note,'witness_checkpoint_note':note,'consistency_proof':[],
              'log_name':'securetrace.example/log','witness_name':f'securetrace.example/witness-k{args.k}',
              'log_public_key':(public/'H.pem').read_text(),'witness_public_key':(public/f'{name}.pem').read_text(),
              'source_public_keys':{p.stem:p.read_text() for p in (public/'sources').glob('*.pem')},
              'witness_records':records,'witness_head':head,'inclusions':proofs}
    result=prepare_package(args.output,evidence,load_private(args.custodian_key),
                           {'seed':run['seed'],'run_count':1,'case_id':args.run.name,'k':args.k,
                            'source_ranges':{src:{'first':1,'last':seq} for src,seq in exported_limits.items()},
                            'witness_retained_verified_limits':limits,
                            'clock_scope':'real separate-process live run; guarded wall/monotonic clocks',
                            'coverage_limit':'Only exported verified ranges; no claim for events outside them.'})
    print(json.dumps(result,indent=2))


if __name__=='__main__':
    main()
