"""Export retained public coverage evidence and independently audit live artifacts.

Read runtime databases only after their processes stop. Export no private keys,
then verify coverage signatures, leaf/proof bindings, per-source chains and raw
record chains using pinned public artifacts. No truth file informs verification.
"""

import argparse
from collections import defaultdict
from datetime import datetime
import hashlib
import json
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory

from securetrace.checkpoint.note import verify_checkpoint, verify_cosignature
from securetrace.crypto import b64, canon, load_public, unb64
from securetrace.experiments.structural import save
from securetrace.experiments.live_worker import verify_directory
from securetrace.experiments.live_faults import verify_t9_procedure,verify_adjudications
from securetrace.merkle.tree import leaf_hash
from securetrace.merkle.verify import verify_inclusion
from securetrace.records import verify_record_chain
from securetrace.sources.messages import ZERO_HASH, verify_message


def replay_snapshot(snapshot, design):
    """Reproduce one saved verifier conclusion using only its public input."""
    expected=snapshot['output']
    access=expected.get('file_access',[])
    if (len(access)!=1 or Path(access[0]['path']).name!='input.json'
            or access[0]['write'] or not access[0]['permitted']):
        raise ValueError('Unexpected recorded verifier file access')
    with TemporaryDirectory(prefix='securetrace-audit-') as temporary:
        directory=Path(temporary)
        (directory/'input.json').write_bytes(canon(snapshot['input']))
        observed=verify_directory(directory,design)
    # The fresh capability has a different path; every semantic result must match.
    if ({k:v for k,v in observed.items() if k!='file_access'} !=
            {k:v for k,v in expected.items() if k!='file_access'}):
        raise ValueError('Saved verifier conclusion does not reproduce')


def verify_absence_claim(body, source_public, log_public, log_name):
    """Check the signed claim and checkpoint-specific absence response as evidence.

The response is the log's assertion, not a cryptographic non-inclusion proof.
This check cannot determine why the sequence was absent from that checkpoint.
"""
    heartbeat=body['heartbeat']
    if verify_message(heartbeat,source_public)!='heartbeat':
        raise ValueError('Coverage claim is not a signed heartbeat')
    cp=verify_checkpoint(body['checkpoint_note'],log_name,log_public)
    seq=body['sequence'];src=body['source_id'];response=body['response']
    if not (body['reason']=='unlogged_events' and body['failure']=='valid_absence_response'
            and heartbeat['source_id']==src and 1<=seq<=heartbeat['last_event_seq']
            and heartbeat['last_event_seq']<=body['last_event_seq']
            and cp.size==body['checkpoint_size']==response['size']
            and response['source_id']==src and response['event_seq']==seq
            and response['found'] is False and response['index'] is None):
        raise ValueError('Absence evidence does not bind the source, sequence and checkpoint')


def absence_timings(body, instance, journal, publications, covered):
    """Expose measured timing anchors without guessing a delay's underlying cause."""
    src,seq=body['source_id'],body['sequence']
    sources=[r for r in journal if r['channel']=='source' and r['kind']=='event'
             and r['source']==src and r['message']['event_seq']==seq]
    deliveries=[r for r in journal if r['channel']=='event' and r['destination']=='H'
                and r['message']['source_id']==src and r['message']['event_seq']==seq]
    return {'instance':instance,'record_seq':body['rec_seq'],'source_id':src,'event_seq':seq,
            'checkpoint_size':body['checkpoint_size'],'detected_at':body['detected_at'],
            'heartbeat_received_at':body['heartbeat_received_at'],
            'candidate_published_wall_s':[r['wall_s'] for r in publications if r.get('note')==body['checkpoint_note']],
            'source_output_observed_wall_s':[r['wall_s'] for r in sources],
            'event_delivery':[{'sent_wall_s':r['sent_wall_s'],'completed_wall_s':r['completed_wall_s'],
                               'status':r['status'],'retries':r['retries']} for r in deliveries],
            'present_in_exported_verified_coverage':any(r['src']==src and r['seq']==seq for r in covered),
            'cause':'not inferred; candidate absence and delivery timing do not establish suppression'}


def audit(root, private, output, suite_name='suite.json'):
    suite=json.loads((root/suite_name).read_text())
    verify_adjudications(root,suite)
    totals={'runs':0,'covered_events':0,'signed_records':0,'heartbeats':0,'checkpoint_deliveries':0,'verifier_snapshots':0}
    per_run=[]
    for attempt in suite['attempts']:
        if not attempt['valid']:
            continue
        run_id=attempt['run_id'];folder=root/'runs'/run_id/'experiment'
        result=attempt['result']
        log_public=load_public(folder/'raw/public_keys/H.pem')
        report={'run_id':run_id,'case':attempt['case'],'seed':attempt['seed'],'checks':[],
                'absence_timing_evidence':[]}
        for path in sorted((folder/'verifiers').glob('*/*.json')):
            name=path.parent.name
            replay_snapshot(json.loads(path.read_text()),'H' if name.startswith('H') else name)
            totals['verifier_snapshots']+=1
        report['checks'].append('all_verifier_snapshots_reproduced_without_truth')
        journal=[json.loads(line) for line in (folder/'raw/timings.jsonl').read_text().splitlines()]
        publications=[json.loads(line) for line in (folder/'raw/H-log-actions.jsonl').read_text().splitlines()]
        grouped=defaultdict(list)
        for row in journal:
            if row['channel']=='heartbeat':
                message=row['message']
                key=(message['source_id'],message['hb_counter'])
                grouped[key].append(row)
                assert row['bytes_sha256']==hashlib.sha256(canon(message)).hexdigest()
                assert row['sent_mono_s']>=row['scheduled_mono']
        for key, rows in grouped.items():
            assert len({r['bytes_sha256'] for r in rows})==1
            assert len({r['scheduled_mono'] for r in rows})==1
            assert len({r['destination'] for r in rows})==len(rows)
        totals['heartbeats']+=len(grouped)
        candidates=defaultdict(list)
        for row in journal:
            if row['channel']=='checkpoint':
                candidates[row['scheduled_mono']].append(row)
        for due, rows in candidates.items():
            assert len({r['request']['note'] for r in rows})==1
            totals['checkpoint_deliveries']+=len(rows)
        report['checks']+=['heartbeat_signed_bytes_identical','heartbeat_deadlines_identical','delivery_not_before_deadline','checkpoint_candidate_bytes_identical']
        for k in (2,3,4):
            name=f'H{k}';directory=folder/'witness'/name
            path=directory/'verified-events.json'
            if not path.exists():
                with sqlite3.connect(f'file:{private/run_id/name/"witness/state.sqlite3"}?mode=ro',uri=True) as db:
                    db.row_factory=sqlite3.Row
                    rows=[{**dict(r),'event_bytes':b64(bytes(r['event_bytes'])),'proof':json.loads(r['proof'])}
                          for r in db.execute('SELECT * FROM verified_events ORDER BY src, seq')]
                save(path,rows)
            rows=json.loads(path.read_text())
            previous=defaultdict(lambda:ZERO_HASH);seqs=defaultdict(int)
            for row in rows:
                raw=unb64(row['event_bytes']);event=json.loads(raw);proof=row['proof']
                assert verify_message(event,load_public(folder/'raw/public_keys/sources'/f'{row["src"]}.pem'))=='event'
                assert event['source_id']==row['src'] and event['event_seq']==row['seq']==seqs[row['src']]+1
                assert event['prev_event_hash']==previous[row['src']]
                assert event['event_hash']==row['hash']
                cp=verify_checkpoint(row['checkpoint_note'],'securetrace.example/log',log_public)
                assert raw==unb64(proof['event_bytes']) and leaf_hash(raw)==unb64(proof['leaf_hash'])
                assert verify_inclusion(leaf_hash(raw),proof['index'],cp.size,[unb64(p) for p in proof['path']],cp.root)
                previous[row['src']]=row['hash'];seqs[row['src']]=row['seq']
            records=[json.loads(line) for line in (directory/'records.jsonl').read_text().splitlines()]
            head=json.loads((directory/'head.json').read_text())
            verify_record_chain(records,load_public(folder/'raw/public_keys'/f'{name}.pem'),f'securetrace.example/witness-k{k}',head)
            for record in records:
                body=record['body']
                if body['reason']=='unlogged_events':
                    verify_absence_claim(body,load_public(folder/'raw/public_keys/sources'/f'{body["source_id"]}.pem'),
                                         log_public,'securetrace.example/log')
                    report['absence_timing_evidence'].append(absence_timings(body,name,journal,publications,rows))
            receipts=json.loads((directory/'heartbeat-receipts.json').read_text())
            counters=defaultdict(int)
            for hb in receipts:
                message=hb['body'];src=message['source_id']
                assert verify_message(message,load_public(folder/'raw/public_keys/sources'/f'{src}.pem'))=='heartbeat'
                assert message['hb_counter']>counters[src]
                counters[src]=message['hb_counter']
            totals['covered_events']+=len(rows);totals['signed_records']+=len(records)
        if attempt['case']=='T9':
            report['T9_procedure']=verify_t9_procedure(folder,result['attack'])
            dispatch=result['attack']['dispatch_wall_s']
            first=[]
            signed={row['message']['event_seq']:datetime.fromisoformat(row['message']['event_time']).timestamp() for row in journal
                    if row['channel']=='source' and row['kind']=='event' and row['source']=='target'}
            for design in ('N1a','N1b','N2','H'):
                actions=[json.loads(line) for line in (folder/'raw'/f'{design}-log-actions.jsonl').read_text().splitlines()]
                drops=[row for row in actions if row['action']=='acknowledge_and_drop']
                assert drops
                first.append(drops[0]['event']['event_seq'])
                assert signed[first[-1]]>=dispatch
            assert len(set(first))==1
            report['checks'].append('same_first_T9_drop_signed_after_dispatch')
        totals['runs']+=1
        per_run.append(report)
    save(output,{'verified':True,'counts':totals,'runs':per_run,
                 'auditor_sha256':hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
                 'input_suite':suite_name,'input_suite_sha256':hashlib.sha256((root/suite_name).read_bytes()).hexdigest()})
    return totals


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root',type=Path,required=True)
    parser.add_argument('--private',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    parser.add_argument('--suite-name',default='suite.json')
    args=parser.parse_args()
    print(json.dumps(audit(args.root,args.private,args.output,args.suite_name)))


if __name__=='__main__':
    main()
