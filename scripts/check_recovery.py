"""Reenact the frozen outage schedule with real source/log/witness processes.

Only real wall/monotonic timings are reported. The fixture's payloads and offsets
are reused, while the live source stamps current event times. Human triage and
closure decisions remain pending; source events with identifiers stay private.
"""

import argparse
from contextlib import ExitStack
from datetime import datetime
import hashlib
import json
from pathlib import Path
import socket
import time

import httpx

from securetrace.checkpoint.note import verify_checkpoint,verify_cosignature
from securetrace.crypto import canon,load_public,unb64
from securetrace.experiments.live_power import LiveGuard
from securetrace.fixtures.generator import write_fixture
from securetrace.keys import generate_keys
from securetrace.merkle.tree import leaf_hash
from securetrace.merkle.verify import verify_inclusion
from securetrace.phase1.processes import AgentProcess,service_process,write_config
from securetrace.records import verify_record_chain
from securetrace.sources.messages import verify_message
from securetrace.storage import make_private_dir,write_new


def save(path,value):
    write_new(path,canon(value)+b'\n')


def available_port():
    with socket.socket() as sock:
        sock.bind(('127.0.0.1',0))
        return sock.getsockname()[1]


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--private',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    parser.add_argument('--quiet-control',type=Path,required=True,help='A completed Phase 3 quiet run directory')
    parser.add_argument('--seed',type=int,default=20261114)
    parser.add_argument('--allow-battery',action='store_true')
    args=parser.parse_args()
    private=args.private.resolve();output=args.output.resolve()
    if private.exists() or output.exists():
        raise FileExistsError('Choose fresh recovery destinations')
    make_private_dir(private);make_private_dir(output)
    write_fixture(args.seed,private/'fixture',private/'answer-sheet.json')
    source_id='login-outage';keys=private/'keys'
    generate_keys(keys,(source_id,),initial_heartbeat_deadline_s=12)
    schedule=json.loads((private/'fixture/case-outage/schedule.json').read_text())
    events=[json.loads(line) for line in (private/'fixture/case-outage/events.jsonl').read_text().splitlines()]
    fixture_start=datetime.fromisoformat(events[0]['event_time'].replace('Z','+00:00')).replace(minute=0,second=0).timestamp()
    jobs=[(int(datetime.fromisoformat(e['event_time'].replace('Z','+00:00')).timestamp()-fixture_start),'event',e['event']) for e in events]
    jobs += [(h['send_at_s'],'heartbeat',None) for h in schedule['heartbeats']]
    jobs.sort(key=lambda job:(job[0],job[1]))
    lp,wp=available_port(),available_port();log_url=f'http://127.0.0.1:{lp}';witness_url=f'http://127.0.0.1:{wp}'
    common={'heartbeat_interval_s':2,'missed_heartbeats':3,'initial_heartbeat_deadline_s':12,
            'grace_period_s':1,'checkpoint_stall_s':6,'monitor_interval_s':.1,
            'checkpoint_interval_s':1,'delivery_retry_s':.2,'request_timeout_s':1,
            'source_registry_path':keys/'public_keys/sources.json',
            'log_public_key_path':keys/'public_keys/log-server.pem',
            'witness_public_key_path':keys/'public_keys/witness.pem',
            'log_server_url':log_url,'witness_url':witness_url}
    configs={}
    for role,port in (('log_server',lp),('witness',wp)):
        configs[role]=private/f'{role}.toml'
        write_config(configs[role],{**common,'data_dir':keys/role,'key_path':keys/role/'keys/private.pem',
                                    'port':port,'automatic_checkpoints':role=='log_server'})
    source_config=private/'source.toml'
    write_config(source_config,{'data_dir':keys/'sources'/source_id,'key_path':keys/'sources'/source_id/'keys/private.pem'})
    trace=[];signed_events=[];heartbeats=[];buffer=[];restored=None;first_verified=None
    outage=next(c for c in schedule['controls'] if c['action']=='block_source_network')
    guard=LiveGuard(output/'power',output/'clocks',allow_battery=args.allow_battery)
    with guard,ExitStack() as stack:
        if guard.reasons:
            raise RuntimeError('Recovery preflight failed; inspect power evidence')
        witness=stack.enter_context(service_process('witness',configs['witness'],witness_url,output/'witness.log',phase=2))
        log=stack.enter_context(service_process('log',configs['log_server'],log_url,output/'log.log',phase=2))
        source=AgentProcess(source_config,source_id);stack.callback(source.close)
        client=stack.enter_context(httpx.Client(timeout=5,trust_env=False))
        start_wall,start_mono=time.time(),time.monotonic()
        for offset,kind,payload in jobs:
            time.sleep(max(0,start_mono+offset-time.monotonic()))
            if guard.errors:
                raise RuntimeError('Recovery monitoring invalidated run')
            now=time.time();blocked=outage['start_s']<=offset<outage['end_s']
            if restored is None and offset>=outage['end_s']:
                restored=now
                for event in buffer:
                    response=client.post(log_url+'/ingest',json=event);response.raise_for_status()
                trace.append({'action':'service_restored','wall_s':now,'offset_s':offset,
                              'retried_sequences':[e['event_seq'] for e in buffer]})
                buffer=[]
            request={'action':kind}
            if kind=='event':
                request['event']=payload
            message=source.command(request)
            if kind=='event':
                signed_events.append(message)
                if blocked:
                    buffer.append(message)
                else:
                    client.post(log_url+'/ingest',json=message).raise_for_status()
            else:
                heartbeats.append(message)
                if not blocked:
                    client.post(log_url+'/ingest',json=message).raise_for_status()
                    client.post(witness_url+'/heartbeat',json=message).raise_for_status()
            state=client.get(witness_url+'/coverage').json()
            trace.append({'action':kind,'wall_s':now,'monotonic_s':time.monotonic(),'offset_s':offset,
                          'blocked':blocked,'counter':message.get('hb_counter',message.get('event_seq')),
                          'witness_state':state})
            if restored is not None and first_verified is None:
                response=client.get(witness_url+'/checkpoint')
                if response.status_code==200 and state['coverage'][0]['seq']>=4:
                    verify_checkpoint(response.text,'securetrace.example/log',load_public(keys/'public_keys/log-server.pem'))
                    verify_cosignature(response.text,'securetrace.example/witness',load_public(keys/'public_keys/witness.pem'))
                    first_verified={'verified_at_harness_wall_s':time.time(),'checkpoint_note':response.text,
                                    'accepted_at_witness_wall_s':state['checkpoint']['accepted_at']}
        observations=client.get(witness_url+'/records').json()
        note=client.get(witness_url+'/checkpoint').text
        cp=verify_checkpoint(note,'securetrace.example/log',load_public(keys/'public_keys/log-server.pem'))
        verify_cosignature(note,'securetrace.example/witness',load_public(keys/'public_keys/witness.pem'))
        checks=[]
        for event in signed_events:
            assert verify_message(event,load_public(keys/'public_keys/sources'/f'{source_id}.pem'))=='event'
            lookup=client.get(log_url+'/lookup',params={'src':source_id,'seq':event['event_seq'],'size':cp.size}).json()
            assert lookup['found']
            proof=client.get(log_url+'/proof/inclusion',params={'index':lookup['index'],'size':cp.size}).json()
            assert unb64(proof['event_bytes'])==canon(event)
            assert verify_inclusion(leaf_hash(canon(event)),proof['index'],cp.size,[unb64(p) for p in proof['path']],cp.root)
            checks.append({'sequence':event['event_seq'],'event_hash':event['event_hash'],'found':True,'proof':proof})
        verify_record_chain(observations['records'],load_public(keys/'public_keys/witness.pem'),'securetrace.example/witness',observations['head'])
    records=[r['body'] for r in observations['records']]
    silence=next(r for r in records if r['reason']=='silent_source')
    resume=next(r for r in records if r['reason']=='source_resumed')
    assert first_verified is not None
    quiet=json.loads((args.quiet_control/'run.json').read_text())
    assert quiet['valid'] and quiet['case']=='quiet' and quiet['result']['exposure_s']>=60
    quiet_records=(args.quiet_control/'experiment/witness/H3/records.jsonl').read_text().strip()
    assert not quiet_records
    write_new(private/'source-events.jsonl',b''.join(canon(e)+b'\n' for e in signed_events))
    save(private/'inclusion-checks.json',checks)
    save(output/'heartbeats.json',heartbeats)
    save(output/'witness-observations.json',observations)
    save(output/'trace.json',trace)
    write_new(output/'final-checkpoint.note',note.encode())
    for name in ('log-server','witness'):
        write_new(output/'public_keys'/f'{name}.pem',(keys/'public_keys'/f'{name}.pem').read_bytes())
    write_new(output/'public_keys'/f'{source_id}.pem',(keys/'public_keys/sources'/f'{source_id}.pem').read_bytes())
    summary={'seed':args.seed,'run_count':1,'case_id':'case-outage','mode':'real_separate_process_reenactment',
             'valid':not guard.reasons,'invalid_reasons':guard.reasons,'allow_battery':args.allow_battery,
             'start_wall_s':start_wall,'source_events':len(signed_events),
             'outage_start_harness_wall_s':next(r['wall_s'] for r in trace if r.get('blocked')),
             'last_healthy_heartbeat_witness_wall_s':silence['last_receive_time'],
             'first_gap_alert_witness_wall_s':silence['detected_at'],'service_restored_harness_wall_s':restored,
             'first_verified_checkpoint':first_verified,'source_resumed_record':resume,
             'triage_time_minutes':'HUMAN_FILL','service_owner':'HUMAN_FILL','closure_decision':'HUMAN_FILL',
             'accounted_sequences':[c['sequence'] for c in checks],
             'missing_interval_witness_wall_s':[silence['gap_start'],resume['resumed_at']],
             'monitoring_coverage_during_outage':'incomplete; later reconciliation does not fill unobserved activity',
             'remaining_uncertainty':'No reporting coverage during the network block; recovered signed events are accounted for, but this does not establish unobserved activity or a real incident cause.',
             'quiet_control':{'source':str(args.quiet_control),'exposure_s':quiet['result']['exposure_s'],'record_count':0}}
    save(output/'summary.json',summary)
    print(json.dumps({'valid':summary['valid'],'accounted_sequences':summary['accounted_sequences'],
                      'first_alert':silence['detected_at'],'restored':restored,'human_fields_pending':True}))
    if guard.reasons:
        raise SystemExit(1)


if __name__=='__main__':
    main()
