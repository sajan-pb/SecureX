"""Exercise the frozen Module 9 schedules through real signing and protocol code.

These small fixture runs use an explicitly simulated clock and an in-process
HTTP transport; they supply privacy evidence, not measured wall-clock latency.
Originals and answer sheets stay outside public results and analyst views.
"""

from dataclasses import replace
from datetime import datetime,timezone
import json
from pathlib import Path
import time

import httpx

from securetrace.collector.store import Collector
from securetrace.config import load_settings
from securetrace.crypto import canon
from securetrace.keys import generate_keys
from securetrace.sources.agent import SourceAgent
from securetrace.storage import write_new
from securetrace.witness.store import Refusal,Witness


class CaseClock:
    def __init__(self,now):
        self.now=now
    def __call__(self):
        return self.now


def run_case(input_directory,private):
    inputs=Path(input_directory);private=Path(private)
    case=json.loads((inputs/'case.json').read_text())
    schedule=json.loads((inputs/'schedule.json').read_text())
    unsigned=[json.loads(line) for line in (inputs/'events.jsonl').read_text().splitlines()]
    started=time.monotonic()
    src=case['source_id'];start=datetime.fromisoformat(case['window_start'].replace('Z','+00:00')).timestamp()
    clock=CaseClock(start)
    generate_keys(private,(src,),initial_heartbeat_deadline_s=6)
    common=replace(load_settings(environ={}),source_registry_path=private/'public_keys/sources.json',
                   log_public_key_path=private/'public_keys/log-server.pem',
                   witness_public_key_path=private/'public_keys/witness.pem',heartbeat_interval_s=2,
                   missed_heartbeats=3,initial_heartbeat_deadline_s=6,grace_period_s=1,
                   checkpoint_stall_s=6,reorder_window_s=2,evidence_retry_count=0,
                   automatic_checkpoints=False)
    collector=Collector(replace(common,data_dir=private/'log_server',key_path=private/'log_server/keys/private.pem'),clock)
    def handle(request):
        size=int(request.url.params['size'])
        if request.url.path=='/lookup':
            value=collector.lookup(request.url.params['src'],int(request.url.params['seq']),size)
        elif request.url.path=='/proof/inclusion':
            value=collector.inclusion(int(request.url.params['index']),size)
        else:
            return httpx.Response(404)
        return httpx.Response(200,json=value)
    client=httpx.Client(base_url='http://fixture.invalid',transport=httpx.MockTransport(handle))
    witness=Witness(replace(common,data_dir=private/'witness',key_path=private/'witness/keys/private.pem'),clock,client=client)
    source=SourceAgent(src,private/'sources'/src/'keys/private.pem',private/'sources'/src)
    events=[];buffer=[];exchanges=[];actions=[]
    by_time={int(datetime.fromisoformat(e['event_time'].replace('Z','+00:00')).timestamp()-start):e for e in unsigned}
    controls=schedule['controls']
    outage=next((c for c in controls if c['action']=='block_source_network'),None)
    omitted=next((c['event_seq'] for c in controls if c['action']=='omit_event_at_collector'),None)
    try:
        for second in range(schedule['duration_s']+1):
            clock.now=start+second
            blocked=outage is not None and outage['start_s']<=second<outage['end_s']
            if outage is not None and second==outage['end_s']:
                for event in buffer:
                    collector.ingest(event)
                actions.append({'offset_s':second,'action':'service_restored','retried_sequences':[e['event_seq'] for e in buffer]})
                buffer=[]
            if second in by_time:
                item=by_time[second]
                event=source.event(item['event'],item['event_time'])
                events.append(event)
                if blocked:
                    buffer.append(event)
                elif event['event_seq']!=omitted:
                    collector.ingest(event)
                else:
                    actions.append({'offset_s':second,'action':'omit_after_signing','event_seq':omitted})
            if second%2==0:
                timestamp=datetime.fromtimestamp(clock.now,timezone.utc).isoformat().replace('+00:00','Z')
                heartbeat=source.heartbeat(timestamp)
                if not blocked:
                    collector.ingest(heartbeat)
                    witness.heartbeat(heartbeat)
            collector.expire()
            witness.tick()
            note=collector.checkpoint()
            prior=witness.latest_checkpoint()
            old_size=int(prior.splitlines()[1]) if prior else 0
            size=int(note.splitlines()[1])
            proof=collector.consistency(old_size,size)['proof']
            try:
                witness.add_checkpoint(note,proof)
                result='accepted'
            except Refusal as exc:
                result=exc.code
            exchanges.append({'offset_s':second,'checkpoint_size':size,'result':result})
        note=collector.latest_checkpoint();size=int(note.splitlines()[1])
        witnessed=witness.latest_checkpoint();old_size=int(witnessed.splitlines()[1])
        inclusions=[]
        for event in events:
            lookup=collector.lookup(src,event['event_seq'],size)
            if lookup['found']:
                inclusions.append(collector.inclusion(lookup['index'],size))
        observations=witness.records()
        evidence={'events':events,'checkpoint_note':note,'witness_checkpoint_note':witnessed,
                  'window':{'start':case['window_start'],'end':case['window_end']},
                  'consistency_proof':collector.consistency(old_size,size)['proof'],
                  'log_name':common.log_name,'witness_name':common.witness_name,
                  'log_public_key':common.log_public_key_path.read_text(),
                  'witness_public_key':common.witness_public_key_path.read_text(),
                  'source_public_keys':{src:(private/'public_keys/sources'/f'{src}.pem').read_text()},
                  'witness_records':observations['records'],'witness_head':observations['head'],
                  'inclusions':inclusions}
        execution={'case_id':case['case_id'],'seed':schedule['seed'],
                   'mode':'in_process_real_protocol_with_simulated_clock','simulated_duration_s':schedule['duration_s'],
                   'actual_execution_runtime_s':time.monotonic()-started,'wall_latency':'not measured',
                   'exchanges':exchanges,'actions':actions,'state':witness.state()}
        write_new(private/'original-evidence.json',canon(evidence)+b'\n')
        write_new(private/'execution.json',canon(execution)+b'\n')
        return case,evidence,execution
    finally:
        witness.close()
