"""Answer the five fixed questions solely from the supplied investigation view.

Answer generation has no answer-sheet or alias-map capability. Grading is a
separate harness operation. Marked events are selected by explicit sequence,
never by row position or semantic case name.
"""

import argparse
import json
from pathlib import Path

from securetrace.crypto import canon
from securetrace.experiments.access import verifier_files
from securetrace.privacy.bundle import minute,window_records
from securetrace.storage import write_new


def answer_view(view):
    restricted=view['view']=='restricted'
    if restricted:
        evidence=view['data']['evidence']
        events=[{'sequence':e['event_seq'],'service':e['event']['service_id'],
                 'account':e['event']['account_id'],'email':e['event']['email']} for e in evidence['events']]
        statuses=[]
        for envelope in window_records(evidence):
            body=envelope['body'];gap=body.get('gap_start')
            if body['reason']=='unlogged_events':
                event=next((e for e in evidence['events'] if e['source_id']==body['source_id'] and e['event_seq']==body['sequence']),None)
                gap=event['event_time'] if event else None
            statuses.append({'seq':body['rec_seq'],'reason':body['reason'],
                             'gap_minute':minute(gap) if gap is not None else None})
        questions=view['data']['questions']
        complete_projection='window' in evidence
    else:
        events=[{'sequence':e['sequence'],'service':e['service_alias'],'account':e['account_alias']}
                for e in view['rows'] if e['event_category'] in ('login_attempt','login_success','login_failure')]
        statuses=[{'seq':r['sequence'],**r['witness_status']} for r in view['rows']
                  if r['event_category']=='witness_observation']
        questions=view['questions']
        complete_projection=any(r['event_category']=='case_status' and r['witness_status'].get('complete_projection') is True for r in view['rows'])
    def response(answer,refs):
        return {'answer':answer,'evidence':refs}
    events.sort(key=lambda e:e['sequence'])
    services={e['service'] for e in events}
    result={'service':response(next(iter(services)) if len(services)==1 else 'insufficient evidence',
                               [f'event:{events[0]["sequence"]}'] if events else [])}
    absence=[r for r in statuses if r['reason']=='unlogged_events']
    silence=[r for r in statuses if r['reason']=='silent_source']
    unknown=[r for r in statuses if r['reason'] in ('evidence_unavailable','inconsistent_checkpoint','log_stalled')]
    if absence:
        first=min(absence,key=lambda r:r['seq']);refs=[f'witness:{first["seq"]}']
        result['gap']=response({'category':'post_collection_omission','minute':first['gap_minute']},refs)
        result['discrepancy']=response('yes',refs)
    elif silence:
        first=min(silence,key=lambda r:r['seq']);refs=[f'witness:{first["seq"]}']
        result['gap']=response({'category':'definite_reporting_gap','minute':first['gap_minute']},refs)
        result['discrepancy']=response('undetermined',refs)
    elif unknown:
        result['gap']=response('insufficient evidence',[f'witness:{unknown[0]["seq"]}'])
        result['discrepancy']=response('undetermined',[f'witness:{unknown[0]["seq"]}'])
    elif complete_projection:
        result['gap']=response({'category':'no_gap','minute':None},['case_status:0; signed manifest and declared window'])
        result['discrepancy']=response('no',['case_status:0; signed manifest and declared window'])
    else:
        result['gap']=response('insufficient evidence',[])
        result['discrepancy']=response('undetermined',[])
    q={item['id']:item for item in questions}
    def selected(seq):
        found=[e for e in events if e['sequence']==seq]
        return found[0] if len(found)==1 else None
    pair=q.get('same_account',{}).get('event_sequences',[])
    marked=[selected(seq) for seq in pair]
    result['same_account']=response(marked[0]['account']==marked[1]['account'] if len(marked)==2 and all(marked) else 'insufficient evidence',
                                    [f'event:{seq}' for seq in pair])
    email_seq=q.get('email',{}).get('event_sequence')
    event=selected(email_seq)
    result['email']=response(event['email'] if restricted and event else ('requires_escalation' if event else 'insufficient evidence'),
                             [f'event:{email_seq}'] if event else [])
    return result


def answer_file(path):
    path=Path(path)
    with verifier_files(readable=[path]):
        return answer_view(json.loads(path.read_text()))


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--view-input',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args()
    write_new(args.output,canon(answer_file(args.view_input))+b'\n')


if __name__=='__main__':
    main()
