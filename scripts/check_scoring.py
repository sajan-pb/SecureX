"""Grade isolated view-only answers against the private frozen answer sheet.

Only the grader reads expected answers. Restricted answers and identity-disclosure
records remain private; public results contain correctness, counts and references.
Human approval decisions, names and elapsed minutes remain explicitly pending.
"""

import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys

from fastapi.testclient import TestClient

from securetrace.crypto import canon,load_private,load_public
from securetrace.privacy.manifest import verify_bundle
from securetrace.privacy.original import verify_original
from securetrace.phase1.processes import REPO,child_environment
from securetrace.privacy.scan import scan_identifiers
from securetrace.privacy.server import create_privacy_app
from securetrace.records import verify_record_chain
from securetrace.storage import write_new


def save(path,value):
    write_new(path,canon(value)+b'\n')


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--private',type=Path,required=True)
    parser.add_argument('--phase4',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    parser.add_argument('--attempt',default='initial',help='Fresh private answer namespace for an independently preserved attempt')
    args=parser.parse_args()
    private=args.private.resolve();output=args.output.resolve()
    if not args.attempt.isalnum():
        raise ValueError('Attempt must be alphanumeric')
    if output.exists():
        raise FileExistsError('Choose a fresh scoring output')
    sheet=json.loads((private/'answer-sheet.json').read_text())
    grades=[];totals={view:{'routine_correct':0,'identity_correct':0,'case_aliases':0,'service_aliases':0} for view in ('restricted','minimized')}
    planted={field:[] for field in ('email','account_id','client_address')}
    originals={}
    for cid in sheet['cases']:
        original=json.loads((private/'exports'/cid/'restricted.json').read_text())
        verify_original(original['evidence'])
        verify_bundle(args.phase4/'analyst'/cid,load_public(args.phase4/'authority/custodian.pem'),cid)
        originals[cid]=original
        for event in original['evidence']['events']:
            for field in planted:
                planted[field].append(event['event'][field])
    for cid,expected in sheet['cases'].items():
        mapping=json.loads((private/'exports'/cid/'alias-map.json').read_text())
        for view in ('restricted','minimized'):
            if view=='restricted':
                data={'view':view,'data':originals[cid]}
            else:
                bundle=args.phase4/'analyst'/cid
                data={'view':view,'rows':[json.loads(line) for line in (bundle/'minimized.jsonl').read_text().splitlines()],
                      'questions':json.loads((bundle/'questions.json').read_text())['questions']}
            input_path=private/'scoring-inputs'/args.attempt/f'{cid}-{view}.json'
            answer_path=private/'scoring-answers'/args.attempt/f'{cid}-{view}.json'
            save(input_path,data)
            result=subprocess.run([sys.executable,'-m','securetrace.privacy.scoring','--view-input',str(input_path),'--output',str(answer_path)],
                                  capture_output=True,text=True,env=child_environment(),timeout=15)
            if result.returncode:
                raise RuntimeError(result.stderr)
            answers=json.loads(answer_path.read_text())
            for question in ('service','gap','discrepancy','same_account','email'):
                target=expected[question]
                if question=='service' and view=='minimized':
                    target=mapping['services'][target]
                correct=answers[question]['answer']==target
                grades.append({'case_id':cid,'view':view,'question':question,'correct':correct,
                               'requires_escalation':answers[question]['answer']=='requires_escalation',
                               'supporting_evidence':answers[question]['evidence'],
                               'private_answer_sha256':hashlib.sha256(answer_path.read_bytes()).hexdigest(),
                               'view_input_sha256':hashlib.sha256(input_path.read_bytes()).hexdigest()})
                totals[view]['routine_correct' if question!='email' else 'identity_correct']+=correct
            if view=='minimized':
                totals[view]['case_aliases']+=len({r['account_alias'] for r in data['rows'] if r['account_alias']})
                totals[view]['service_aliases']+=len({r['service_alias'] for r in data['rows']})
    for view in totals:
        root=private/'restricted-views' if view=='restricted' else args.phase4/'analyst'
        totals[view]['identifier_scan']=scan_identifiers(root,planted)
    credentials=json.loads((private/'credentials.json').read_text())
    cid='case-outage';analyst=next(token for token,role in credentials.items() if role['role']=='analyst' and cid in role['cases'])
    custodian=next(token for token,role in credentials.items() if role['role']=='custodian')
    key=load_private(private/'runtime/quiet/custodian/keys/private.pem')
    app=create_privacy_app(private/'exports',credentials,key)
    disclosure_summary=[]
    with TestClient(app) as client:
        for approved,reason in ((True,'Investigate the marked fictional outage event'),(False,'Unrelated identity curiosity outside the stated incident need')):
            req=client.post(f'/cases/{cid}/identity-requests',headers={'Authorization':'Bearer '+analyst},
                            json={'event_sequence':sheet['cases'][cid]['marked_event_seq'],'reason':reason})
            assert req.status_code==200
            identity=req.json()['request_id']
            decision={'approved':approved,'approver':'HUMAN_FILL: custodian confirmation pending',
                      'reason':'Scripted lab demonstration; human judgment pending','mode':'scripted_lab_demonstration'}
            response=client.post(f'/identity-requests/{identity}/decision',headers={'Authorization':'Bearer '+custodian},json=decision)
            assert response.status_code==200
            value=response.json()
            assert ('email' in value)==approved
            save(private/'disclosures'/f'{identity}.json',value)
            disclosure_summary.append({'request_id':identity,'case_id':cid,'approved_path_exercised':approved,
                                       'released_fields':sorted(value),'human_decision':'HUMAN_FILL',
                                       'approval_minutes':'HUMAN_FILL','mode':'scripted_lab_demonstration'})
        custody=client.get('/custody-records',headers={'Authorization':'Bearer '+custodian}).json()
        verify_record_chain(custody['records'],key.public_key(),'securetrace.example/custodian',custody['head'])
        save(private/'custody-after-phase5.json',custody)
    minimize=totals['minimized'];restrict=totals['restricted']
    preserve=minimize['routine_correct']==restrict['routine_correct']
    summary={'seed':sheet['seed'],'case_count':len(sheet['cases']),'run_count':1,'attempt':args.attempt,'grades':grades,'totals':totals,
             'decision_rule':'Prefer fewer direct identifiers when routine answers are preserved; otherwise identify the smallest restoring field or escalation.',
             'routine_answers_preserved':preserve,'recommended_view':'minimized' if preserve else 'requires task-specific review',
             'lost_answers':[r for r in grades if not r['correct']],
             'disclosure_paths':disclosure_summary,'human_approvals_measured':False,
             'roles':{role:'HUMAN_FILL' for role in ('service_owner','incident_lead','evidence_custodian')},
             'remaining_linkability':'Stable account alias within each case, service alias, minute-level timing, activity category and sequence. Outside knowledge can identify people; original storage remains sensitive.'}
    save(output/'scoring.json',summary)
    text=['# Paired investigation scoring','',f"Seed {sheet['seed']}; three frozen cases, five questions each. Answers were generated in separate view-only processes; only this grader read the separate answer sheet.",
          '','| View | Routine /12 | Identity /3 before approval | Identifier values / occurrences by type | Case account aliases | Approval steps / minutes |',
          '|---|---:|---:|---|---:|---|']
    for view,total in totals.items():
        counts='; '.join(f"{kind}: {value['distinct_values']} / {value['occurrences']}" for kind,value in total['identifier_scan']['by_type'].items())
        text.append(f"| {view} | {total['routine_correct']} | {total['identity_correct']} | {counts} | {total['case_aliases']} | One custodian decision path exercised; HUMAN_FILL minutes |")
    text+=['',summary['remaining_linkability'],'',f"Declared-rule recommendation: {summary['recommended_view']}. Routine answers preserved: {preserve}.",
           '','Identity answers unavailable in the minimized view require a case-specific request. The smallest escalation is the requested event\'s email, not the original case or alias map.',
           '','One approved path and one refusal path were exercised as scripted lab demonstrations. No human judgment, named approver or elapsed approval minutes is claimed. HUMAN_FILL fields remain pending.',
           '','Exact correctness flags and evidence references are in scoring.json. Restricted answers and disclosure records remain in custodian storage.']
    write_new(output/'scoring.md',('\n'.join(text)+'\n').encode())
    print(json.dumps({'routine':{v:t['routine_correct'] for v,t in totals.items()},
                      'identity_before_approval':{v:t['identity_correct'] for v,t in totals.items()},
                      'human_fields_pending':True}))


if __name__=='__main__':
    main()
