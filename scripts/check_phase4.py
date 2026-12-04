"""Measure privacy exports and real HTTP/CLI permission checks on frozen cases.

Protocol fixture time is simulated and labeled. Public output contains minimized
bundles and measurements; source evidence, aliases, credentials and answer sheet
remain in private storage. Existing outputs are never overwritten.
"""

import argparse
import hashlib
import json
from pathlib import Path
import secrets
import shutil
import socket
import subprocess
import sys
import time

import httpx

from securetrace.crypto import canon,load_private,load_public
from securetrace.fixtures.generator import write_fixture
from securetrace.phase1.processes import child_environment,stop,REPO
from securetrace.privacy.bundle import create_bundle,reproduce_minimized
from securetrace.privacy.cases import run_case
from securetrace.privacy.manifest import verify_bundle
from securetrace.privacy.scan import scan_identifiers
from securetrace.storage import make_private_dir,write_new


def save(path,value):
    write_new(path,canon(value)+b'\n')


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--seed',type=int,default=20261114)
    parser.add_argument('--private',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args()
    private=args.private.resolve();output=args.output.resolve()
    if private.exists() or output.exists():
        raise FileExistsError('Choose fresh private and result destinations')
    make_private_dir(private);make_private_dir(output)
    started=time.monotonic()
    write_fixture(args.seed,private/'fixture',private/'answer-sheet.json')
    cases=[];planted={'email':[],'account_id':[],'client_address':[]};key=None
    for kind in ('quiet','outage','omission'):
        case,evidence,execution=run_case(private/'fixture'/f'case-{kind}',private/'runtime'/kind)
        if key is None:
            key=load_private(private/'runtime'/kind/'custodian/keys/private.pem')
            public_source=private/'runtime'/kind/'public_keys/custodian.pem'
        bundle=create_bundle(private/'exports',case['case_id'],evidence,case['questions'],key)
        reproduced=reproduce_minimized(bundle/'restricted.json',bundle/'alias-map.json')
        assert reproduced==(bundle/'analyst/minimized.jsonl').read_bytes()
        restricted_view=private/'restricted-views'/case['case_id']
        write_new(restricted_view/'restricted.json',(bundle/'restricted.json').read_bytes())
        for event in evidence['events']:
            for field in planted:
                planted[field].append(event['event'][field])
        cases.append({'case_id':case['case_id'],'execution':execution,'custodian_reproduction':True,
                      'verification':json.loads((bundle/'restricted.json').read_text())['verification']})
    write_new(output/'authority/custodian.pem',public_source.read_bytes())
    credentials={};tokens={}
    for case in cases:
        cid=case['case_id'];token=secrets.token_urlsafe(32);tokens[cid]=token
        credentials[token]={'role':'analyst','name':'Lab analyst','cases':[cid]}
        write_new(private/'tokens'/f'{cid}.txt',(token+'\n').encode())
    custodian=secrets.token_urlsafe(32)
    credentials[custodian]={'role':'custodian','name':'Lab custodian','cases':[]}
    write_new(private/'tokens/custodian.txt',(custodian+'\n').encode())
    save(private/'credentials.json',credentials)
    with socket.socket() as sock:
        sock.bind(('127.0.0.1',0));port=sock.getsockname()[1]
    config={'private_root':str(private/'exports'),'credentials_path':str(private/'credentials.json'),
            'custodian_key_path':str(private/'runtime/quiet/custodian/keys/private.pem'),
            'host':'127.0.0.1','port':port}
    save(private/'server.json',config)
    checks=[]
    with (output/'server.log').open('xb') as logs:
        server=subprocess.Popen([sys.executable,str(REPO/'scripts/start_case_server.py'),'--config',str(private/'server.json')],
                                stdout=logs,stderr=subprocess.STDOUT,env=child_environment())
        try:
            url=f'http://127.0.0.1:{port}'
            with httpx.Client(timeout=5,trust_env=False) as client:
                deadline=time.monotonic()+15
                while True:
                    if server.poll() is not None:
                        raise RuntimeError('Case server exited; inspect server.log')
                    try:
                        if client.get(url+'/health').status_code==200:
                            break
                    except httpx.HTTPError:
                        pass
                    if time.monotonic()>deadline:
                        raise RuntimeError('Case server readiness timeout')
                    time.sleep(.05)
                for index,case in enumerate(cases):
                    cid=case['case_id'];other=cases[(index+1)%len(cases)]['case_id']
                    for endpoint,label in ((f'/cases/{cid}/restricted','raw_denied'),
                                           (f'/cases/{cid}/alias-map','map_denied'),
                                           (f'/cases/{other}/export','other_case_denied')):
                        response=client.get(url+endpoint,headers={'Authorization':'Bearer '+tokens[cid]})
                        assert response.status_code==403
                        checks.append({'case_id':cid,'check':label,'status':response.status_code,'response':response.json()})
                    raw=client.get(f'{url}/cases/{cid}/restricted',headers={'Authorization':'Bearer '+custodian})
                    assert raw.status_code==200
                    checks.append({'case_id':cid,'check':'custodian_positive_control','status':200,
                                   'response_sha256':hashlib.sha256(raw.content).hexdigest()})
                    for view,expected in (('restricted',1),('alias-map',1),('minimized',0)):
                        destination=output/'analyst'/cid if view=='minimized' else private/'denied-downloads'/f'{cid}-{view}'
                        command=[sys.executable,str(REPO/'scripts/case_client.py'),'--url',url,
                                 '--token-file',str(private/'tokens'/f'{cid}.txt'),'--case',cid,'--view',view,
                                 '--output',str(destination),'--custodian-public-key',str(output/'authority/custodian.pem')]
                        result=subprocess.run(command,capture_output=True,text=True,env=child_environment(),timeout=15)
                        assert result.returncode==expected,(result.stdout,result.stderr)
                        checks.append({'case_id':cid,'check':f'cli_{view}','exit_code':result.returncode,
                                       'stdout':result.stdout,'stderr':result.stderr})
                    case['manifest_verification']=verify_bundle(output/'analyst'/cid,load_public(output/'authority/custodian.pem'),cid)
                    case['restricted_exposure']=scan_identifiers(private/'restricted-views'/cid,planted)
                    case['minimized_exposure']=scan_identifiers(output/'analyst'/cid,planted)
                    assert all(v['occurrences']==0 for v in case['minimized_exposure']['by_type'].values())
                custody=client.get(url+'/custody-records',headers={'Authorization':'Bearer '+custodian}).json()
                save(private/'custody-after-phase4.json',custody)
        finally:
            stop(server)
    # A changed minimized row must fail, while the saved analyst bundle stays intact.
    control=output/'analyst'/cases[0]['case_id']
    tampered=private/'tampered-control'
    shutil.copytree(control,tampered)
    with (tampered/'minimized.jsonl').open('ab') as stream:
        stream.write(b'{}\n')
    try:
        verify_bundle(tampered,load_public(output/'authority/custodian.pem'))
    except ValueError as exc:
        checks.append({'check':'tampered_row_rejected','error':str(exc)})
    else:
        raise AssertionError('Tampered minimized bytes were accepted')
    summary={'seed':args.seed,'case_count':len(cases),'run_count':1,
             'mode':'real_HTTP_role_checks; in-process_protocol_fixtures_with_simulated_clock',
             'cases':cases,'checks':checks,'runtime_s':time.monotonic()-started,
             'whole_analyst_bundle_scan':scan_identifiers(output/'analyst',planted),
             'private_answer_sheet':'not copied into either view',
             'privacy_limit':'Case aliases, rounded times, service/activity patterns and sequence remain linkable.'}
    save(output/'summary.json',summary)
    text=['# Privacy export measurements','',f"Fixture seed: {args.seed}. Three cases; one paired export per case.",
          '','| Case | Original events | Included | Source-only with absence | Minimized identifier occurrences | Manifest |',
          '|---|---:|---:|---:|---:|---|']
    for case in cases:
        verify=case['verification']
        text.append(f"| {case['case_id']} | {verify['events']} | {verify['included']} | {verify['source_only_with_absence']} | {sum(v['occurrences'] for v in case['minimized_exposure']['by_type'].values())} | verified |")
    text+=['','Raw/map/other-case requests and CLI view-switch attempts were denied; authorized analyst and custodian controls succeeded. Exact HTTP/CLI outputs are in summary.json.',
           '','Fixture clocks were simulated. These are measured export/permission outcomes, not wall-clock detection latency. Restricted originals, source proofs, aliases, credentials and answer sheet remain in ignored private storage.',
           '','A custodian account must own the server storage. An analyst uses scoped credentials over HTTP. Tokens do not protect files from an administrator or the custodian OS account.']
    write_new(output/'privacy.md',('\n'.join(text)+'\n').encode())
    print(json.dumps({'verified':True,'cases':len(cases),'recorded_checks':len(checks),'output':str(output)}))


if __name__=='__main__':
    main()
