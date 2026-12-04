"""Download an authorized case view; the server decides roles and case scope.

Changing --view cannot grant access. New output files are private and exclusive.
Minimized downloads require an independently pinned custodian public key.
"""
import argparse
import json
from pathlib import Path

import httpx

from securetrace.crypto import canon,load_public,unb64
from securetrace.privacy.bundle import CASE_ID
from securetrace.privacy.manifest import verify_bytes
from securetrace.storage import write_new


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--url',required=True)
    parser.add_argument('--token-file',type=Path,required=True)
    parser.add_argument('--case',required=True)
    parser.add_argument('--view',choices=('minimized','restricted','alias-map'),default='minimized')
    parser.add_argument('--output',type=Path,required=True)
    parser.add_argument('--custodian-public-key',type=Path)
    args=parser.parse_args()
    if not CASE_ID.fullmatch(args.case):
        parser.error('Invalid case ID')
    if args.output.exists() or args.output.is_symlink():
        raise FileExistsError('Choose a fresh output destination')
    endpoint='alias-map' if args.view=='alias-map' else 'export'
    with httpx.Client(timeout=10,trust_env=False) as client:
        response=client.get(f'{args.url.rstrip("/")}/cases/{args.case}/{endpoint}',
                            params={'view':args.view} if endpoint=='export' else {},
                            headers={'Authorization':'Bearer '+args.token_file.read_text().strip()})
    if response.status_code!=200:
        print(json.dumps({'authorized':False,'http_status':response.status_code,'detail':response.json()}))
        raise SystemExit(1)
    if args.view=='minimized':
        if args.custodian_public_key is None:
            parser.error('Minimized verification requires --custodian-public-key')
        files={name:unb64(value) for name,value in response.json()['files'].items()}
        if set(files)!={'minimized.jsonl','manifest.json','questions.json'}:
            raise ValueError('Unexpected analyst bundle files')
        result=verify_bytes(files,load_public(args.custodian_public_key),args.case)
        for name,value in files.items():
            write_new(args.output/name,value)
        print(json.dumps(result))
    else:
        write_new(args.output,canon(response.json())+b'\n')
        print(json.dumps({'authorized':True,'view':args.view}))


if __name__=='__main__':
    main()
