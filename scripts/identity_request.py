"""Request or decide one case-specific identity release through the server.

The server enforces role and case permissions. Approved output contains only
the requested email; save it only in custodian-controlled storage.
"""

import argparse
import json
from pathlib import Path

import httpx


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--url',required=True)
    parser.add_argument('--token-file',type=Path,required=True)
    sub=parser.add_subparsers(dest='action',required=True)
    request=sub.add_parser('request')
    request.add_argument('--case',required=True)
    request.add_argument('--sequence',type=int,required=True)
    request.add_argument('--reason',required=True)
    decide=sub.add_parser('decide')
    decide.add_argument('--request-id',required=True)
    choice=decide.add_mutually_exclusive_group(required=True)
    choice.add_argument('--approve',action='store_true')
    choice.add_argument('--refuse',action='store_true')
    decide.add_argument('--approver',required=True)
    decide.add_argument('--reason',required=True)
    args=parser.parse_args()
    if args.action=='request':
        endpoint=f'/cases/{args.case}/identity-requests'
        body={'event_sequence':args.sequence,'reason':args.reason}
    else:
        endpoint=f'/identity-requests/{args.request_id}/decision'
        body={'approved':args.approve,'approver':args.approver,'reason':args.reason,'mode':'human'}
    with httpx.Client(timeout=10,trust_env=False) as client:
        response=client.post(args.url.rstrip('/')+endpoint,json=body,
                             headers={'Authorization':'Bearer '+args.token_file.read_text().strip()})
    print(json.dumps({'http_status':response.status_code,'result':response.json()},indent=2))
    if response.status_code!=200:
        raise SystemExit(1)


if __name__=='__main__':
    main()
