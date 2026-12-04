"""Separate live evaluation log and verifier processes with explicit artifact views.

Log fault switches exist only in this evaluation adapter. N1 logs are plain JSONL;
N2/H use the production collector. Verifiers receive only their own public view,
never a truth file or another design's observations. File capabilities are a
trusted-code leak check, not an operating-system sandbox for malicious code.
"""

import argparse
import hashlib
import json
from pathlib import Path
import sys
import time

from cryptography.hazmat.primitives.serialization import load_pem_public_key
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, PlainTextResponse, Response
import uvicorn

from securetrace.checkpoint.note import verify_checkpoint, verify_cosignature
from securetrace.config import load_settings
from securetrace.crypto import canon, unb64
from securetrace.experiments.access import verifier_files
from securetrace.experiments.verifiers import PrefixReference, verify_n1a, verify_n1b, verify_n2
from securetrace.log_server.app import create_log_app
from securetrace.records import verify_record_chain
from securetrace.merkle.verify import verify_consistency


def verify_directory(directory, design):
    directory = Path(directory).absolute()
    path = directory/'input.json'
    if directory.is_symlink() or path.is_symlink() or path.resolve().parent != directory.resolve():
        raise PermissionError('Verifier input must be a regular file in its own view')
    with verifier_files(readable=[path]) as access:
        data = json.loads(path.read_text())
        if design in ('N1a','N1b'):
            required = {'current','reference'}
        elif design == 'N2':
            required = {'reference','bundle','log_name','log_public'}
        else:
            required = {'note','reference','consistency_proof','observations','log_name','log_public','witness_name','witness_public'}
        if set(data) != required:
            raise PermissionError('Unexpected verifier capability or input')
        if design == 'N1a':
            result = verify_n1a(unb64(data['current']), data['reference'])
        elif design == 'N1b':
            result = verify_n1b(unb64(data['current']), PrefixReference(**data['reference']))
        elif design == 'N2':
            result = verify_n2(data['reference'], data['bundle'], data['log_name'], load_pem_public_key(data['log_public'].encode()))
        else:
            public = load_pem_public_key(data['witness_public'].encode())
            chain = verify_record_chain(data['observations']['records'], public, data['witness_name'], data['observations']['head'])
            if data['note']:
                cp = verify_checkpoint(data['note'], data['log_name'], load_pem_public_key(data['log_public'].encode()))
                if data['reference']:
                    old = verify_checkpoint(data['reference'], data['log_name'], load_pem_public_key(data['log_public'].encode()))
                    verify_cosignature(data['reference'], data['witness_name'], public)
                    if not verify_consistency(old.size, cp.size, old.root, cp.root, [unb64(p) for p in data['consistency_proof']]):
                        raise ValueError('Witness checkpoint does not extend retained reference')
                verify_cosignature(data['note'], data['witness_name'], public)
            evidence = [{'record_seq':e['body']['rec_seq'], 'record_hash':e['record_hash'], **e['body']}
                        for e in data['observations']['records']]
            result = {'outcome':'D' if any(e['reason'] in ('silent_source','unlogged_events','log_stalled','inconsistent_checkpoint') for e in evidence) else 'ND',
                      'reason':'authenticated_witness_observations', 'checks':{'record_chain':chain, 'cosignature':bool(data['note'])}, 'evidence':evidence}
    return {**result, 'file_access':access['opens']}


def evaluation_log(settings, design, journal):
    plain = design in ('N1a','N1b')
    app = FastAPI() if plain else create_log_app(settings)
    state = {'drop':False, 'drop_first_seq':1, 'freeze':False, 'note':None}
    file = settings.data_dir/'events.jsonl'
    file.parent.mkdir(parents=True, exist_ok=True)
    def record(value):
        with journal.open('ab') as out:
            out.write(canon({'wall_s':time.time(), 'monotonic_s':time.monotonic(), **value})+b'\n')
    if plain:
        file.touch(exist_ok=False)
        @app.get('/health')
        def health():
            return {'role':'log', 'design':design}
        @app.post('/ingest')
        async def ingest(request: Request):
            message = await request.json()
            if 'event_seq' not in message:
                return JSONResponse({'error':'plain baseline accepts events only'}, status_code=422)
            with file.open('ab') as out:
                out.write(canon(message)+b'\n')
            return {'status':'accepted'}
        @app.get('/export')
        def export():
            return Response(file.read_bytes(), media_type='application/x-ndjson')
    @app.middleware('http')
    async def fault_boundary(request, call_next):
        if request.url.path == '/ingest':
            message = await request.json()
            if (state['drop'] and message.get('source_id') == 'target'
                    and 'event_seq' in message and message['event_seq']>=state['drop_first_seq']):
                record({'action':'acknowledge_and_drop', 'event':message})
                return JSONResponse({'status':'accepted'})
        if request.url.path == '/checkpoint' and not plain:
            if state['note'] is None:
                return Response(status_code=404)
            return PlainTextResponse(state['note'])
        return await call_next(request)
    @app.post('/evaluation/publish')
    def publish():
        if not plain and not state['freeze']:
            state['note'] = app.state.collector.checkpoint()
            record({'action':'publish', 'note':state['note']})
        return {'note':state['note']}
    @app.post('/evaluation/attack/{attack}')
    def attack(attack: str, body: dict | None = None):
        if attack == 'T9':
            first_sequence=(body or {}).get('first_sequence',1)
            if type(first_sequence) is not int or first_sequence<1:
                return JSONResponse({'error':'positive first_sequence required'},status_code=422)
            state['drop_first_seq']=first_sequence
            state['drop'] = True
        elif attack == 'T10':
            state['freeze'] = True
        else:
            return JSONResponse({'error':'unsupported'}, status_code=422)
        value = {'attack':attack, 'effective_wall_s':time.time(), 'effective_monotonic_s':time.monotonic()}
        if attack=='T9':
            value['first_sequence']=state['drop_first_seq']
        record({'action':'fault_enabled', **value})
        return value
    return app


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('role', choices=('log','verifier'))
    parser.add_argument('--design', required=True)
    parser.add_argument('--config', type=Path)
    parser.add_argument('--journal', type=Path)
    parser.add_argument('--view', type=Path)
    args = parser.parse_args()
    if args.role == 'log':
        settings = load_settings(args.config)
        uvicorn.run(evaluation_log(settings, args.design, args.journal), host=settings.host, port=settings.port, log_level='warning')
    else:
        for line in sys.stdin:
            request = json.loads(line)
            if request != {'action':'audit'}:
                raise ValueError('Verifier accepts only an audit command')
            print(json.dumps(verify_directory(args.view, args.design)), flush=True)


if __name__ == '__main__':
    main()
