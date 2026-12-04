"""Capture all six raw witness observations from real separate service processes.

This single deterministic fault demonstration is not a Phase 3 experiment or a
statistical rate estimate. Faults use direct attacker-side log DB/key access;
there are no unauthenticated fault controls in the running service APIs.
"""

import argparse
from contextlib import ExitStack
from dataclasses import asdict
import json
from pathlib import Path
import platform
import subprocess
import sys
import time

import httpx

from securetrace.checkpoint.note import checkpoint_text, sign_note, verify_checkpoint, verify_cosignature
from securetrace.config import load_settings
from securetrace.crypto import canon, load_private, load_public
from securetrace.database import database
from securetrace.keys import generate_keys
from securetrace.phase1.processes import REPO, child_environment, service_process, stop, write_config
from securetrace.records import verify_record_chain
from securetrace.sources.agent import SourceAgent
from securetrace.storage import make_private_dir, write_new


def save(path, value):
    write_new(path, (json.dumps(value, indent=2, sort_keys=True, default=str)+'\n').encode())


def run(args):
    root, output = args.data_root.resolve(), args.output_dir.resolve()
    if root.exists() or output.exists():
        raise ValueError('Use fresh data and output directories; existing evidence is never replaced')
    if root.is_relative_to(output) or output.is_relative_to(root) or args.log_port == args.witness_port:
        raise ValueError('Keep evidence/data directories and log/witness ports separate')
    started = time.time()
    registry = generate_keys(root, sources=('live-source', 'never-started'), initial_heartbeat_deadline_s=6)
    make_private_dir(output)
    log_url, witness_url = f'http://127.0.0.1:{args.log_port}', f'http://127.0.0.1:{args.witness_port}'
    common = {'source_registry_path': registry, 'log_public_key_path': root/'public_keys/log-server.pem',
              'witness_public_key_path': root/'public_keys/witness.pem', 'log_server_url': log_url, 'witness_url': witness_url,
              'heartbeat_interval_s': 2, 'missed_heartbeats': 3, 'initial_heartbeat_deadline_s': 6,
              'grace_period_s': .3, 'checkpoint_stall_s': 6, 'monitor_interval_s': .1,
              'reorder_window_s': .3, 'request_timeout_s': .3, 'evidence_retry_count': 2,
              'evidence_retry_delay_s': .1, 'delivery_retry_s': .1, 'automatic_checkpoints': False}
    log_config, witness_config = root/'config/log.toml', root/'config/witness.toml'
    write_config(log_config, {**common, 'port': args.log_port, 'data_dir': root/'log_server', 'key_path': root/'log_server/keys/private.pem'})
    write_config(witness_config, {**common, 'port': args.witness_port, 'data_dir': root/'witness', 'key_path': root/'witness/keys/private.pem'})
    source_configs = {}
    for src in ('live-source', 'never-started'):
        config = root/'config'/f'{src}.toml'
        directory = root/'sources'/src
        write_config(config, {**common, 'data_dir': directory, 'key_path': directory/'keys/private.pem'})
        source_configs[src] = config
    settings = load_settings(log_config, environ={})
    log_public, witness_public = load_public(settings.log_public_key_path), load_public(settings.witness_public_key_path)
    assert log_public.public_bytes_raw() != witness_public.public_bytes_raw()
    timings, exchanges, processes = [], [], []
    accepted_size = 0
    accepted_note = None

    def mark(action, **details):
        item = {'action': action, 'wall_time': time.time(), 'elapsed_s': time.time()-started, **details}
        timings.append(item)
        print(json.dumps(item), flush=True)

    with httpx.Client(timeout=5, trust_env=False) as client, ExitStack() as cleanup:
        def get_state():
            response = client.get(witness_url+'/coverage')
            response.raise_for_status()
            return response.json()

        def get_records():
            response = client.get(witness_url+'/records')
            response.raise_for_status()
            return response.json()

        def wait_for(predicate, label, timeout=18):
            deadline = time.monotonic()+timeout
            while True:
                value = predicate()
                if value:
                    mark(label)
                    return value
                if time.monotonic() >= deadline:
                    raise RuntimeError('Timed out: '+label)
                time.sleep(.05)

        def start(role, config, url):
            ctx = service_process(role, config, url, output/f'{role}-process.txt', phase=2)
            process = ctx.__enter__()
            cleanup.callback(ctx.__exit__, None, None, None)
            processes.append({'role': role, 'pid': process.pid, 'started_at': time.time()})
            return process

        def start_agent(src):
            stream = cleanup.enter_context((output/f'{src}-messages.jsonl').open('ab'))
            errors = cleanup.enter_context((output/f'{src}-process.txt').open('ab'))
            process = subprocess.Popen([sys.executable, str(REPO/'scripts/source_agent.py'), '--config', str(source_configs[src]),
                                        '--source-id', src, '--deliver', '--heartbeat-loop'], stdout=stream, stderr=errors, env=child_environment())
            cleanup.callback(stop, process)
            processes.append({'role': src, 'pid': process.pid, 'started_at': time.time()})
            return process

        def checkpoint(label, expected=200, note=None, proof=None):
            nonlocal accepted_size, accepted_note
            if note is None:
                response = client.get(log_url+'/checkpoint')
                response.raise_for_status()
                note = response.text
            cp = verify_checkpoint(note, settings.log_name, log_public)
            if proof is None:
                response = client.get(log_url+'/proof/consistency', params={'first': accepted_size, 'second': cp.size})
                response.raise_for_status()
                proof = response.json()['proof']
            response = client.post(witness_url+'/add-checkpoint', json={'note': note, 'consistency_proof': proof})
            exchanges.append({'label': label, 'submitted_at': time.time(), 'note': note, 'proof': proof,
                              'status': response.status_code, 'response': response.json()})
            assert response.status_code == expected, response.text
            if expected == 200:
                accepted_note = response.json()['note']
                assert response.json()['coverage_checked']
                assert verify_checkpoint(accepted_note, settings.log_name, log_public) == cp
                verify_cosignature(accepted_note, settings.witness_name, witness_public)
                accepted_size = cp.size
            mark(label, status=response.status_code, checkpoint_size=cp.size)
            return note, proof

        log_process = start('log', log_config, log_url)
        witness_process = start('witness', witness_config, witness_url)
        live_agent = start_agent('live-source')
        directory = root/'sources/live-source'
        source = SourceAgent('live-source', directory/'keys/private.pem', directory)
        event1 = source.event({'action': 'phase2-live', 'number': 1})
        mark('event_1_committed', event_seq=event1['event_seq'])
        wait_for(lambda: any(r['body']['reason']=='log_stalled' and r['body']['before_first_checkpoint'] for r in get_records()['records']), 'stall_before_first_checkpoint_observed')
        wait_for(lambda: any(r['body']['reason']=='silent_source' and r['body']['source_id']=='never-started' for r in get_records()['records']), 'never_seen_source_silence_observed')
        start_agent('never-started')
        wait_for(lambda: any(r['body']['reason']=='source_resumed' for r in get_records()['records']), 'source_resumed_observed')
        time.sleep(.4)  # let the signed heartbeat become eligible under the configured grace
        checkpoint('first_healthy_cosigned_checkpoint')
        assert get_state()['coverage'][0]['seq'] == 1
        event2 = source.event({'action': 'phase2-live', 'number': 2})
        mark('event_2_committed', event_seq=event2['event_seq'])
        wait_for(lambda: any(r['body']['reason']=='log_stalled' and not r['body']['before_first_checkpoint'] for r in get_records()['records']), 'stall_after_first_checkpoint_observed')
        checkpoint('second_healthy_cosigned_checkpoint')
        event3 = source.event({'action': 'phase2-live', 'number': 3})
        mark('event_3_committed', event_seq=event3['event_seq'])
        wait_for(lambda: client.get(log_url+'/lookup', params={'src':'live-source','seq':3}).json()['found'], 'event_3_arrived_at_log')
        # Delete only an unaccepted suffix event. Retain its exact bytes for restoration.
        with database(root/'log_server/state.sqlite3') as db:
            db.execute('BEGIN IMMEDIATE')
            removed = dict(db.execute("SELECT * FROM entries WHERE kind='event' AND src='live-source' AND seq=3").fetchone())
            rows = [dict(r) for r in db.execute('SELECT * FROM entries ORDER BY idx') if r['idx'] != removed['idx']]
            assert removed['idx'] >= accepted_size
            db.execute('DELETE FROM entries')
            for index, row in enumerate(rows):
                row['idx'] = index
                db.execute('INSERT INTO entries VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)', tuple(row.values()))
        mark('attacker_deleted_unaccepted_event_3', original_index=removed['idx'])
        wait_for(lambda: get_state()['sources'][0]['last_seq']==3, 'signed_heartbeat_claiming_event_3_received')
        time.sleep(.4)
        refused_note, refused_proof = checkpoint('valid_absence_produces_unlogged_events', expected=422)
        assert get_records()['records'][-1]['body']['reason'] == 'unlogged_events'
        stop(log_process)
        mark('log_process_stopped_for_unavailability')
        checkpoint('unreachable_log_produces_evidence_unavailable', expected=422, note=refused_note, proof=refused_proof)
        assert get_records()['records'][-1]['body']['reason'] == 'evidence_unavailable'
        # Source heartbeats continue directly while log delivery remains queued.
        before_counter = get_state()['sources'][0]['counter']
        wait_for(lambda: get_state()['sources'][0]['counter']>before_counter, 'direct_heartbeats_continue_with_log_down', timeout=5)
        log_process = start('log', log_config, log_url)
        with database(root/'log_server/state.sqlite3') as db:
            db.execute('BEGIN IMMEDIATE')
            removed['idx'] = db.execute('SELECT count(*) FROM entries').fetchone()[0]
            db.execute('INSERT INTO entries VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)', tuple(removed.values()))
        mark('event_3_restored_as_append')
        # Wait for queued heartbeat copies to extend the tree beyond every cached suffix checkpoint.
        time.sleep(2.2)
        checkpoint('restored_healthy_cosigned_checkpoint')
        assert get_state()['coverage'][0]['seq'] == 3
        cp = verify_checkpoint(accepted_note, settings.log_name, log_public)
        bad_root = bytes([cp.root[0]^1])+cp.root[1:]
        fork = sign_note(checkpoint_text(settings.log_name, cp.size, bad_root), settings.log_name, load_private(settings.key_path))
        checkpoint('authenticated_same_size_fork_produces_inconsistent_checkpoint', expected=409, note=fork, proof=[])
        before = {'state': get_state(), 'checkpoint': client.get(witness_url+'/checkpoint').text, 'records': get_records()}
        save(output/'before-witness-kill.json', before)
        witness_process.kill()
        witness_process.wait(timeout=5)
        mark('witness_force_killed', returncode=witness_process.returncode)
        # Explicit outage spans a heartbeat attempt; log ingestion must continue independently.
        time.sleep(2.4)
        assert live_agent.poll() is None
        after_event = source.event({'action':'while-witness-down', 'number':4})
        wait_for(lambda: client.get(log_url+'/lookup', params={'src':'live-source','seq':4}).json()['found'], 'agent_and_log_continue_with_witness_down')
        witness_process = start('witness', witness_config, witness_url)
        assert client.get(witness_url+'/checkpoint').text == before['checkpoint']
        after = {'state': get_state(), 'checkpoint': client.get(witness_url+'/checkpoint').text, 'records': get_records()}
        save(output/'after-witness-restart.json', after)
        assert after['state']['coverage'] == before['state']['coverage']
        assert after['records']['records'][:len(before['records']['records'])] == before['records']['records']
        # Replaying a persisted old heartbeat does not refresh its deadline.
        old_hb = next(r for r in source.messages() if 'hb_counter' in r)
        replay = client.post(witness_url+'/heartbeat', json=old_hb)
        assert replay.status_code == 409 and replay.json()['detail']['code']=='replayed_heartbeat'
        exchanges.append({'label':'replayed_heartbeat_after_restart','submitted_at':time.time(),'heartbeat':old_hb,'status':replay.status_code,'response':replay.json()})
        mark('replay_rejected_after_real_restart')
        final = get_records()
        state = get_state()
        required = {'silent_source','source_resumed','log_stalled','inconsistent_checkpoint','unlogged_events','evidence_unavailable'}
        assert required <= {r['body']['reason'] for r in final['records']}
        verified = verify_record_chain(final['records'], witness_public, settings.witness_name, final['head'])
        write_new(output/'witness-records.jsonl', b''.join(canon(r)+b'\n' for r in final['records']))
        save(output/'witness-head.json', final['head'])
        save(output/'witness-records-response.json', final)
        save(output/'final-state.json', state)
        save(output/'checkpoint-exchanges.json', exchanges)
        save(output/'timings.json', timings)
        for name in ('witness.pem','log-server.pem','sources/live-source.pem','sources/never-started.pem'):
            write_new(output/'public_keys'/name, (root/'public_keys'/name).read_bytes())
        with database(root/'witness/state.sqlite3') as db:
            receipts = [{'source_id':r['src'],'counter':r['counter'],'heartbeat':json.loads(r['body']),'rx_time':r['rx_time']}
                        for r in db.execute('SELECT * FROM heartbeats ORDER BY rx_time, src, counter')]
        save(output/'heartbeat-receipts.json', receipts)
        result = {'experiment':'phase2_live_observations','seed':args.seed,'run_count':1,'config':asdict(settings),
                  'fault_schedule':'deterministic actions in timings.json; seed labels this run, no random sampling',
                  'processes':processes,'environment':{'python':platform.python_version(),'platform':platform.platform()},
                  'elapsed_s':time.time()-started,'record_chain':verified,'raw_records':'witness-records.jsonl',
                  'clock_offset':'not measured; clock_delta_ms includes one-way network delay',
                  'not_measured':['statistical detection rates','Phase 3 latency comparisons','Windows execution']}
        save(output/'run.json', result)
    print(json.dumps({'verified':True,'records':verified['last_seq'],'output':str(output)}))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--seed', type=int, default=20261115)
    parser.add_argument('--data-root', type=Path, required=True)
    parser.add_argument('--output-dir', type=Path, required=True)
    parser.add_argument('--log-port', type=int, default=9200)
    parser.add_argument('--witness-port', type=int, default=9300)
    run(parser.parse_args())
