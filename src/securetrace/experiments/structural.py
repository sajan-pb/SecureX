"""Execute the approved structural faults with real stores, keys and verifiers.

Source signing and witness verification use production implementations. Attacks
change only log-side rows/bytes. Truth is written outside verifier capabilities;
outputs are sealed before scoring. There is no live/healthy scenario scheduler.
"""

from copy import deepcopy
from dataclasses import replace
from datetime import datetime, timezone
import json
from pathlib import Path
import time

import httpx
import numpy as np
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PrivateFormat, PublicFormat, NoEncryption, load_pem_public_key, load_pem_private_key

from securetrace.checkpoint.note import checkpoint_text, sign_note, verify_checkpoint
from securetrace.collector.store import Collector
from securetrace.config import load_settings
from securetrace.crypto import b64, canon, unb64
from securetrace.database import database
from securetrace.experiments.access import verifier_files
from securetrace.experiments.seeds import STRUCTURAL_CASES, positions
from securetrace.experiments.verifiers import PrefixReference, digest, verify_n1a, verify_n1b, verify_n2, verify_h
from securetrace.keys import generate_keys
from securetrace.merkle.tree import MerkleLog, leaf_hash
from securetrace.sources.agent import SourceAgent
from securetrace.storage import make_private_dir, write_new
from securetrace.witness.store import Witness, Refusal


LOG_NAME, N2_NAME, WITNESS_NAME = 'securetrace.eval/h', 'securetrace.eval/n2', 'securetrace.eval/witness'


def save(path, value):
    write_new(Path(path), (json.dumps(value, indent=2, sort_keys=True)+'\n').encode())


def jsonl(messages):
    return b''.join(canon(message)+b'\n' for message in messages)


class LogicalClock:
    def __init__(self):
        self.now = 1_794_700_800.0

    def __call__(self):
        return self.now

    def timestamp(self):
        return datetime.fromtimestamp(self.now, timezone.utc).isoformat().replace('+00:00','Z')


def proof_bundle(messages, private, name, first, note=None):
    tree = MerkleLog(canon(m) for m in messages)
    note = note or sign_note(checkpoint_text(name, len(tree), tree.root()), name, private)
    proof = tree.consistency_proof(first, len(tree)) if first <= len(tree) else []
    return {'note': note, 'consistency_proof': [b64(p) for p in proof],
            'inclusions': [{'index': i, 'size':len(tree), 'event_bytes':b64(canon(m)),
                            'leaf_hash':b64(leaf_hash(canon(m))),
                            'path':[b64(p) for p in tree.inclusion_proof(i,len(tree))]}
                           for i,m in enumerate(messages)]}


def mutate_events(case, events, selected):
    """Mutate copied log data without any source private-key capability."""
    values = deepcopy(events)
    if case == 'T5':
        suffix = [m for m in values if m['source_id']=='control' and 17 <= m['event_seq'] <= 20]
        return values[:selected['t5_keep_rows']] + suffix
    if case == 'T11b':
        values.append(deepcopy(next(m for m in values if m['source_id']=='target' and m['event_seq']==selected['i'])))
        return values
    if case == 'T4':
        indices = [next(i for i,m in enumerate(values) if m['source_id']=='target' and m['event_seq']==seq)
                   for seq in selected['t4_pair']]
        values[indices[0]], values[indices[1]] = values[indices[1]], values[indices[0]]
        return values
    result = []
    for message in values:
        seq, target = message['event_seq'], message['source_id']=='target'
        if case == 'T2' and target and seq == selected['i']:
            continue
        if case == 'T3' and target and selected['t3_from'] <= seq <= selected['t3_to']:
            continue
        changed = False
        if case == 'T3' and target and seq > selected['t3_to']:
            message['event_seq'] -= 3
            changed = True
        if (case == 'T1' and target and seq == selected['i']) or case == 'T6':
            message['event']['result'] = 'success' if message['event']['result']=='failure' else 'failure'
            changed = True
        if changed:
            body = {k:v for k,v in message.items() if k not in {'event_hash','signature'}}
            message['event_hash'] = digest(canon(body))
        result.append(message)
    return result


class World:
    def __init__(self, private, seed, paired_keys=None):
        self.private, self.clock = private, LogicalClock()
        self.rng = np.random.Generator(np.random.PCG64(seed))
        if paired_keys is None:
            registry = generate_keys(private, sources=('target','control'), initial_heartbeat_deadline_s=12)
        else:
            # Harness-only cloning of keys, never of attacked databases or truth.
            # Replaying the seeded healthy prefix then reproduces exact references.
            paired_keys = Path(paired_keys)
            paths = list((paired_keys/'public_keys').rglob('*'))
            paths += [paired_keys/p for p in ('sources/target/keys/private.pem',
                      'sources/control/keys/private.pem','log_server/keys/private.pem',
                      'witness/keys/private.pem','n2/private.pem')]
            for path in paths:
                if path.is_file():
                    write_new(private/path.relative_to(paired_keys), path.read_bytes())
            registry = private/'public_keys/sources.json'
        base = replace(load_settings(environ={}), source_registry_path=registry,
                       data_dir=private/'witness', key_path=private/'witness/keys/private.pem',
                       log_public_key_path=private/'public_keys/log-server.pem',
                       witness_public_key_path=private/'public_keys/witness.pem',
                       log_name=LOG_NAME, witness_name=WITNESS_NAME,
                       heartbeat_interval_s=2, missed_heartbeats=3, initial_heartbeat_deadline_s=12,
                       checkpoint_interval_s=1, checkpoint_stall_s=6, reorder_window_s=2,
                       grace_period_s=1, monitor_interval_s=.1, evidence_retry_count=2,
                       evidence_retry_delay_s=.1, request_timeout_s=.5, delivery_retry_s=.1,
                       automatic_checkpoints=False)
        self.settings = base
        self.collector = Collector(replace(base, data_dir=private/'log_server', key_path=private/'log_server/keys/private.pem'), self.clock)
        self.agents = {src: SourceAgent(src, private/f'sources/{src}/keys/private.pem', private/f'sources/{src}')
                       for src in ('target','control')}
        self.exchanges, self.accesses = [], []
        client = httpx.Client(base_url='http://structural-log', transport=httpx.MockTransport(self.transport))
        self.witness = self.witness_call(lambda: Witness(base, self.clock, client))
        self.common, self.initial_heartbeats = [], {}
        if paired_keys is None:
            self.n2_key = Ed25519PrivateKey.generate()
            write_new(private/'n2/private.pem', self.n2_key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()))
        else:
            self.n2_key = load_pem_private_key((private/'n2/private.pem').read_bytes(), password=None)

    def witness_call(self, callback):
        public_files = list((self.private/'public_keys').rglob('*'))
        with verifier_files(readable=[p for p in public_files if p.is_file()] + [self.private/'witness/keys/private.pem'],
                            writable=[self.private/'witness']) as access:
            # Proof-serving collector calls are a separate attacker-side service,
            # explicitly permitted only its own log store, never truth/source keys.
            # Transport temporarily installs its own restricted capability below.
            scope = 'witness'
            try:
                return callback()
            except Refusal:
                scope = 'witness_refusal'
                raise
            finally:
                self.accesses.extend({**item, 'scope': scope} for item in access['opens'])

    def transport(self, request):
        p = request.url.params
        with verifier_files(writable=[self.private/'log_server']) as access:
            if request.url.path == '/lookup':
                value = self.collector.lookup(p['src'], int(p['seq']), int(p['size']))
            elif request.url.path == '/proof/inclusion':
                value = self.collector.inclusion(int(p['index']), int(p['size']))
            else:
                return httpx.Response(404)
        self.accesses.extend(access['opens'])
        self.exchanges.append({'request':str(request.url), 'response':value})
        return httpx.Response(200, json=value)

    def payload(self):
        return {'action':'login', 'account':f'user-{self.rng.integers(0,100000):05d}',
                'result':'success' if self.rng.integers(0,2) else 'failure'}

    def event(self, source, payload=None):
        self.clock.now += .01
        message = self.agents[source].event(self.payload() if payload is None else payload, self.clock.timestamp())
        accepted = self.collector.ingest(message)
        if accepted['status'] != 'accepted_or_buffered':
            raise ValueError(f'Healthy setup event refused: {accepted}')
        self.common.append(message)
        return message

    def heartbeat(self, source):
        message = self.agents[source].heartbeat(self.clock.timestamp())
        self.collector.ingest(message)
        self.witness_call(lambda: self.witness.heartbeat(message))
        return message

    def rows(self):
        with database(self.collector.path) as db:
            return [dict(r) for r in db.execute('SELECT * FROM entries ORDER BY idx')]

    def host_messages(self):
        return [json.loads(r['body']) for r in self.rows()]

    def replace_host(self, messages):
        """Attacker rewrites its DB/cache and signs again; no witness state is changed."""
        with database(self.collector.path) as db:
            db.execute('BEGIN IMMEDIATE')
            db.execute('DELETE FROM entries')
            db.execute('DELETE FROM checkpoints')
            db.execute('DELETE FROM accepted')
            db.execute('UPDATE src_state SET hwm=0, last_hash=?', ('0'*64,))
            for message in messages:
                src = message.get('source_id')
                kind = 'event' if 'event_seq' in message else 'heartbeat'
                seq = message.get('event_seq', message.get('hb_counter'))
                self.collector._append(db, kind, message, self.clock(), src, seq,
                                       message.get('event_hash'), message.get('event_time', message.get('sent_time')))
                if kind == 'event':
                    db.execute('INSERT OR IGNORE INTO accepted VALUES (?, ?, ?)', (src,seq,message['event_hash']))
                    db.execute('UPDATE src_state SET hwm=?,last_hash=? WHERE src=? AND hwm<?',
                               (seq,message['event_hash'],src,seq))

    def checkpoint(self, first):
        note = self.collector.checkpoint()
        return proof_bundle(self.host_messages(), self.collector.key, LOG_NAME, first, note)

    def accept(self, bundle):
        try:
            response = self.witness_call(lambda: self.witness.add_checkpoint(bundle['note'],bundle['consistency_proof']))
            return {'status':200, 'response':response}
        except Refusal as exc:
            return {'status':exc.status, 'response':{'code':exc.code, **exc.details}}


def public_pem(public):
    return public.public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo).decode()


def run_case(case, seed, private_root, output_root, *, paired_keys=None):
    if case not in (*STRUCTURAL_CASES, 'CONTROL'):
        raise ValueError('Only structural scenarios are allowed; live harness not implemented')
    if (case == 'CONTROL') != (paired_keys is not None):
        raise ValueError('Only paired controls reuse keys; attacks always use fresh independent keys')
    private, output = Path(private_root).resolve(), Path(output_root).resolve()
    if private.exists() or output.exists() or private.is_relative_to(output) or output.is_relative_to(private):
        raise ValueError('Use fresh, disjoint private and output directories')
    selected = positions(seed)
    started, mono_started = time.time(), time.monotonic()
    make_private_dir(output)
    world = World(private, seed, paired_keys)
    try:
        for _ in range(16):
            for source in ('target','control'):
                world.event(source)
        initial_events = deepcopy(world.common)
        for source in ('target','control'):
            world.initial_heartbeats[source] = world.heartbeat(source)
        world.clock.now += 1.1
        initial_h = world.checkpoint(0)
        initial_acceptance = world.accept(initial_h)
        if initial_acceptance['status'] != 200:
            raise ValueError('Initial healthy checkpoint was refused')
        h_reference = initial_acceptance['response']['note']
        initial_n2 = proof_bundle(initial_events, world.n2_key, N2_NAME, 0)
        reference_bytes = jsonl(initial_events)
        reference_a = {'digest':digest(reference_bytes)}
        reference_b = {**reference_a, 'length':len(reference_bytes)}
        refs = {'N1a':reference_a, 'N1b':reference_b, 'N2':{'note':initial_n2['note']}, 'H':{'note':h_reference}}
        refs['H']['record_head'] = world.witness.records()['head']
        before = world.witness.state()
        for _ in range(4):
            world.event('control')
        if case == 'T3':
            world.event('target')
        truth = {'case':case, 'seed':seed, 'positions':selected,
                 'collection_boundary_exception':case in ('T12','T13')}
        if case in ('T12','T13'):
            batch = [world.payload() for _ in range(16)]
            truth['unsigned_candidates'] = deepcopy(batch)
            truth['selected_candidate'] = selected['i']
            if case == 'T12':
                batch.pop(selected['i']-1)
            else:
                candidate = batch[selected['i']-1]
                candidate['result'] = 'failure' if candidate['result']=='success' else 'success'
            for payload in batch:
                world.event('target', payload)
        if case in ('T3','T12','T13'):
            world.heartbeat('target')
        world.heartbeat('control')
        world.clock.now += 1.1
        fork_messages = None
        fork_h = None
        if case == 'T7':
            base_common, base_h = deepcopy(world.common), world.host_messages()
            target = world.agents['target'].event(world.payload(), world.clock.timestamp())
            control = world.agents['control'].event(world.payload(), world.clock.timestamp())
            pair = [target,control] if seed % 2 == 0 else [control,target]
            for message in pair:
                world.collector.ingest(message)
            world.common += pair
            heartbeats = [world.heartbeat(src) for src in ('target','control')]
            fork_messages = base_common + list(reversed(pair))
            fork_h = base_h + list(reversed(pair)) + heartbeats
            world.clock.now += 1.1
        elif case in ('T1','T2','T3','T4','T5','T6','T11b'):
            original_h = world.host_messages()
            attacked = mutate_events(case, world.common, selected)
            if case == 'T5':
                common_cut_message = initial_events[selected['t5_keep_rows']]
                cutoff = next(i for i,m in enumerate(original_h) if m==common_cut_message)
                suffix = [m for m in attacked if m['source_id']=='control' and 17<=m['event_seq']<=20]
                mutated_h = original_h[:cutoff]+suffix
            else:
                events_only = [m for m in original_h if 'event_seq' in m]
                changed_events = mutate_events(case, events_only, selected)
                if case == 'T11b':
                    mutated_h = original_h + [changed_events[-1]]
                else:
                    # Keep heartbeat positions; substitute the attacked event stream.
                    iterator = iter(changed_events)
                    skip = set()
                    if case == 'T2':
                        skip = {('target',selected['i'])}
                    if case == 'T3':
                        skip = {('target',s) for s in range(selected['t3_from'],selected['t3_to']+1)}
                    mutated_h = []
                    for m in original_h:
                        if 'event_seq' not in m:
                            mutated_h.append(m)
                        elif (m['source_id'],m['event_seq']) not in skip:
                            mutated_h.append(next(iterator))
            world.common = attacked
            world.replace_host(mutated_h)
        ingress = None
        if case == 'T11a':
            target_state = next(s for s in world.witness.state()['sources'] if s['src']=='target')
            entries_before = len(world.rows())
            event = next(m for m in initial_events if m['source_id']=='target' and m['event_seq']==selected['i'])
            event_response = world.collector.ingest(event)
            # Plain-file and N2 baselines have no source replay filter.
            world.common.append(deepcopy(event))
            old_hb = world.initial_heartbeats['target']
            try:
                world.witness_call(lambda: world.witness.heartbeat(old_hb))
                heartbeat_response = {'status':200}
            except Refusal as exc:
                heartbeat_response = {'status':exc.status,'code':exc.code,**exc.details}
            ingress = {'event':event, 'event_response':event_response, 'heartbeat':old_hb,
                       'heartbeat_response':heartbeat_response, 'entries_before':entries_before,
                       'entries_after':len(world.rows()), 'target_before':target_state,
                       'target_after':next(s for s in world.witness.state()['sources'] if s['src']=='target')}

        save(output/'truth.json', truth)
        raw = output/'raw'
        save(raw/'public-keys.json', {'N2':public_pem(world.n2_key.public_key()),
             'H':public_pem(world.collector.key.public_key()), 'witness':public_pem(world.witness.key.public_key()),
             **{src:public_pem(agent.key.public_key()) for src,agent in world.agents.items()}})
        for design, reference in refs.items():
            save(raw/'retained'/f'{design}.json', reference)
        write_new(raw/'initial-events.jsonl', reference_bytes)
        write_new(raw/'H-initial.jsonl', jsonl([json.loads(unb64(m['event_bytes'])) for m in initial_h['inclusions']]))
        save(raw/'initial-acceptance.json', initial_acceptance)
        # Exact positions/offsets are harness metadata, never a verifier input.
        offsets, offset = [], 0
        for index,message in enumerate(initial_events):
            length = len(canon(message))+1
            offsets.append({'row':index+1,'source_id':message['source_id'],'event_seq':message['event_seq'],
                            'byte_start':offset,'byte_end':offset+length,
                            'h_leaf_index':next(i for i,m in enumerate(initial_h['inclusions'])
                                                if m['event_bytes']==b64(canon(message)))})
            offset += length
        save(raw/'positions.json', {'selected':selected,'initial_mapping':offsets})
        views = {'A':deepcopy(world.common)}
        if fork_messages is not None:
            views['B'] = fork_messages
        n2_bundles, h_bundles, responses = {}, {}, {}
        for view, messages in views.items():
            n2_bundles[view] = proof_bundle(messages, world.n2_key, N2_NAME, len(initial_events))
            if view == 'B':
                world.replace_host(fork_h)
            accepted_size = verify_checkpoint(world.witness.latest_checkpoint(), LOG_NAME,
                                               world.collector.key.public_key()).size
            h_bundles[view] = world.checkpoint(accepted_size)
            responses[view] = world.accept(h_bundles[view])
            save(output/'witness/views'/f'{view}.json',
                 {'note':world.witness.latest_checkpoint(), 'observations':world.witness.records()})
            for design in ('N1a','N1b'):
                write_new(raw/design/f'{view}.jsonl', jsonl(messages))
            save(raw/'N2'/f'{view}.json', n2_bundles[view])
            save(raw/'H'/f'{view}.json', h_bundles[view])
        observations = world.witness.records()
        latest = world.witness.latest_checkpoint()
        after = world.witness.state()
        witness_dir = output/'witness'
        write_new(witness_dir/'records.jsonl', jsonl(observations['records']))
        save(witness_dir/'head.json', observations['head'])
        write_new(witness_dir/'checkpoint.note', latest.encode())
        save(witness_dir/'responses.json', responses)
        save(witness_dir/'coverage-before.json', before)
        save(witness_dir/'coverage-after.json', after)
        save(witness_dir/'proof-exchanges.json', world.exchanges)
        with database(world.witness.path) as db:
            receipts = [{'source_id':r['src'],'counter':r['counter'],'heartbeat':json.loads(r['body']),'rx_time':r['rx_time']}
                        for r in db.execute('SELECT * FROM heartbeats ORDER BY src,counter')]
            verified = [{'source_id':r['src'],'seq':r['seq'],'hash':r['hash'], 'event_bytes':b64(bytes(r['event_bytes'])),
                         'proof':json.loads(r['proof']), 'checkpoint_note':r['checkpoint_note']}
                        for r in db.execute('SELECT * FROM verified_events ORDER BY src,seq')]
        save(witness_dir/'heartbeat-receipts.json', receipts)
        save(witness_dir/'verified-events.json', verified)
        if ingress is not None:
            save(raw/'ingress.json', ingress)

        outcomes = {}
        for design in ('N1a','N1b','N2','H'):
            reference_path = raw/'retained'/f'{design}.json'
            paths, decisions = [], []
            for view in views:
                # Separate capabilities and reference state for each verifier: no fork gossip.
                view_paths = [reference_path]
                if design in ('N1a','N1b'):
                    view_paths += [raw/design/f'{view}.jsonl']
                else:
                    view_paths += [raw/design/f'{view}.json',raw/'public-keys.json']
                if design == 'H':
                    view_paths += [witness_dir/'views'/f'{view}.json']
                    if ingress is not None:
                        view_paths += [raw/'ingress.json']
                with verifier_files(readable=view_paths) as access:
                    reference = json.loads(reference_path.read_bytes())
                    if design in ('N1a','N1b'):
                        current = (raw/design/f'{view}.jsonl').read_bytes()
                        check = (verify_n1a(current,reference['digest']) if design=='N1a'
                                 else verify_n1b(current,PrefixReference(**reference)))
                    else:
                        public = json.loads((raw/'public-keys.json').read_bytes())
                        load = lambda name: load_pem_public_key(public[name].encode())
                        bundle = json.loads((raw/design/f'{view}.json').read_bytes())
                        if design == 'N2':
                            check = verify_n2(reference['note'],bundle,N2_NAME,load('N2'))
                        else:
                            witness_view = json.loads((witness_dir/'views'/f'{view}.json').read_bytes())
                            transcript = json.loads((raw/'ingress.json').read_bytes()) if ingress is not None else None
                            check = verify_h(reference['note'],bundle,witness_view['note'],witness_view['observations'],
                                             LOG_NAME,load('H'),WITNESS_NAME,load('witness'),transcript)
                world.accesses.extend({**item,'scope':f'{design}:{view}'} for item in access['opens'])
                save(output/'verifiers/views'/f'{design}-{view}.json',
                     {**check,'evidence':[str(p.relative_to(output)) for p in view_paths]})
                paths.extend(p for p in view_paths if p not in paths)
                decisions.append(check)
            decision = next((d for d in decisions if d['outcome']!='ND'),decisions[-1])
            decision = {**decision, 'views':decisions, 'evidence':[str(path.relative_to(output)) for path in paths],
                        'evidence_sha256':{str(path.relative_to(output)):digest(path.read_bytes()) for path in paths}}
            save(output/'verifiers'/f'{design}.json', decision)
            updated = {}
            for view, check in zip(views, decisions):
                if design == 'N1a':
                    updated[view] = {'digest':digest((raw/design/f'{view}.jsonl').read_bytes())}
                elif design == 'N1b':
                    current = (raw/design/f'{view}.jsonl').read_bytes()
                    updated[view] = ({'digest':digest(current),'length':len(current)}
                                     if check['outcome']=='ND' else reference)
                elif design == 'N2':
                    updated[view] = {'note':n2_bundles[view]['note']} if check['outcome']=='ND' else reference
            if design == 'H':
                updated = {'single_witness':{'note':latest,'record_head':observations['head']}}
            save(raw/'retained-after'/f'{design}.json', updated)
            outcomes[design] = decision
        save(output/'verifier-access.json', world.accesses)
        finished, mono_finished = time.time(), time.monotonic()
        result = {'case':case,'seed':seed,'positions':selected,'mode':'in_process_structural',
                  'clock':'synthetic protocol clock; host runtime measured separately',
                  'started_at':started,'finished_at':finished,'elapsed_s':mono_finished-mono_started,
                  'clock_offset_change_s':(finished-mono_finished)-(started-mono_started),
                  'truth_access_attempts':sum(Path(a['path'])==output/'truth.json' for a in world.accesses),
                  'verifier_access_enforced':True,'witness_record_count':len(observations['records']),
                  'sealed_verifier_sha256':{design:digest((output/'verifiers'/f'{design}.json').read_bytes())
                                            for design in outcomes},
                  'coverage':{p['src']:p['seq'] for p in after['coverage']}, 'outcomes':outcomes,
                  'config':{name:getattr(world.settings,name) for name in (
                      'heartbeat_interval_s','missed_heartbeats','initial_heartbeat_deadline_s','checkpoint_interval_s',
                      'checkpoint_stall_s','reorder_window_events','reorder_window_s','grace_period_s','monitor_interval_s',
                      'evidence_retry_count','evidence_retry_delay_s','request_timeout_s','delivery_retry_s')},
                  'private_runtime':str(private), 'not_measured':['detection latency','false-positive rates','live scenarios']}
        save(output/'run.json', result)
        return result
    finally:
        world.witness.close()
