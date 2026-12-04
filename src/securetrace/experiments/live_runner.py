"""Orchestrate matched live processes and preserve raw evidence before scoring.

Sources, four logs, three witnesses and six verifiers are distinct processes.
Only the harness knows the scenario; verifier artifact capabilities exclude it.
Each run uses fresh private keys/stores and immutable numbered public snapshots.
"""

import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
import hashlib
import json
from pathlib import Path
from queue import Queue
import shutil
import socket
import sqlite3
import subprocess
import sys
import threading
import time

import httpx

from securetrace.checkpoint.note import verify_checkpoint
from securetrace.crypto import b64, canon, load_public
from securetrace.experiments.live import DeliveryQueue, heartbeat_schedule, may_stop, approved_full_repetitions, attempt_reasons
from securetrace.experiments.live_power import LiveGuard
from securetrace.experiments.live_faults import EventBoundary,verify_t9_procedure
from securetrace.experiments.power import clock_reasons
from securetrace.experiments.seeds import run_seed, replacement_seed
from securetrace.experiments.structural import save
from securetrace.keys import generate_keys, generate_witness_key
from securetrace.phase1.processes import child_environment, write_config, stop, REPO
from securetrace.storage import write_new


DESIGNS = ('N1a','N1b','N2','H')
CASES = ('T8','T9','T10','bursty','quiet','jitter')
QUALIFY = {'T8':'silent_source', 'T9':'unlogged_events', 'T10':'log_stalled'}


def port():
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        return sock.getsockname()[1]


class Journal:
    def __init__(self, path):
        self.path, self.lock = path, threading.Lock()
        path.parent.mkdir(parents=True, exist_ok=True)
        path.touch(exist_ok=False)

    def add(self, **value):
        with self.lock, self.path.open('ab') as out:
            out.write(canon({'wall_s':time.time(), 'monotonic_s':time.monotonic(), **value})+b'\n')


class CommandProcess:
    def __init__(self, command, directory):
        directory.mkdir(parents=True, exist_ok=True)
        self.stderr = (directory/'stderr.log').open('ab')
        self.stdout = (directory/'stdout.jsonl').open('a')
        self.commands = Journal(directory/'commands.jsonl')
        self.process = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                        stderr=self.stderr, text=True, env=child_environment())
        self.responses, self.lock = Queue(), threading.Lock()
        def read():
            for line in self.process.stdout:
                self.stdout.write(line)
                self.stdout.flush()
                self.responses.put(line)
            self.responses.put(None)
        self.reader = threading.Thread(target=read, daemon=True)
        self.reader.start()

    def command(self, value):
        with self.lock:
            self.commands.add(request=value)
            self.process.stdin.write(json.dumps(value)+'\n')
            self.process.stdin.flush()
            line = self.responses.get(timeout=15)
            if line is None:
                raise RuntimeError('Child exited; inspect its stderr.log')
            return json.loads(line)

    def close(self):
        stop(self.process)
        self.reader.join(timeout=5)
        self.process.stdin.close()
        self.process.stdout.close()
        self.stdout.close()
        self.stderr.close()


class Run:
    def __init__(self, root, private, case, seed):
        self.root, self.private, self.case, self.seed = root, private, case, seed
        root.mkdir(parents=True, exist_ok=False)
        self.stack, self.pool = ExitStack(), ThreadPoolExecutor(max_workers=12)
        self.stack.callback(self.pool.shutdown, wait=True)
        self.client = self.stack.enter_context(httpx.Client(timeout=2, trust_env=False))
        self.journal = Journal(root/'raw/timings.jsonl')
        self.processes, self.urls, self.configs, self.keys = {}, {}, {}, {}
        self.sources, self.verifiers, self.references, self.snapshots = {}, {}, {}, {}
        self.queues, self.source_threads, self.source_stop = [], [], {}
        self.deliveries, self.delivery_lock = [], threading.Lock()
        self.errors, self.stop_traffic = [], threading.Event()
        self.attack, self.latest, self.baselines = None, {}, {}
        self.frozen = False
        self.counter = 0
        self.target_events = EventBoundary(16)

    def get(self, url, **kwargs):
        r = self.client.get(url, **kwargs)
        r.raise_for_status()
        return r

    def post(self, url, **kwargs):
        r = self.client.post(url, **kwargs)
        r.raise_for_status()
        return r

    def start_service(self, name, command, url):
        logs = self.root/'raw/processes'/name
        logs.mkdir(parents=True)
        output = self.stack.enter_context((logs/'stdout-stderr.log').open('ab'))
        proc = subprocess.Popen(command, stdout=output, stderr=subprocess.STDOUT, env=child_environment())
        self.stack.callback(stop, proc)
        self.processes[name] = {'pid':proc.pid,'command':command,'started_wall_s':time.time(),'url':url}
        deadline = time.monotonic()+15
        while True:
            if proc.poll() is not None:
                raise RuntimeError(f'{name} exited; inspect {logs}')
            try:
                if self.get(url+'/health').status_code == 200:
                    return
            except httpx.HTTPError:
                pass
            if time.monotonic()>deadline:
                raise RuntimeError(f'{name} readiness timeout')
            time.sleep(.03)

    def configure(self, name, **values):
        path = self.private/'configs'/f'{name}.toml'
        defaults = dict(heartbeat_interval_s=2, missed_heartbeats=3, initial_heartbeat_deadline_s=12,
                        reorder_window_events=50, reorder_window_s=2, grace_period_s=1,
                        checkpoint_stall_s=6, monitor_interval_s=.1, evidence_retry_count=2,
                        evidence_retry_delay_s=.1, request_timeout_s=.5, automatic_checkpoints=False,
                        checkpoint_interval_s=1, delivery_retry_s=.1)
        defaults.update(values)
        write_config(path, defaults)
        self.configs[name] = {k:str(v) if isinstance(v,Path) else v for k,v in defaults.items()}
        return path

    def setup(self):
        generate_keys(self.private/'shared', ('target','control'), initial_heartbeat_deadline_s=12)
        registry = self.private/'shared/public_keys/sources.json'
        for design in DESIGNS:
            keyroot = self.private/design
            generate_keys(keyroot, ('target','control'), initial_heartbeat_deadline_s=12)
            self.keys[design] = keyroot
            p = port()
            self.urls[design] = f'http://127.0.0.1:{p}'
            cfg = self.configure(design, port=p, data_dir=keyroot/'log_server', key_path=keyroot/'log_server/keys/private.pem',
                                 source_registry_path=registry, log_public_key_path=keyroot/'public_keys/log-server.pem')
            journal = self.root/'raw'/f'{design}-log-actions.jsonl'
            self.start_service(design, [sys.executable,'-m','securetrace.experiments.live_worker','log','--design',design,
                                       '--config',str(cfg),'--journal',str(journal)], self.urls[design])
        for src in ('target','control'):
            cfg = self.configure(src, data_dir=self.private/'shared/sources'/src,
                                 key_path=self.private/'shared/sources'/src/'keys/private.pem')
            proc = CommandProcess([sys.executable,str(REPO/'scripts/source_agent.py'),'--config',str(cfg),'--source-id',src],
                                  self.root/'raw/processes'/src)
            self.stack.callback(proc.close)
            self.sources[src] = proc
            self.processes[src] = {'pid':proc.process.pid,'config':str(cfg),'started_wall_s':time.time()}
        # Initialize the approved retained range with byte-identical signed events.
        for i in range(1,17):
            for src in ('target','control'):
                msg = self.sources[src].command({'action':'event','event':{'seed':self.seed,'initial':i}})
                for design in DESIGNS:
                    self.post(self.urls[design]+'/ingest', content=canon(msg), headers={'Content-Type':'application/json'})
        for design in ('N2','H'):
            self.post(self.urls[design]+'/evaluation/publish')
        for name in ('N1a','N1b','N2','H2','H3','H4'):
            view = self.private/'views'/name
            view.mkdir(parents=True)
            proc = CommandProcess([sys.executable,'-m','securetrace.experiments.live_worker','verifier',
                                   '--design',name if not name.startswith('H') else 'H','--view',str(view)],
                                  self.root/'raw/processes'/f'verifier-{name}')
            self.stack.callback(proc.close)
            self.verifiers[name] = proc
            self.processes[f'verifier-{name}'] = {'pid':proc.process.pid,'view':str(view),'started_wall_s':time.time()}
        self.retain_baselines()
        for k in (2,3,4):
            name = f'H{k}'
            keyroot = self.private/name
            generate_witness_key(keyroot)
            self.keys[name] = keyroot
            p = port()
            self.urls[name] = f'http://127.0.0.1:{p}'
            cfg = self.configure(name, port=p, missed_heartbeats=k, data_dir=keyroot/'witness',
                                 key_path=keyroot/'witness/keys/private.pem', source_registry_path=registry,
                                 log_public_key_path=self.keys['H']/'public_keys/log-server.pem',
                                 witness_public_key_path=keyroot/'public_keys/witness.pem',
                                 witness_name=f'securetrace.example/witness-k{k}',log_server_url=self.urls['H'])
            self.start_service(name,[sys.executable,str(REPO/'scripts/start_witness.py'),'--config',str(cfg)],self.urls[name])
        states = {f'H{k}':self.get(self.urls[f'H{k}']+'/coverage').json() for k in (2,3,4)}
        registrations = [s['registered_at'] for state in states.values() for s in state['sources']]
        now_wall, now_mono = time.time(), time.monotonic()
        self.start_wall, self.start_mono = min(registrations), now_mono-(now_wall-min(registrations))
        self.healthy_end_mono = now_mono-(now_wall-max(registrations))+60
        save(self.root/'registrations.json', states)
        save(self.root/'configs.json', self.configs)
        save(self.root/'processes.json', self.processes)
        # Only public keys are copied into results.
        public = self.root/'raw/public_keys'
        public.mkdir()
        for name, keyroot in self.keys.items():
            src = keyroot/'public_keys'/('witness.pem' if name.startswith('H') and name!='H' else 'log-server.pem')
            shutil.copyfile(src, public/f'{name}.pem')
        shutil.copytree(self.private/'shared/public_keys/sources',public/'sources')
        self.start_delivery()
        self.start_sources()

    def retain_baselines(self):
        for design in ('N1a','N1b'):
            raw = self.get(self.urls[design]+'/export').content
            digest = hashlib.sha256(raw).hexdigest()
            self.references[design] = digest if design=='N1a' else {'digest':digest,'length':len(raw)}
        self.references['N2'] = self.get(self.urls['N2']+'/checkpoint').text
        save(self.root/f'references-{len(list(self.root.glob("references-*"))):03d}.json',self.references)

    def queue(self, function):
        q = DeliveryQueue(function)
        self.queues.append(q)
        return q

    def start_delivery(self):
        self.event_queues, self.hb_queues, self.cp_queues = {}, {}, {}
        for name in DESIGNS:
            self.event_queues[name] = self.http_queue(name,'/ingest','event')
        for name in ('H','H2','H3','H4'):
            self.hb_queues[name] = self.http_queue(name,'/ingest' if name=='H' else '/heartbeat','heartbeat')
        for k in (2,3,4):
            name = f'H{k}'
            def checkpoint(job, name=name):
                with httpx.Client(timeout=2,trust_env=False) as client:
                    prior = client.get(self.urls[name]+'/checkpoint')
                    first = 0 if prior.status_code==404 else int(prior.text.splitlines()[1])
                    note = job['note']
                    size = int(note.splitlines()[1])
                    proof = client.get(self.urls['H']+'/proof/consistency',params={'first':first,'second':size})
                    proof.raise_for_status()
                    request = {'note':note,'consistency_proof':proof.json()['proof']}
                    sent = time.time()
                    response = client.post(self.urls[name]+'/add-checkpoint',json=request)
                    self.journal.add(channel='checkpoint',destination=name,scheduled_mono=job['due'],
                                     sent_wall_s=sent,request=request,status=response.status_code,response=response.json())
            self.cp_queues[name] = self.queue(checkpoint)

    def http_queue(self, name, endpoint, channel):
        def delivery(job):
            attempts = []
            with httpx.Client(timeout=.5,trust_env=False) as client:
                for attempt in range(3):
                    sent_wall, sent_mono = time.time(), time.monotonic()
                    try:
                        r = client.post(self.urls[name]+endpoint,content=job['bytes'],headers={'Content-Type':'application/json'})
                        status, response = r.status_code, r.json()
                        break
                    except (httpx.HTTPError, ValueError) as exc:
                        attempts.append(str(exc))
                        if attempt == 2:
                            # A lost delivery is an observed transport failure.
                            # Keep the full healthy window and any resulting alerts.
                            status, response = None, {'error':str(exc)}
                        else:
                            time.sleep(.1)
            row = {'channel':channel,'destination':name,'scheduled_mono':job['due'],
                   'sent_wall_s':sent_wall,'sent_mono_s':sent_mono,'completed_wall_s':time.time(),
                   'bytes_sha256':hashlib.sha256(job['bytes']).hexdigest(),'message':json.loads(job['bytes']),
                   'status':status,'response':response,'retries':attempts}
            with self.delivery_lock:
                self.deliveries.append(row)
            self.journal.add(**row)
        return self.queue(delivery)

    def start_sources(self):
        schedules = {}
        for index, src in enumerate(('target','control')):
            schedule = heartbeat_schedule(self.seed*2+index, 90, jitter=self.case=='jitter')
            schedules[src] = {'schedule_seed':self.seed*2+index,'heartbeats':schedule}
            self.source_stop[src] = threading.Event()
            def generate(src=src, schedule=schedule):
                jobs = [(row['send_s'], 'heartbeat', row) for row in schedule]
                if self.case != 'quiet':
                    times = range(0,60,6) if self.case=='bursty' else range(90)
                    for t in times:
                        for n in range(10 if self.case=='bursty' else 1):
                            jobs.append((t,'event',{'slot':t,'within_burst':n}))
                jobs.sort(key=lambda job: (job[0],job[1]))
                try:
                    for offset, kind, detail in jobs:
                        if self.stop_traffic.is_set() or self.source_stop[src].is_set():
                            return
                        if self.source_stop[src].wait(max(0,self.start_mono+offset-time.monotonic())) or self.stop_traffic.is_set():
                            return
                        request = {'action':kind}
                        if kind=='event':
                            request['event'] = {'seed':self.seed,**detail}
                        create=lambda:self.sources[src].command(request)
                        message = self.target_events.sign(create) if src=='target' and kind=='event' else create()
                        sent_mono = time.monotonic()
                        due = sent_mono + (detail['delay_s'] if kind=='heartbeat' else 0)
                        raw = canon(message)
                        self.journal.add(channel='source',source=src,kind=kind,planned_send_mono=self.start_mono+offset,
                                         actual_send_mono=sent_mono,scheduled_delivery_mono=due,message=message,
                                         injected_delay_s=detail.get('delay_s',0))
                        for q in (self.hb_queues if kind=='heartbeat' else self.event_queues).values():
                            q.submit(due,{'due':due,'bytes':raw})
                except Exception as exc:
                    if not self.source_stop[src].is_set():
                        self.errors.append(f'source:{src}:{type(exc).__name__}:{exc}')
            thread = threading.Thread(target=generate,daemon=True)
            self.source_threads.append(thread)
            thread.start()
        save(self.root/'schedules.json',schedules)

    def publish(self):
        for name in ('N2','H'):
            note = self.post(self.urls[name]+'/evaluation/publish').json()['note']
            if name=='H':
                due = time.monotonic()
                for q in self.cp_queues.values():
                    q.submit(due,{'due':due,'note':note})

    def audit(self, name, data):
        view = self.private/'views'/name
        # Mutable IPC file is private. Public audit snapshots below are never overwritten.
        (view/'input.json').write_bytes(canon(data))
        result = self.verifiers[name].command({'action':'audit'})
        self.counter += 1
        path = self.root/'verifiers'/name/f'{self.counter:05d}.json'
        save(path,{'retrieved_wall_s':time.time(),'input':data,'output':result})
        self.snapshots[name] = str(path.relative_to(self.root))
        return result

    def bundle(self, name, reference):
        note = self.get(self.urls[name]+'/checkpoint').text
        old, size = int(reference.splitlines()[1]), int(note.splitlines()[1])
        proof = self.get(self.urls[name]+'/proof/consistency',params={'first':old,'second':size}).json()['proof']
        inclusions = [self.get(self.urls[name]+'/proof/inclusion',params={'index':i,'size':size}).json() for i in range(size)]
        return {'note':note,'consistency_proof':proof,'inclusions':inclusions}

    def audit_baselines(self):
        for name in ('N1a','N1b','N2'):
            if name=='N2':
                data = {'reference':self.references[name], 'bundle':self.bundle(name,self.references[name]),
                        'log_name':'securetrace.example/log','log_public':(self.keys[name]/'public_keys/log-server.pem').read_text()}
            else:
                data = {'reference':self.references[name],'current':b64(self.get(self.urls[name]+'/export').content)}
            self.baselines[name] = self.audit(name,data)

    def audit_witnesses(self):
        for k in (2,3,4):
            name = f'H{k}'
            records = self.get(self.urls[name]+'/records').json()
            response = self.client.get(self.urls[name]+'/checkpoint')
            note = response.text if response.status_code==200 else None
            reference = self.references.get(name)
            proof = []
            if reference and note:
                proof = self.get(self.urls['H']+'/proof/consistency',params={'first':int(reference.splitlines()[1]),'second':int(note.splitlines()[1])}).json()['proof']
            data = {'note':note,'reference':reference,'consistency_proof':proof,'observations':records, 'log_name':'securetrace.example/log',
                    'log_public':(self.keys['H']/'public_keys/log-server.pem').read_text(),
                    'witness_name':f'securetrace.example/witness-k{k}',
                    'witness_public':(self.keys[name]/'public_keys/witness.pem').read_text()}
            self.latest[k] = self.audit(name,data)
            if note:
                self.references[name] = note

    def common_target_heartbeat(self):
        with self.delivery_lock:
            delivered = [r for r in self.deliveries if r['channel']=='heartbeat' and r['status']==200
                         and r['message']['source_id']=='target' and r['destination']!='H']
        counters = {}
        for r in delivered:
            counters.setdefault(r['message']['hb_counter'],{})[r['destination']] = r
        common = [rows for rows in counters.values() if len(rows)==3]
        return common[-1] if common else None

    def dispatch(self):
        before = {f'H{k}':self.get(self.urls[f'H{k}']+'/coverage').json() for k in (2,3,4)}
        if self.case=='T9':
            def enable(first_sequence):
                self.attack={'case':self.case,'dispatch_wall_s':time.time(),'dispatch_mono_s':time.monotonic(),
                             'witness_before':before,'first_drop_sequence':first_sequence}
                futures={name:self.pool.submit(self.post,self.urls[name]+'/evaluation/attack/T9',
                                                json={'first_sequence':first_sequence}) for name in DESIGNS}
                self.attack['acknowledgements']={name:f.result().json() for name,f in futures.items()}
                self.attack['signing_barrier_released_wall_s']=time.time()
            self.target_events.arm(enable)
            save(self.root/'truth.json',self.attack)
            self.journal.add(channel='attack_dispatch',**self.attack)
            return
        self.attack = {'case':self.case,'dispatch_wall_s':time.time(),'dispatch_mono_s':time.monotonic(),
                       'witness_before':before}
        if self.case=='T8':
            self.source_stop['target'].set()
            self.sources['target'].process.kill()
            self.sources['target'].process.wait(timeout=5)
            self.attack['process_exit_wall_s'] = time.time()
        else:
            if self.case=='T10':
                self.frozen = True
            futures = {name:self.pool.submit(self.post,self.urls[name]+'/evaluation/attack/'+self.case) for name in DESIGNS}
            self.attack['acknowledgements'] = {name:f.result().json() for name,f in futures.items()}
        save(self.root/'truth.json',self.attack)
        self.journal.add(channel='attack_dispatch',**self.attack)

    def observe(self, guard):
        self.setup()
        next_cp, next_audit = time.monotonic(), time.monotonic()
        is_healthy = self.case not in QUALIFY
        while True:
            now = time.monotonic()
            if guard.errors or clock_reasons(guard.samples) or self.errors:
                raise RuntimeError('Run invalidated: '+str(guard.errors+clock_reasons(guard.samples)+self.errors))
            if now >= next_cp and not self.frozen:
                self.publish()
                next_cp = now+1
            if now >= next_audit:
                self.audit_witnesses()
                next_audit = time.monotonic()+.15
            if not is_healthy and self.attack is None and now-self.start_mono>=12:
                common = self.common_target_heartbeat()
                if common and all(self.latest[k]['checks']['cosignature'] for k in (2,3,4)):
                    # T8 dispatch follows the common heartbeat, never an arbitrary phase.
                    if self.case!='T8' or time.time()-max(r['completed_wall_s'] for r in common.values())<.15:
                        self.retain_baselines()
                        self.dispatch()
            if self.attack:
                elapsed = time.monotonic()-self.attack['dispatch_mono_s']
                if not self.baselines and elapsed>=1:
                    self.audit_baselines()
                detections = {k:any(e['reason']==QUALIFY[self.case] and e['detected_at']>=self.attack['dispatch_wall_s']
                                   and (self.case=='T10' or e.get('source_id')=='target') for e in self.latest[k]['evidence']) for k in (2,3,4)}
                if may_stop(healthy=False,elapsed=elapsed,detections=detections,baselines_done=bool(self.baselines)):
                    break
            elif is_healthy and time.monotonic()>=self.healthy_end_mono:
                self.audit_baselines()
                break
            if now-self.start_mono>95:
                raise RuntimeError('Setup/reference or observation exceeded safety deadline')
            time.sleep(.01)
        self.end_wall, self.end_mono = time.time(), time.monotonic()
        self.audit_witnesses()
        self.freeze_traffic()
        self.export_witnesses()
        return {'case':self.case,'seed':self.seed,'start_wall_s':self.start_wall,'end_wall_s':self.end_wall,
                'exposure_s':self.end_mono-self.start_mono,'attack':self.attack,'baselines':self.baselines,
                'witnesses':self.latest,'snapshots':self.snapshots,'errors':self.errors}

    def freeze_traffic(self):
        self.stop_traffic.set()
        for event in self.source_stop.values():
            event.set()
        for thread in self.source_threads:
            thread.join(timeout=5)
        for q in self.queues:
            q.close()
            self.errors.extend(q.errors)
        self.queues = []

    def export_witnesses(self):
        for k in (2,3,4):
            name = f'H{k}'
            directory = self.root/'witness'/name
            directory.mkdir(parents=True)
            observations = self.get(self.urls[name]+'/records').json()
            write_new(directory/'records.jsonl',b''.join(canon(row)+b'\n' for row in observations['records']))
            save(directory/'head.json',observations['head'])
            save(directory/'state.json',self.get(self.urls[name]+'/coverage').json())
            with sqlite3.connect(self.keys[name]/'witness/state.sqlite3') as db:
                db.row_factory = sqlite3.Row
                receipts = [{**dict(r),'body':json.loads(r['body'])} for r in db.execute('SELECT * FROM heartbeats ORDER BY rx_time')]
            save(directory/'heartbeat-receipts.json',receipts)

    def close(self):
        try:
            self.freeze_traffic()
        finally:
            self.stack.close()


def execute(root, private, case, seed, allow_battery):
    started = time.monotonic()
    guard = LiveGuard(root/'power',root/'clocks',allow_battery=allow_battery)
    result, error, run = None, None, None
    with guard:
        # Required public power index is written before any experiment service starts.
        index = REPO/'results/phase3/power'/f'live-{root.parent.parent.name}-{root.name}.json'
        save(index,{'run_directory':str(root),'before':guard.before,'reasons':guard.reasons})
        if not guard.reasons:
            try:
                # Guard already created root/power; Run requires its own fresh run directory.
                run = Run(root/'experiment',private,case,seed)
                result = run.observe(guard)
            except Exception as exc:
                error = f'{type(exc).__name__}: {exc}'
            finally:
                if run:
                    run.close()
    reasons = attempt_reasons(guard.reasons,error,result['errors'] if result else [])
    if case=='T9' and result is not None:
        try:
            save(root/'T9-procedure.json',verify_t9_procedure(root/'experiment',result['attack']))
        except (ValueError,KeyError,StopIteration) as exc:
            reasons.append('T9_harness_procedure_invalid:'+str(exc))
    value = {'case':case,'seed':seed,'valid':not reasons,'reasons':reasons,'runtime_s':time.monotonic()-started,
             'result':result,'allow_battery':allow_battery}
    save(root/'run.json',value)
    return value


def previously_used_seeds(root):
    """Include other Phase 3 cohorts when choosing a globally unused replacement."""
    return {json.loads(path.read_text())['seed'] for path in Path(root).rglob('run.json')}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output',type=Path,required=True)
    parser.add_argument('--private',type=Path,required=True)
    parser.add_argument('--repetitions',type=int,choices=(3,30),default=3)
    parser.add_argument('--allow-battery',action='store_true')
    parser.add_argument('--case',choices=CASES)
    parser.add_argument('--dryrun-review',type=Path)
    parser.add_argument('--resume',action='store_true')
    parser.add_argument('--suite-name',default='suite.json',help='Fresh versioned suite name; existing suites are preserved')
    args = parser.parse_args()
    if args.repetitions==30:
        if args.dryrun_review is None or args.case:
            parser.error('The full matrix requires a complete passing --dryrun-review and all cases')
        args.repetitions=approved_full_repetitions(args.dryrun_review)
    root, private = args.output.resolve(), args.private.resolve()
    if Path(args.suite_name).name!=args.suite_name or not args.suite_name.endswith('.json'):
        parser.error('--suite-name must be a JSON filename')
    root.mkdir(parents=True,exist_ok=True)
    if (root/args.suite_name).exists():
        parser.error('Suite already sealed; choose a fresh directory')
    stamp = str(time.time_ns())
    source_hashes = {str(p.relative_to(REPO)):hashlib.sha256(p.read_bytes()).hexdigest() for p in (REPO/'src').rglob('*.py')}
    for name in source_hashes:
        target=root/f'code-{stamp}'/name
        target.parent.mkdir(parents=True,exist_ok=True)
        shutil.copyfile(REPO/name,target)
    import importlib.metadata
    save(root/f'environment-{stamp}.json',{'packages':{d.metadata['Name']:d.version for d in importlib.metadata.distributions()},
         'clock':{name:vars(time.get_clock_info(name)) for name in ('time','monotonic')}})
    save(root/f'provenance-{stamp}.json',{'python':sys.version,'code_sha256':source_hashes,'repetitions':args.repetitions,
         'git_revision':subprocess.check_output(['git','rev-parse','HEAD'],text=True).strip(),
         'battery_waiver':args.allow_battery,'seed_formula':'20000000 + 100000*family + 1000*case + repetition'})
    shutil.copyfile(REPO/'docs/EXPERIMENT_DESIGN.md',root/f'design-{stamp}.md')
    shutil.copyfile(REPO/'AUTOPILOT.md',root/f'autopilot-{stamp}.md')
    start = time.monotonic()
    attempts, used = [], previously_used_seeds(REPO/'results/phase3')
    if args.resume:
        adjudications=json.loads((root/'adjudications.json').read_text()) if (root/'adjudications.json').exists() else {}
        for path in sorted((root/'runs').glob('*/run.json')):
            row=json.loads(path.read_text())
            run_id=path.parent.name
            if run_id in adjudications:
                decision=adjudications[run_id]
                if hashlib.sha256(path.read_bytes()).hexdigest()!=decision['original_sha256']:
                    raise ValueError('Adjudicated raw run changed')
                row={**row,'valid':decision['valid'],'reasons':decision['reasons'],'adjudication':decision}
            attempts.append({'run_id':run_id,**row})
            used.add(row['seed'])
    prior_runtime=sum(a['runtime_s'] for a in attempts)
    for case in (args.case,) if args.case else CASES:
        for repetition in range(args.repetitions):
            seed = run_seed(2,int(case[1:]),repetition) if case in QUALIFY else run_seed(3,CASES.index(case)-2,repetition)
            previous=[a for a in attempts if a['run_id'].startswith(f'{case}-r{repetition:02d}-')]
            if any(a['valid'] for a in previous):
                print(json.dumps({'retained':case,'repetition':repetition}),flush=True)
                continue
            attempt = len(previous)
            if previous:
                seed=replacement_seed(seed,used)
            while True:
                run_id = f'{case}-r{repetition:02d}-a{attempt:02d}-{seed}'
                if (root/'runs'/run_id).exists():
                    parser.error(f'Run exists: {run_id}; use a fresh output root')
                used.add(seed)
                print(json.dumps({'starting':run_id,'wall_s':time.time()}),flush=True)
                value = execute(root/'runs'/run_id,private/run_id,case,seed,args.allow_battery)
                attempts.append({'run_id':run_id,**value})
                print(json.dumps({'finished':run_id,'valid':value['valid'],'reasons':value['reasons'],'runtime_s':value['runtime_s']}),flush=True)
                if value['valid']:
                    break
                # Preserve an invalid run, then stop for investigation/restoration.
                save(root/f'interrupted-{time.time_ns()}.json',{'attempts':attempts,'elapsed_s':time.monotonic()-start})
                raise SystemExit('Invalid run preserved; investigate/restore before continuing')
    save(root/args.suite_name,{'repetitions':args.repetitions,'attempts':attempts,'runtime_s':prior_runtime+time.monotonic()-start,'runtime_scope':'sum of prior completed attempt durations plus resumed invocation; excludes investigation pauses'})


if __name__=='__main__':
    main()
