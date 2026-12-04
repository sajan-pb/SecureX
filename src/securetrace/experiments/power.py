"""Guard structural evaluation on this Mac against sleep and host clock changes.

This evaluation-only adapter is independent of portable production services and
of the synthetic protocol clock. It has no live traffic/process orchestration.
Missing monitoring evidence invalidates an attempt rather than assuming health.
"""

from datetime import datetime
import os
from pathlib import Path
import re
import subprocess
import threading
import time

from securetrace.experiments.structural import save


def clock_reasons(samples):
    reasons = []
    if not samples:
        return ['clock_monitor_unavailable']
    offset = samples[0][0]-samples[0][1]
    if any(abs((wall-mono)-offset) > .05 for wall, mono in samples):
        reasons.append('clock_jump')
    if any(b[1]-a[1] > 1 for a,b in zip(samples,samples[1:])):
        reasons.append('scheduling_pause')
    return reasons


def sleep_counts(raw):
    return {name:int(count) for name,count in re.findall(r'(Sleep Count|Dark Wake Count|User Wake Count):\s*(\d+)',raw)}


def preflight_reasons(checks, *, allow_battery=False):
    reasons = list(checks['errors'])
    if not checks['owner_alive']:
        reasons.append('own_caffeinate_missing')
    own_lines = '\n'.join(line for line in checks['assertions'].splitlines()
                         if re.search(rf"pid\s+{checks['owner_pid']}\(caffeinate\)", line))
    required = ('PreventUserIdleSystemSleep',) if allow_battery else ('PreventUserIdleSystemSleep','PreventSystemSleep')
    if not all(name in own_lines for name in required):
        reasons.append('own_caffeinate_assertions_missing')
    if not allow_battery and "'AC Power'" not in checks['batt']:
        reasons.append('ac_power_missing')
    if len(sleep_counts(checks['stats'])) != 3 or not checks['log'].strip():
        reasons.append('sleep_monitor_unavailable')
    return reasons


def command(*args):
    value = subprocess.run(args, text=True, capture_output=True, timeout=15)
    text = value.stdout + value.stderr
    if value.returncode or 'Internal failure' in text:
        raise RuntimeError(f'{args!r}: {text}')
    return text


def owning_caffeinate():
    rows = [line.split(None,2) for line in command('/bin/ps','-axo','pid=,ppid=,comm=').splitlines()]
    processes = {int(pid):(int(ppid),comm) for pid,ppid,comm in rows}
    ancestors, current = set(), os.getpid()
    while current in processes and current not in ancestors:
        ancestors.add(current)
        current = processes[current][0]
    candidates = [pid for pid,(parent,comm) in processes.items()
                  if Path(comm).name=='caffeinate' and (pid in ancestors or parent==os.getpid())]
    return candidates[0] if len(candidates)==1 else None


class StructuralGuard:
    def __init__(self, power_path, clock_path, *, allow_battery=False):
        self.power_path, self.clock_path = Path(power_path), Path(clock_path)
        self.owner = owning_caffeinate()
        self.samples, self.during, self.errors = [], [], []
        self.stop = threading.Event()
        self.start_wall = time.time()
        self.allow_battery = allow_battery

    def snapshot(self):
        value = {'wall_s':time.time(), 'monotonic_s':time.monotonic(),
                 'owner_pid':self.owner, 'owner_alive':False, 'errors':[],
                 'allow_battery_user_override':self.allow_battery}
        if self.owner:
            try:
                os.kill(self.owner,0)
                value['owner_alive'] = True
            except OSError:
                pass
        for query in ('assertions','batt','stats','sched','log'):
            try:
                raw = command('/usr/bin/pmset','-g',query)
                if query == 'log':
                    # Preserve raw local timestamps and relevant history, not years of prior logs.
                    cutoff = datetime.fromtimestamp(self.start_wall-2).strftime('%Y-%m-%d %H:%M:%S')
                    raw = '\n'.join(line for line in raw.splitlines()
                                    if re.match(r'\d{4}-\d\d-\d\d ',line) and line[:19]>=cutoff)
                    raw = raw or '(no power history entries in this run interval)'
                value[query] = raw
            except (OSError, RuntimeError, subprocess.TimeoutExpired) as exc:
                value[query] = str(exc)
                value['errors'].append(f'power_monitor_unavailable:{query}')
        for line in value['sched'].splitlines():
            match = re.search(r'\b(sleep|shutdown|restart) at (\d\d/\d\d/\d\d \d\d:\d\d:\d\d)',line)
            if match:
                scheduled = datetime.strptime(match[2],'%m/%d/%y %H:%M:%S').timestamp()
                if value['wall_s'] <= scheduled <= value['wall_s']+60:
                    value['errors'].append('imminent_scheduled_sleep_or_shutdown')
        return value

    def monitor(self):
        while not self.stop.wait(.1):
            self.samples.append((time.time(),time.monotonic()))

    def monitor_power(self):
        while not self.stop.wait(.5):
            check = dict(self.before)
            check.update(wall_s=time.time(), monotonic_s=time.monotonic(), errors=[])
            try:
                os.kill(self.owner,0)
                for query in ('assertions','batt'):
                    check[query] = command('/usr/bin/pmset','-g',query)
            except (OSError, TypeError, RuntimeError, subprocess.TimeoutExpired) as exc:
                check['errors'].append(f'power_monitor_unavailable:{exc}')
            self.errors.extend(preflight_reasons(check,allow_battery=self.allow_battery))
            self.during.append(check)

    def __enter__(self):
        self.before = self.snapshot()
        save(self.power_path/'before.json', self.before)
        self.reasons = preflight_reasons(self.before,allow_battery=self.allow_battery)
        self.samples.append((time.time(),time.monotonic()))
        self.thread = threading.Thread(target=self.monitor, daemon=True)
        self.thread.start()
        self.power_thread = threading.Thread(target=self.monitor_power, daemon=True)
        self.power_thread.start()
        return self

    def __exit__(self, *exception):
        self.after = self.snapshot()
        self.stop.set()
        self.thread.join()
        self.power_thread.join()
        self.samples.append((time.time(),time.monotonic()))
        self.reasons += preflight_reasons(self.after,allow_battery=self.allow_battery) + clock_reasons(self.samples) + self.errors
        for name,count in sleep_counts(self.before['stats']).items():
            if sleep_counts(self.after['stats']).get(name,count)>count:
                self.reasons.append('sleep_or_wake_count_increased')
        if re.search(r'^\d{4}-.+?\s{2,}(Sleep|Wake|DarkWake)\s+',self.after['log'],re.MULTILINE):
            self.reasons.append('sleep_or_wake_history')
        self.reasons = sorted(set(self.reasons))
        save(self.power_path/'after.json', self.after)
        save(self.power_path/'during.json', self.during)
        save(self.power_path/'validity.json', {'valid':not self.reasons,'reasons':self.reasons,
             'affected_interval_wall_s':[self.before['wall_s'],self.after['wall_s']]})
        save(self.clock_path/'samples.json', {'fields':['wall_s','monotonic_s'], 'samples':self.samples,
             'clock_jump_threshold_s':.05,'maximum_sampling_pause_s':1})
