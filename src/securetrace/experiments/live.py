"""Live evaluation scheduling primitives; no synthetic clock enters the services.

Each destination/channel has an independent deadline queue. Healthy observations
last sixty seconds; attack early stopping requires every instance's decision.
"""

import heapq
import random
import threading
import time

from securetrace.experiments.power import clock_reasons


def heartbeat_schedule(seed, duration, *, jitter=False):
    rng = random.Random(seed)
    phase = rng.uniform(0, 2)
    result, index = [], 0
    while phase + 2*index < duration:
        send = phase + 2*index
        delay = 2 + rng.uniform(-2, 2) if jitter else 2
        result.append({'send_s':send, 'delay_s':delay, 'due_s':send+delay})
        index += 1
    return result


class DeliveryQueue:
    def __init__(self, deliver):
        self.deliver = deliver
        self.condition = threading.Condition()
        self.pending, self.errors = [], []
        self.closed, self.serial = False, 0
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.thread.start()

    def submit(self, deadline, body):
        with self.condition:
            self.serial += 1
            heapq.heappush(self.pending, (deadline, self.serial, body))
            self.condition.notify()

    def _run(self):
        while True:
            with self.condition:
                while not self.pending and not self.closed:
                    self.condition.wait()
                if self.closed:
                    return
                delay = self.pending[0][0] - time.monotonic()
                if delay > 0:
                    self.condition.wait(delay)
                    continue
                _, _, body = heapq.heappop(self.pending)
            try:
                self.deliver(body)
            except Exception as exc:
                self.errors.append(f'{type(exc).__name__}: {exc}')

    def close(self):
        with self.condition:
            self.closed = True
            self.condition.notify()
        self.thread.join(timeout=5)
        if self.thread.is_alive():
            raise RuntimeError('Delivery worker failed to stop')


def may_stop(*, healthy, elapsed, detections, baselines_done):
    if healthy:
        return elapsed >= 60
    return elapsed >= 20 or (baselines_done and all(detections.get(k, False) for k in (2,3,4)))


def matched_validity(samples, errors):
    reasons = sorted(set(clock_reasons(samples) + list(errors)))
    return {'valid':not reasons, 'reasons':reasons,
            'excluded_designs':[] if not reasons else ['N1a','N1b','N2','H:2','H:3','H:4']}


def approved_full_repetitions(review_directory):
    """Enforce the completed dry-run gate and the user's four-hour runtime rule."""
    import json
    from pathlib import Path
    root=Path(review_directory)
    gate=json.loads((root/'gate.json').read_text())
    if (not gate['passed'] or not gate['complete_matrix'] or
            gate['counts']!={c:3 for c in ('T8','T9','T10','bursty','quiet','jitter')}):
        raise ValueError('A complete passing three-repetition dry run is required')
    forecast=json.loads((root/'runtime.json').read_text())['full_30_estimate_s']
    if not isinstance(forecast,(int,float)) or forecast<=0:
        raise ValueError('A measured-runtime-based forecast is required')
    count=min(30,int(14400*30/forecast))
    if count<1:
        raise ValueError('No equal full-matrix repetition fits the runtime limit')
    return count


def attempt_reasons(power_reasons, execution_error, worker_errors):
    """Do not discard completed healthy runs because transport had a timeout.

Signed warnings and delivery errors belong in observed operational false alarms.
Only host invalidity, failed setup/execution, or a harness error excludes a run.
"""
    transport=('ReadTimeout:', 'ConnectTimeout:', 'ConnectError:', 'WriteTimeout:', 'ReadError:', 'WriteError:', 'PoolTimeout:')
    reasons=list(power_reasons)
    if execution_error:
        reasons.append(execution_error)
    reasons.extend(error for error in worker_errors if not error.startswith(transport))
    return sorted(set(reasons))
