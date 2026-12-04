"""Retry independent durable delivery channels without blocking message creation.

Log delivery preserves outbox order. Witness delivery uses the newest heartbeat;
older queued heartbeats are retained as superseded rather than replayed as fresh.
No network request holds a database transaction or blocks the other channel.
"""

from concurrent.futures import ThreadPoolExecutor
import hashlib
import threading
import time

import httpx

from securetrace.database import database


def deliver_channel(agent, channel, url, timeout_s=5, client=None, latest_only=True):
    column = {"log": "log_sent", "witness": "witness_sent"}[channel]
    with database(agent.path) as db:
        if channel == "log":
            rows = db.execute("SELECT * FROM outbox WHERE log_sent=0 ORDER BY id LIMIT 64").fetchall()
        else:
            order = "DESC LIMIT 1" if latest_only else "ASC LIMIT 64"
            rows = db.execute("SELECT * FROM outbox WHERE kind='heartbeat' AND witness_sent=0 ORDER BY id " + order).fetchall()
    delivered, error = 0, None
    owned = client is None
    client = client or httpx.Client(timeout=timeout_s, trust_env=False)
    try:
        for row in rows:
            try:
                response = client.post(url.rstrip('/') + ('/ingest' if channel == 'log' else '/heartbeat'),
                                       content=row['body'], headers={'Content-Type': 'application/json'})
                acknowledged = response.is_success
                if channel == 'witness' and response.status_code == 409:
                    detail = response.json().get('detail', {})
                    acknowledged = (detail.get('code') == 'replayed_heartbeat' and
                                    detail.get('stored_hash') == hashlib.sha256(row['body']).hexdigest())
                if not acknowledged:
                    response.raise_for_status()
                with database(agent.path) as db:
                    db.execute('BEGIN IMMEDIATE')
                    db.execute(f'UPDATE outbox SET {column}=1 WHERE id=?', (row['id'],))
                    if channel == 'witness' and latest_only:
                        db.execute("UPDATE outbox SET witness_sent=2 WHERE kind='heartbeat' AND id<? AND witness_sent=0", (row['id'],))
                delivered += 1
            except (httpx.HTTPError, ValueError, TypeError, AttributeError) as exc:
                error = f'{type(exc).__name__}: {exc}'[:500]
                break
    finally:
        if owned:
            client.close()
    with database(agent.path) as db:
        db.execute('INSERT OR REPLACE INTO delivery_status VALUES (?, ?, ?)', (channel, time.time(), error))
    return {'delivered': delivered, 'error': error}


def deliver_pending(agent, log_url, witness_url, timeout_s=5, latest_only=True):
    """Bounded compatibility helper; independent channels run concurrently."""
    with ThreadPoolExecutor(max_workers=2) as executor:
        jobs = {channel: executor.submit(deliver_channel, agent, channel, url, timeout_s, latest_only=latest_only)
                for channel, url in [('log', log_url), ('witness', witness_url)]}
        return {channel: job.result() for channel, job in jobs.items()}


class SourceDelivery:
    def __init__(self, agent, settings):
        self.agent, self.settings = agent, settings
        self.stop = threading.Event()
        self.wakeups = [threading.Event(), threading.Event()]
        self.threads = []

    def __enter__(self):
        for channel, url, wakeup in zip(('log', 'witness'),
                                        (self.settings.log_server_url, self.settings.witness_url), self.wakeups):
            thread = threading.Thread(target=self._run, args=(channel, url, wakeup), daemon=True)
            thread.start()
            self.threads.append(thread)
        return self

    def _run(self, channel, url, wakeup):
        while not self.stop.is_set():
            wakeup.clear()
            result = deliver_channel(self.agent, channel, url, self.settings.request_timeout_s)
            if result['error'] or not result['delivered']:
                wakeup.wait(self.settings.delivery_retry_s)

    def notify(self):
        for event in self.wakeups:
            event.set()

    def __exit__(self, *args):
        self.stop.set()
        self.notify()
        for thread in self.threads:
            thread.join(self.settings.request_timeout_s + 1)
