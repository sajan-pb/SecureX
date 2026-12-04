"""Persist source counters, hash chain and signed outbox in one SQLite commit.

Only committed messages are returned. A crash after commit leaves the exact
signed bytes in the outbox for retry, so it cannot consume an event invisibly.
Network delivery is at least once; independent workers retry durable messages.
"""

import hashlib
import json
from pathlib import Path

from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from securetrace.crypto import b64, canon, load_private
from securetrace.database import database
from securetrace.keys import SOURCE_ID
from securetrace.sources.messages import ZERO_HASH, utc_now, verify_message


class SourceAgent:
    def __init__(self, source_id: str, private_key_path: Path, data_dir: Path):
        if not SOURCE_ID.fullmatch(source_id):
            raise ValueError("Invalid source ID")
        self.source_id = source_id
        self.key = load_private(private_key_path)
        self.path = Path(data_dir) / "state.sqlite3"
        fingerprint = hashlib.sha256(self.key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)).hexdigest()
        with database(self.path) as db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS state (
                    singleton INTEGER PRIMARY KEY CHECK(singleton=1), source_id TEXT NOT NULL,
                    key_hash TEXT NOT NULL, event_seq INTEGER NOT NULL, hb_counter INTEGER NOT NULL,
                    last_hash TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS outbox (
                    id INTEGER PRIMARY KEY, kind TEXT NOT NULL, counter INTEGER NOT NULL,
                    body BLOB NOT NULL, log_sent INTEGER NOT NULL DEFAULT 0,
                    witness_sent INTEGER NOT NULL DEFAULT 0, UNIQUE(kind, counter));
            """)
            db.execute("CREATE TABLE IF NOT EXISTS delivery_status(channel TEXT PRIMARY KEY, attempted_at REAL, error TEXT)")
            db.execute("BEGIN IMMEDIATE")
            db.execute("INSERT OR IGNORE INTO state VALUES (1, ?, ?, 0, 0, ?)",
                       (source_id, fingerprint, ZERO_HASH))
            state = db.execute("SELECT * FROM state").fetchone()
            if state["source_id"] != source_id or state["key_hash"] != fingerprint:
                raise ValueError("Source state is bound to a different source or key")

    def event(self, event: dict, event_time: str | None = None):
        return self._create("event", event, utc_now() if event_time is None else event_time)

    def heartbeat(self, sent_time: str | None = None):
        return self._create("heartbeat", None, utc_now() if sent_time is None else sent_time)

    def _create(self, kind, payload, timestamp):
        with database(self.path) as db:
            db.execute("BEGIN IMMEDIATE")
            state = db.execute("SELECT * FROM state").fetchone()
            body = {"source_id": self.source_id}
            if kind == "event":
                counter = state["event_seq"] + 1
                body.update(event_seq=counter, prev_event_hash=state["last_hash"], event_time=timestamp, event=payload)
                event_hash = hashlib.sha256(canon(body)).hexdigest()
                message = {**body, "event_hash": event_hash, "signature": b64(self.key.sign(canon(body)))}
                verify_message(message, self.key.public_key())
                db.execute("UPDATE state SET event_seq=?, last_hash=?", (counter, event_hash))
            else:
                counter = state["hb_counter"] + 1
                body.update(hb_counter=counter, last_event_seq=state["event_seq"],
                            last_event_hash=state["last_hash"], sent_time=timestamp)
                message = {**body, "signature": b64(self.key.sign(canon(body)))}
                verify_message(message, self.key.public_key())
                db.execute("UPDATE state SET hb_counter=?", (counter,))
            db.execute("INSERT INTO outbox(kind, counter, body) VALUES (?, ?, ?)", (kind, counter, canon(message)))
        return message

    def messages(self):
        with database(self.path) as db:
            return [json.loads(row[0]) for row in db.execute("SELECT body FROM outbox ORDER BY id")]

    def deliver_pending(self, log_url: str, witness_url: str, timeout_s=5.0, *, latest_only=True):
        """Retry both channels independently; failures leave durable pending bytes."""
        from securetrace.sources.delivery import deliver_pending
        return deliver_pending(self, log_url, witness_url, timeout_s, latest_only=latest_only)
