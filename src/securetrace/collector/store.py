"""Verify and collect signed messages with durable high-water marks and buffering.

Gap expiry works without new traffic. Conflicting/replayed inputs are recorded
without replacing earlier bytes. A gap explicitly breaks continuity; the first
retained event after it is a new anchor, not proof of the missing range.
"""

from datetime import datetime
import json
import time

from securetrace.checkpoint.note import checkpoint_text, sign_note
from securetrace.crypto import b64, canon, load_private
from securetrace.database import database
from securetrace.merkle.tree import MerkleLog, leaf_hash
from securetrace.records import append_record, initialize_records, signed_head
from securetrace.registry import read_registry
from securetrace.sources.messages import ZERO_HASH, verify_message


class Collector:
    def __init__(self, settings, clock=time.time):
        self.settings, self.clock = settings, clock
        self.path, self.key = settings.database_path, load_private(settings.key_path)
        self.registry = read_registry(settings.source_registry_path, settings.initial_heartbeat_deadline_s)
        with database(self.path) as db:
            columns = [r[1] for r in db.execute("PRAGMA table_info(entries)")]
            if columns and "collected_at" not in columns:
                raise ValueError("Phase 1 log database: use --phase1 or a fresh configured Phase 2 lab directory; no reset performed")
            db.executescript("""
                CREATE TABLE IF NOT EXISTS entries(
                    idx INTEGER PRIMARY KEY, kind TEXT NOT NULL, src TEXT, seq INTEGER,
                    event_hash TEXT, body BLOB NOT NULL, leaf_hash BLOB NOT NULL,
                    event_time TEXT, collected_at REAL NOT NULL, clock_delta_ms REAL, clock_offset_ms REAL);
                CREATE TABLE IF NOT EXISTS src_state(src TEXT PRIMARY KEY, hwm INTEGER NOT NULL, last_hash TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS accepted(src TEXT, seq INTEGER, hash TEXT NOT NULL, PRIMARY KEY(src, seq));
                CREATE TABLE IF NOT EXISTS buffer(src TEXT, seq INTEGER, body BLOB NOT NULL, hash TEXT NOT NULL,
                    received_at REAL NOT NULL, PRIMARY KEY(src, seq));
                CREATE TABLE IF NOT EXISTS heartbeat_state(src TEXT PRIMARY KEY, counter INTEGER, hash TEXT);
                CREATE TABLE IF NOT EXISTS checkpoints(size INTEGER PRIMARY KEY, root BLOB NOT NULL, note TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS delivery_status(singleton INTEGER PRIMARY KEY, attempted_at REAL, error TEXT);
            """)
            initialize_records(db)
            for src in self.registry:
                db.execute("INSERT OR IGNORE INTO src_state VALUES (?, 0, ?)", (src, ZERO_HASH))

    def _append(self, db, kind, body, now, src=None, seq=None, event_hash=None, event_time=None):
        raw = canon(body)
        index = db.execute("SELECT count(*) FROM entries").fetchone()[0]
        delta = None if event_time is None else (now - datetime.fromisoformat(event_time.replace("Z", "+00:00")).timestamp()) * 1000
        db.execute("INSERT INTO entries VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                   (index, kind, src, seq, event_hash, raw, leaf_hash(raw), event_time, now, delta, None))
        return index

    def _record(self, db, reason, now, **fields):
        record = append_record(db, self.key, self.settings.log_name, reason, now, **fields)
        self._append(db, "collector_record", record, now)
        return record

    def ingest(self, message):
        now = self.clock()
        try:
            source = message["source_id"]
            kind = verify_message(message, self.registry[source].public)
        except (KeyError, TypeError, ValueError) as exc:
            with database(self.path) as db:
                db.execute("BEGIN IMMEDIATE")
                self._record(db, "invalid_source_message", now, detail=str(exc))
            return {"status": "rejected", "reason": "invalid_source_message"}
        with database(self.path) as db:
            db.execute("BEGIN IMMEDIATE")
            if kind == "heartbeat":
                return self._heartbeat(db, message, now)
            seq = message["event_seq"]
            # verify_message already recomputed event_hash from the exact signed body.
            digest = message["event_hash"]
            state = db.execute("SELECT * FROM src_state WHERE src=?", (source,)).fetchone()
            if seq <= state["hwm"]:
                old = db.execute("SELECT hash FROM accepted WHERE src=? AND seq=?", (source, seq)).fetchone()
                if old and old["hash"] == digest:
                    return {"status": "duplicate"}
                self._record(db, "replay_or_rollback", now, source_id=source, event_seq=seq,
                             high_water_mark=state["hwm"], incoming=message)
                return {"status": "rejected", "reason": "replay_or_rollback"}
            buffered = db.execute("SELECT hash FROM buffer WHERE src=? AND seq=?", (source, seq)).fetchone()
            if buffered:
                if buffered["hash"] == digest:
                    return {"status": "duplicate"}
                self._record(db, "buffer_conflict", now, source_id=source, event_seq=seq,
                             first_hash=buffered["hash"], conflicting=message)
                return {"status": "rejected", "reason": "buffer_conflict"}
            db.execute("INSERT INTO buffer VALUES (?, ?, ?, ?, ?)", (source, seq, canon(message), digest, now))
            rejected = self._drain(db, source, now)
            self._expire_source(db, source, now)
            return {"status": "rejected" if seq in rejected else "accepted_or_buffered",
                    "high_water_mark": db.execute("SELECT hwm FROM src_state WHERE src=?", (source,)).fetchone()[0]}

    def _heartbeat(self, db, message, now):
        import hashlib
        src, counter = message["source_id"], message["hb_counter"]
        digest = hashlib.sha256(canon(message)).hexdigest()
        old = db.execute("SELECT * FROM heartbeat_state WHERE src=?", (src,)).fetchone()
        if old and counter <= old["counter"]:
            seen = db.execute("SELECT body FROM entries WHERE kind='heartbeat' AND src=? AND seq=?", (src, counter)).fetchone()
            if seen and hashlib.sha256(seen["body"]).hexdigest() == digest:
                return {"status": "duplicate"}
            self._record(db, "replay_or_rollback", now, source_id=src, hb_counter=counter)
            return {"status": "rejected", "reason": "replay_or_rollback"}
        self._append(db, "heartbeat", message, now, src, counter, event_time=message["sent_time"])
        db.execute("INSERT OR REPLACE INTO heartbeat_state VALUES (?, ?, ?)", (src, counter, digest))
        return {"status": "accepted"}

    def _drain(self, db, src, now, after_gap=False):
        rejected = set()
        while True:
            state = db.execute("SELECT * FROM src_state WHERE src=?", (src,)).fetchone()
            row = db.execute("SELECT * FROM buffer WHERE src=? AND seq=?", (src, state["hwm"] + 1)).fetchone()
            if not row:
                return rejected
            event = json.loads(row["body"])
            db.execute("DELETE FROM buffer WHERE src=? AND seq=?", (src, row["seq"]))
            if not after_gap and event["prev_event_hash"] != state["last_hash"]:
                self._record(db, "chain_break", now, source_id=src, event_seq=row["seq"],
                             expected_prev_hash=state["last_hash"], incoming=event)
                rejected.add(row["seq"])
                return rejected
            after_gap = False
            self._append(db, "event", event, row["received_at"], src, row["seq"], row["hash"], event["event_time"])
            db.execute("INSERT INTO accepted VALUES (?, ?, ?)", (src, row["seq"], row["hash"]))
            db.execute("UPDATE src_state SET hwm=?, last_hash=? WHERE src=?", (row["seq"], row["hash"], src))

    def _expire_source(self, db, src, now):
        while True:
            state = db.execute("SELECT * FROM src_state WHERE src=?", (src,)).fetchone()
            bounds = db.execute("SELECT min(seq), max(seq), min(received_at) FROM buffer WHERE src=?", (src,)).fetchone()
            first, last, oldest = bounds
            if first is None or not (last - state["hwm"] > self.settings.reorder_window_events
                                     or now - oldest >= self.settings.reorder_window_s):
                return
            self._record(db, "sequence_gap", now, source_id=src, from_seq=state["hwm"] + 1,
                         to_seq=first - 1, last_verified_hash=state["last_hash"],
                         continuity="unknown across missing range", oldest_buffer_receive_time=oldest)
            db.execute("UPDATE src_state SET hwm=? WHERE src=?", (first - 1, src))
            self._drain(db, src, now, after_gap=True)

    def expire(self):
        with database(self.path) as db:
            db.execute("BEGIN IMMEDIATE")
            for src in self.registry:
                self._expire_source(db, src, self.clock())

    def _tree(self, db):
        rows = db.execute("SELECT idx, body FROM entries ORDER BY idx").fetchall()
        if any(row["idx"] != i for i, row in enumerate(rows)):
            raise ValueError("Stored entry indices are not contiguous")
        return MerkleLog(bytes(row["body"]) for row in rows)

    def checkpoint(self):
        with database(self.path) as db:
            db.execute("BEGIN IMMEDIATE")
            tree = self._tree(db)
            size, root = len(tree), tree.root()
            old = db.execute("SELECT * FROM checkpoints WHERE size=?", (size,)).fetchone()
            if old:
                if old["root"] != root:
                    raise ValueError("Stored tree differs from a previously signed root")
                return old["note"]
            note = sign_note(checkpoint_text(self.settings.log_name, size, root), self.settings.log_name, self.key)
            db.execute("INSERT INTO checkpoints VALUES (?, ?, ?)", (size, root, note))
        return note

    def latest_checkpoint(self):
        with database(self.path) as db:
            row = db.execute("SELECT note FROM checkpoints ORDER BY size DESC LIMIT 1").fetchone()
            return row[0] if row else None

    def lookup(self, src, seq, size=None):
        with database(self.path) as db:
            tree = self._tree(db)
            size = len(tree) if size is None else size
            tree.root(size)  # validates the requested snapshot
            if src not in self.registry or type(seq) is not int or seq <= 0:
                raise ValueError("Invalid source or sequence")
            row = db.execute("SELECT idx FROM entries WHERE kind='event' AND src=? AND seq=? AND idx<?", (src, seq, size)).fetchone()
            return {"size": size, "source_id": src, "event_seq": seq,
                    "found": row is not None, "index": row[0] if row else None}

    def inclusion(self, index, size):
        with database(self.path) as db:
            tree = self._tree(db)
            path = tree.inclusion_proof(index, size)
            row = db.execute("SELECT body, leaf_hash FROM entries WHERE idx=?", (index,)).fetchone()
            return {"index": index, "size": size, "event_bytes": b64(bytes(row["body"])),
                    "leaf_hash": b64(bytes(row["leaf_hash"])), "path": [b64(node) for node in path]}

    def consistency(self, first, second):
        with database(self.path) as db:
            return {"proof": [b64(node) for node in self._tree(db).consistency_proof(first, second)]}

    def records(self):
        with database(self.path) as db:
            db.execute("BEGIN")
            records = [json.loads(row[0]) for row in db.execute("SELECT envelope FROM records ORDER BY seq")]
            return {"records": records, "head": signed_head(db, self.key, self.settings.log_name, self.clock())}
