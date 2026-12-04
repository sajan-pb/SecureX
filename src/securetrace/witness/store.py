"""Persist independent heartbeat timers, observations and checkpoint coverage.

Network proof retrieval runs outside SQLite write transactions. Verified event
hashes, coverage progress and checkpoint acceptance commit together only after
all required sequences and eligible heartbeat anchors pass. Refusals retain a
signed observation while leaving prior checkpoint/coverage progress unchanged.
"""

import hashlib
import json
import time

import httpx

from securetrace.checkpoint.note import cosignature_line, key_id, parse_note, verify_checkpoint
from securetrace.crypto import b64, canon, load_private, load_public, unb64
from securetrace.database import database
from securetrace.merkle.tree import EMPTY_ROOT, leaf_hash
from securetrace.merkle.verify import verify_consistency, verify_inclusion
from securetrace.records import append_record, initialize_records, signed_head
from securetrace.registry import read_registry
from securetrace.sources.messages import ZERO_HASH, verify_message
from securetrace.witness.evidence import EvidenceClient, EvidenceUnavailable


class Refusal(Exception):
    def __init__(self, code, details=None, status=422):
        super().__init__(code)
        self.code, self.details, self.status = code, details or {}, status


class Witness:
    def __init__(self, settings, clock=time.time, client=None):
        self.settings, self.clock, self.path = settings, clock, settings.database_path
        self.key, self.log_public = load_private(settings.key_path), load_public(settings.log_public_key_path)
        if self.key.public_key().public_bytes_raw() == self.log_public.public_bytes_raw():
            raise ValueError("Log and witness keys must differ")
        self.registry = read_registry(settings.source_registry_path, settings.initial_heartbeat_deadline_s)
        self.client = client or httpx.Client(base_url=settings.log_server_url, timeout=settings.request_timeout_s, trust_env=False)
        self.evidence = EvidenceClient(self.client, settings.evidence_retry_count, settings.evidence_retry_delay_s)
        with database(self.path) as db:
            old_columns = [row[1] for row in db.execute("PRAGMA table_info(cp_state)")]
            if old_columns and "progress_at" not in old_columns:
                raise ValueError("Phase 1 witness database: use --phase1 or a fresh Phase 2 lab directory; no reset performed")
            db.executescript("""
                CREATE TABLE IF NOT EXISTS meta(singleton INTEGER PRIMARY KEY, registered_at REAL NOT NULL, stall_open INTEGER NOT NULL);
                CREATE TABLE IF NOT EXISTS identity(name TEXT PRIMARY KEY, value TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS sources(src TEXT PRIMARY KEY, public_hash TEXT NOT NULL,
                    registered_at REAL NOT NULL, initial_deadline_s REAL NOT NULL,
                    counter INTEGER NOT NULL DEFAULT 0, last_seq INTEGER NOT NULL DEFAULT 0,
                    last_hash TEXT NOT NULL, rx_time REAL, open_gap INTEGER NOT NULL DEFAULT 0,
                    gap_start REAL, pending_since REAL);
                CREATE TABLE IF NOT EXISTS heartbeats(src TEXT, counter INTEGER, body BLOB NOT NULL,
                    rx_time REAL NOT NULL, PRIMARY KEY(src, counter));
                CREATE TABLE IF NOT EXISTS cp_state(origin TEXT PRIMARY KEY, size INTEGER NOT NULL,
                    root BLOB NOT NULL, note TEXT NOT NULL, timestamp INTEGER NOT NULL,
                    accepted_at REAL NOT NULL, progress_at REAL NOT NULL, revision INTEGER NOT NULL);
                CREATE TABLE IF NOT EXISTS coverage(src TEXT PRIMARY KEY, seq INTEGER NOT NULL, hash TEXT NOT NULL, hb_counter INTEGER NOT NULL);
                CREATE TABLE IF NOT EXISTS verified_events(src TEXT, seq INTEGER, hash TEXT NOT NULL,
                    event_bytes BLOB NOT NULL, proof BLOB NOT NULL, checkpoint_note TEXT NOT NULL, PRIMARY KEY(src, seq));
            """)
            initialize_records(db)
            db.execute("BEGIN IMMEDIATE")
            db.execute("INSERT OR IGNORE INTO meta VALUES (1, ?, 0)", (clock(),))
            identity = {"witness_name": settings.witness_name, "log_name": settings.log_name,
                        "witness_public_hash": hashlib.sha256(self.key.public_key().public_bytes_raw()).hexdigest(),
                        "log_public_hash": hashlib.sha256(self.log_public.public_bytes_raw()).hexdigest()}
            for name, value in identity.items():
                db.execute("INSERT OR IGNORE INTO identity VALUES (?, ?)", (name, value))
                if db.execute("SELECT value FROM identity WHERE name=?", (name,)).fetchone()[0] != value:
                    raise ValueError("Persisted witness/log identity changed; no implicit key rotation")
            persisted = {row[0] for row in db.execute("SELECT src FROM sources")}
            if persisted - set(self.registry):
                raise ValueError("Removing registered sources requires explicit operator review; persisted deadlines were not reset")
            for src, registration in self.registry.items():
                fingerprint = hashlib.sha256(registration.public.public_bytes_raw()).hexdigest()
                db.execute("INSERT OR IGNORE INTO sources(src, public_hash, registered_at, initial_deadline_s, last_hash) VALUES (?, ?, ?, ?, ?)",
                           (src, fingerprint, clock(), registration.initial_deadline_s, ZERO_HASH))
                if db.execute("SELECT public_hash FROM sources WHERE src=?", (src,)).fetchone()[0] != fingerprint:
                    raise ValueError("Registered source key changed without explicit rotation")
                db.execute("INSERT OR IGNORE INTO coverage VALUES (?, 0, ?, 0)", (src, ZERO_HASH))

    def close(self):
        self.client.close()

    def _record(self, db, reason, source=None, **details):
        state = db.execute("SELECT * FROM sources WHERE src=?", (source,)).fetchone() if source else None
        fields = {"witness": self.settings.witness_name, "source_id": source,
                  "last_hb_counter": state["counter"] if state else None,
                  "last_event_seq": state["last_seq"] if state else None,
                  "last_event_hash": state["last_hash"] if state else None,
                  "gap_start": state["gap_start"] if state else None,
                  "threshold_s": self.settings.heartbeat_timeout_s if source else self.settings.checkpoint_stall_s}
        classification = {"silent_source": "definite reporting gap", "source_resumed": "definite reporting gap",
                          "log_stalled": "definite reporting gap", "unlogged_events": "probable suppression",
                          "evidence_unavailable": "unknown cause", "inconsistent_checkpoint": "unknown cause"}[reason]
        return append_record(db, self.key, self.settings.witness_name, reason, self.clock(),
                             **{**fields, "classification": classification, **details})

    def heartbeat(self, message):
        try:
            src = message["source_id"]
            if verify_message(message, self.registry[src].public) != "heartbeat":
                raise ValueError("Expected heartbeat")
        except (KeyError, ValueError, TypeError) as exc:
            raise Refusal("invalid_heartbeat") from exc
        now, raw = self.clock(), canon(message)
        with database(self.path) as db:
            db.execute("BEGIN IMMEDIATE")
            state = db.execute("SELECT * FROM sources WHERE src=?", (src,)).fetchone()
            if message["hb_counter"] <= state["counter"]:
                old = db.execute("SELECT body FROM heartbeats WHERE src=? AND counter=?", (src, message["hb_counter"])).fetchone()
                raise Refusal("replayed_heartbeat", {"stored_hash": hashlib.sha256(old[0]).hexdigest() if old else None}, 409)
            if (message["last_event_seq"] < state["last_seq"]
                    or (message["last_event_seq"] == state["last_seq"] and message["last_event_hash"] != state["last_hash"])):
                raise Refusal("heartbeat_event_rollback", status=409)
            if state["open_gap"]:
                skipped = message["hb_counter"] - state["counter"] - 1
                self._record(db, "source_resumed", src, resumed_counter=message["hb_counter"],
                             skipped_count=skipped, counters_skipped=skipped > 0, only_time_elapsed=skipped == 0,
                             missed_from=state["counter"] + 1 if skipped else None,
                             missed_to=message["hb_counter"] - 1 if skipped else None,
                             resumed_at=now, silence_duration_s=now - state["gap_start"])
            verified = db.execute("SELECT seq FROM coverage WHERE src=?", (src,)).fetchone()[0]
            pending = state["pending_since"]
            if message["last_event_seq"] > verified and pending is None:
                pending = now
            db.execute("INSERT INTO heartbeats VALUES (?, ?, ?, ?)", (src, message["hb_counter"], raw, now))
            db.execute("UPDATE sources SET counter=?, last_seq=?, last_hash=?, rx_time=?, open_gap=0, gap_start=NULL, pending_since=? WHERE src=?",
                       (message["hb_counter"], message["last_event_seq"], message["last_event_hash"], now, pending, src))
        return {"ok": True}

    def tick(self):
        now = self.clock()
        with database(self.path) as db:
            db.execute("BEGIN IMMEDIATE")
            for state in db.execute("SELECT * FROM sources").fetchall():
                last = state["rx_time"] if state["rx_time"] is not None else state["registered_at"]
                threshold = self.settings.heartbeat_timeout_s if state["rx_time"] is not None else state["initial_deadline_s"]
                if not state["open_gap"] and now - last >= threshold:
                    db.execute("UPDATE sources SET open_gap=1, gap_start=? WHERE src=?", (last, state["src"]))
                    self._record(db, "silent_source", state["src"], threshold_s=threshold,
                                 never_received=state["rx_time"] is None, last_receive_time=state["rx_time"],
                                 deadline=last + threshold)
            meta = db.execute("SELECT * FROM meta").fetchone()
            cp = db.execute("SELECT * FROM cp_state WHERE origin=?", (self.settings.log_name,)).fetchone()
            pending = db.execute("SELECT src, pending_since FROM sources WHERE pending_since IS NOT NULL").fetchall()
            cp_since = cp["progress_at"] if cp else meta["registered_at"]
            stalled = [row for row in pending if now - max(cp_since, row["pending_since"]) >= self.settings.checkpoint_stall_s]
            if stalled and not meta["stall_open"]:
                self._record(db, "log_stalled", before_first_checkpoint=cp is None,
                             last_checkpoint_size=cp["size"] if cp else 0, last_checkpoint_progress_at=cp_since,
                             pending_sources=[r["src"] for r in stalled],
                             gap_start=min(max(cp_since, row["pending_since"]) for row in stalled))
                db.execute("UPDATE meta SET stall_open=1")

    def records(self, start=0):
        if type(start) is not int or start < 0:
            raise ValueError("Invalid record sequence")
        with database(self.path) as db:
            db.execute("BEGIN")
            values = [json.loads(r[0]) for r in db.execute("SELECT envelope FROM records WHERE seq>=? ORDER BY seq", (start,))]
            return {"records": values, "head": signed_head(db, self.key, self.settings.witness_name, self.clock())}

    def state(self):
        with database(self.path) as db:
            return {"sources": [dict(r) for r in db.execute("SELECT * FROM sources ORDER BY src")],
                    "coverage": [dict(r) for r in db.execute("SELECT * FROM coverage ORDER BY src")],
                    "checkpoint": dict(db.execute("SELECT size, accepted_at, progress_at FROM cp_state").fetchone() or {}),
                    "record_count": db.execute("SELECT count(*) FROM records").fetchone()[0]}

    def latest_checkpoint(self):
        with database(self.path) as db:
            row = db.execute("SELECT note FROM cp_state WHERE origin=?", (self.settings.log_name,)).fetchone()
            return row[0] if row else None

    def _refuse(self, reason, source=None, **details):
        with database(self.path) as db:
            db.execute("BEGIN IMMEDIATE")
            record = self._record(db, reason, source, **details)
        raise Refusal(reason, {"record_seq": record["body"]["rec_seq"]}, 409 if reason == "inconsistent_checkpoint" else 422)

    def add_checkpoint(self, note, encoded_proof):
        try:
            cp = verify_checkpoint(note, self.settings.log_name, self.log_public)
            if not isinstance(encoded_proof, list) or len(encoded_proof) > 64:
                raise ValueError("Malformed consistency proof")
            proof = [unb64(p) for p in encoded_proof]
            if any(len(p) != 32 for p in proof):
                raise ValueError("Malformed digest")
        except (ValueError, TypeError) as exc:
            raise Refusal("invalid_checkpoint_or_proof") from exc
        cutoff = self.clock() - self.settings.grace_period_s
        with database(self.path) as db:
            db.execute("BEGIN")
            old = db.execute("SELECT * FROM cp_state WHERE origin=?", (cp.origin,)).fetchone()
            old = dict(old) if old else None
            progress = {r["src"]: dict(r) for r in db.execute("SELECT * FROM coverage")}
            eligible = [dict(r) for r in db.execute("SELECT * FROM heartbeats WHERE rx_time<=? ORDER BY src, counter", (cutoff,))]
            hashes = {(r["src"], r["seq"]): r["hash"] for r in db.execute("SELECT src, seq, hash FROM verified_events")}
        first, first_root = (old["size"], old["root"]) if old else (0, EMPTY_ROOT)
        if not verify_consistency(first, cp.size, first_root, cp.root, proof):
            self._refuse("inconsistent_checkpoint", checkpoint_note=note, previous_note=old["note"] if old else None,
                         consistency_proof=encoded_proof, checkpoint_size=cp.size)
        staged = []
        for receipt in eligible:
            src = receipt["src"]
            if receipt["counter"] <= progress[src]["hb_counter"]:
                continue
            hb = json.loads(receipt["body"])
            evidence_context = {"checkpoint_size": cp.size, "checkpoint_note": note,
                                "heartbeat": hb, "heartbeat_received_at": receipt["rx_time"]}
            previous = progress[src]["hash"]
            for seq in range(progress[src]["seq"] + 1, hb["last_event_seq"] + 1):
                try:
                    lookup = self.evidence.lookup(src, seq, cp.size)
                    if not lookup["found"]:
                        self._refuse("unlogged_events", src, sequence=seq, failure="valid_absence_response",
                                     response=lookup, **evidence_context)
                    response = self.evidence.inclusion(lookup["index"], cp.size)
                except EvidenceUnavailable as exc:
                    self._refuse("evidence_unavailable", src, sequence=seq, unavailable=exc.details, **evidence_context)
                raw = unb64(response["event_bytes"])
                failure = None
                try:
                    if leaf_hash(raw) != unb64(response["leaf_hash"]):
                        raise ValueError("leaf_hash_mismatch")
                    if not verify_inclusion(leaf_hash(raw), response["index"], cp.size,
                                            [unb64(p) for p in response["path"]], cp.root):
                        raise ValueError("invalid_inclusion_proof")
                    event = json.loads(raw)
                    if verify_message(event, self.registry[src].public) != "event":
                        raise ValueError("not_an_event")
                    if event["source_id"] != src or event["event_seq"] != seq:
                        raise ValueError("source_or_sequence_mismatch")
                    if event["prev_event_hash"] != previous:
                        raise ValueError("previous_event_hash_mismatch")
                except (ValueError, TypeError, KeyError, UnicodeError) as exc:
                    failure = str(exc)
                if failure:
                    self._refuse("unlogged_events", src, sequence=seq, failure=failure, response=response, **evidence_context)
                previous = event["event_hash"]
                hashes[(src, seq)] = previous
                staged.append((src, seq, previous, raw, canon(response), note))
                progress[src]["seq"], progress[src]["hash"] = seq, previous
            anchor = ZERO_HASH if hb["last_event_seq"] == 0 else hashes.get((src, hb["last_event_seq"]))
            if anchor != hb["last_event_hash"]:
                self._refuse("unlogged_events", src, sequence=hb["last_event_seq"], failure="heartbeat_hash_anchor_mismatch", **evidence_context)
            progress[src]["hb_counter"] = receipt["counter"]

        # No network work takes place while this transaction is open. All source
        # progress and the checkpoint are accepted together, or not at all.
        with database(self.path) as db:
            db.execute("BEGIN IMMEDIATE")
            current = db.execute("SELECT * FROM cp_state WHERE origin=?", (cp.origin,)).fetchone()
            if (dict(current) if current else None) != old:
                raise Refusal("checkpoint_state_changed_retry", status=409)
            timestamp = max(int(self.clock()), old["timestamp"] if old else 0)
            signature = cosignature_line(cp.text, self.settings.witness_name, self.key, timestamp)
            _, signatures = parse_note(note)
            own_id = key_id(self.settings.witness_name, self.key.public_key(), 4)
            retained = "".join(f"— {name} {b64(identifier + value)}\n" for name, identifier, value in signatures
                               if (name, identifier) != (self.settings.witness_name, own_id))
            combined = cp.text + "\n" + retained + signature
            now = self.clock()
            progress_at = now if old is None or cp.size > old["size"] else old["progress_at"]
            db.executemany("INSERT INTO verified_events VALUES (?, ?, ?, ?, ?, ?)", staged)
            for src, p in progress.items():
                db.execute("UPDATE coverage SET seq=?, hash=?, hb_counter=? WHERE src=?", (p["seq"], p["hash"], p["hb_counter"], src))
                db.execute("UPDATE sources SET pending_since=NULL WHERE src=? AND last_seq<=?", (src, p["seq"]))
            if cp.size > first or not db.execute("SELECT 1 FROM sources WHERE pending_since IS NOT NULL").fetchone():
                db.execute("UPDATE meta SET stall_open=0")
            db.execute("INSERT OR REPLACE INTO cp_state VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                       (cp.origin, cp.size, cp.root, combined, timestamp, now, progress_at, old["revision"] + 1 if old else 1))
        return {"note": combined, "cosignature": signature, "coverage_checked": True,
                "coverage": progress, "heartbeat_cutoff": cutoff}
