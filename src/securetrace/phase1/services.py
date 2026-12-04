"""Minimal persistent log and consistency-only witness for the Phase 1 checkpoint.

Log ingestion verifies signatures and appends in arrival order. The witness
persists direct heartbeat receipts and cosigns consistent signed checkpoints.
No sequence-gap, replay, silence, stall or source-coverage decisions exist here.
"""

import time

from fastapi import FastAPI, HTTPException
from fastapi.responses import PlainTextResponse

from securetrace.checkpoint.note import checkpoint_text, cosignature_line, key_id, parse_note, sign_note, verify_checkpoint
from securetrace.crypto import b64, canon, load_private, load_public, unb64
from securetrace.database import database
from securetrace.merkle.tree import EMPTY_ROOT, MerkleLog
from securetrace.merkle.verify import verify_consistency
from securetrace.sources.messages import load_registry, verify_message


def checked_message(message, registry):
    try:
        return verify_message(message, registry[message["source_id"]])
    except (KeyError, TypeError, ValueError) as exc:
        raise HTTPException(422, "invalid_source_message") from exc


def create_log_app(settings):
    key, registry = load_private(settings.key_path), load_registry(settings.source_registry_path)
    with database(settings.database_path) as db:
        db.executescript("""
            CREATE TABLE IF NOT EXISTS entries(idx INTEGER PRIMARY KEY, body BLOB NOT NULL);
            CREATE TABLE IF NOT EXISTS checkpoints(size INTEGER PRIMARY KEY, root BLOB NOT NULL, note TEXT NOT NULL);
        """)
    app = FastAPI(title="SecureTrace Phase 1 minimal log")

    def tree(db):
        return MerkleLog(row[0] for row in db.execute("SELECT body FROM entries ORDER BY idx"))

    @app.get("/health")
    def health():
        return {"phase": 1, "role": "log", "coverage_checks": False}

    @app.post("/ingest")
    def ingest(message: dict):
        checked_message(message, registry)
        with database(settings.database_path) as db:
            db.execute("BEGIN IMMEDIATE")
            index = db.execute("SELECT count(*) FROM entries").fetchone()[0]
            db.execute("INSERT INTO entries VALUES (?, ?)", (index, canon(message)))
        return {"index": index}

    @app.get("/checkpoint", response_class=PlainTextResponse)
    def checkpoint():
        with database(settings.database_path) as db:
            db.execute("BEGIN IMMEDIATE")
            log = tree(db)
            note = sign_note(checkpoint_text(settings.log_name, len(log), log.root()), settings.log_name, key)
            db.execute("INSERT OR IGNORE INTO checkpoints VALUES (?, ?, ?)", (len(log), log.root(), note))
        return note

    @app.get("/proof/consistency")
    def consistency(first: int, second: int):
        with database(settings.database_path) as db:
            try:
                proof = tree(db).consistency_proof(first, second)
            except ValueError as exc:
                raise HTTPException(422, "invalid_tree_sizes") from exc
        return {"proof": [b64(node) for node in proof]}

    return app


def create_witness_app(settings):
    key, log_public = load_private(settings.key_path), load_public(settings.log_public_key_path)
    registry = load_registry(settings.source_registry_path)
    if key.public_key().public_bytes_raw() == log_public.public_bytes_raw():
        raise ValueError("Witness and log must have separate keys")
    with database(settings.database_path) as db:
        db.executescript("""
            CREATE TABLE IF NOT EXISTS cp_state(origin TEXT PRIMARY KEY, size INTEGER NOT NULL,
                root BLOB NOT NULL, note TEXT NOT NULL, timestamp INTEGER NOT NULL);
            CREATE TABLE IF NOT EXISTS heartbeat_receipts(id INTEGER PRIMARY KEY, body BLOB NOT NULL, rx_time REAL NOT NULL);
        """)
    app = FastAPI(title="SecureTrace Phase 1 consistency-only witness")

    @app.get("/health")
    def health():
        return {"phase": 1, "role": "witness", "coverage_checks": False}

    @app.post("/heartbeat")
    def heartbeat(message: dict):
        if checked_message(message, registry) != "heartbeat":
            raise HTTPException(422, "expected_heartbeat")
        with database(settings.database_path) as db:
            db.execute("INSERT INTO heartbeat_receipts(body, rx_time) VALUES (?, ?)", (canon(message), time.time()))
        return {"ok": True, "coverage_checked": False}

    @app.get("/checkpoint", response_class=PlainTextResponse)
    def checkpoint():
        with database(settings.database_path) as db:
            row = db.execute("SELECT note FROM cp_state WHERE origin=?", (settings.log_name,)).fetchone()
        if row is None:
            raise HTTPException(404, "no_cosigned_checkpoint")
        return row["note"]

    @app.post("/add-checkpoint")
    def add_checkpoint(request: dict):
        try:
            cp = verify_checkpoint(request["note"], settings.log_name, log_public)
            nodes = request["consistency_proof"]
            if not isinstance(nodes, list) or len(nodes) > 64:
                raise ValueError("Invalid proof")
            proof = [unb64(node) for node in nodes]
        except (ValueError, KeyError, TypeError) as exc:
            raise HTTPException(422, "invalid_checkpoint_or_proof") from exc
        with database(settings.database_path) as db:
            db.execute("BEGIN IMMEDIATE")
            old = db.execute("SELECT * FROM cp_state WHERE origin=?", (cp.origin,)).fetchone()
            first, root = (old["size"], old["root"]) if old else (0, EMPTY_ROOT)
            if not verify_consistency(first, cp.size, root, cp.root, proof):
                raise HTTPException(409, "inconsistent_checkpoint")
            timestamp = max(int(time.time()), old["timestamp"] if old else 0)
            signature = cosignature_line(cp.text, settings.witness_name, key, timestamp)
            # A caller may resubmit an already cosigned note. Replace this
            # witness's signature rather than creating a duplicate name/key ID.
            _, signatures = parse_note(request["note"])
            own_id = key_id(settings.witness_name, key.public_key(), 4)
            retained = "".join(f"— {name} {b64(identifier + value)}\n"
                               for name, identifier, value in signatures
                               if (name, identifier) != (settings.witness_name, own_id))
            note = cp.text + "\n" + retained + signature
            db.execute("INSERT OR REPLACE INTO cp_state VALUES (?, ?, ?, ?, ?)",
                       (cp.origin, cp.size, cp.root, note, timestamp))
        return {"cosignature": signature, "note": note, "coverage_checked": False}

    return app
