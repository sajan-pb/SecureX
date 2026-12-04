"""Reverify saved Phase 1 artifacts against caller-pinned public keys.

Checks signatures, counters, chains, checkpoint consistency and every saved
inclusion path. It makes no coverage or content-truth claim. Bundled keys alone
are not a trust anchor: callers must supply known public-key paths explicitly.
"""

import json
from pathlib import Path

from securetrace.checkpoint.note import verify_checkpoint, verify_cosignature
from securetrace.crypto import load_public, unb64
from securetrace.merkle.tree import EMPTY_ROOT, leaf_hash
from securetrace.merkle.verify import verify_consistency, verify_inclusion
from securetrace.sources.messages import ZERO_HASH, verify_message


def verify_bundle(directory: Path, log_key: Path, witness_key: Path, source_key: Path,
                  log_name="securetrace.example/log", witness_name="securetrace.example/witness",
                  source_id="login-quiet"):
    log, witness, source = (load_public(path) for path in (log_key, witness_key, source_key))
    directory = Path(directory)
    checkpoints = json.loads((directory / "checkpoints.json").read_text(encoding="utf-8"))
    if not checkpoints:
        raise ValueError("No checkpoints")
    old_size, old_root = 0, EMPTY_ROOT
    checkpoint_count = 0
    for record in checkpoints:
        cp = verify_checkpoint(record["note"], log_name, log)
        timestamp = verify_cosignature(record["note"], witness_name, witness)
        if (record["size"] != cp.size or unb64(record["root"]) != cp.root
                or record["cosignature_timestamp"] != timestamp or record["consistency_from"] != old_size
                or not verify_consistency(old_size, cp.size, old_root, cp.root, [unb64(p) for p in record["proof"]])):
            raise ValueError("Checkpoint metadata or consistency mismatch")
        old_size, old_root = cp.size, cp.root
        checkpoint_count += 1
    raw_messages = (directory / "messages.jsonl").read_bytes().splitlines()
    messages = [json.loads(line) for line in raw_messages]
    proofs = json.loads((directory / "inclusion-proofs.json").read_text(encoding="utf-8"))
    if len(messages) != old_size or len(proofs) != len(messages):
        raise ValueError("Entry/proof count mismatch")
    event_seq, hb_counter, previous_hash = 0, 0, ZERO_HASH
    for index, (raw, message, proof) in enumerate(zip(raw_messages, messages, proofs)):
        if (message["source_id"] != source_id or proof["index"] != index or proof["size"] != old_size
                or not verify_inclusion(leaf_hash(raw), index, old_size,
                                        [unb64(p) for p in proof["path"]], old_root)):
            raise ValueError("Entry/proof binding mismatch")
        kind = verify_message(message, source)
        if kind == "event":
            event_seq += 1
            if message["event_seq"] != event_seq or message["prev_event_hash"] != previous_hash:
                raise ValueError("Source sequence/hash chain mismatch")
            previous_hash = message["event_hash"]
        else:
            hb_counter += 1
            if (message["hb_counter"] != hb_counter or message["last_event_seq"] != event_seq
                    or message["last_event_hash"] != previous_hash):
                raise ValueError("Heartbeat counter/anchor mismatch")
    return {"verified": True, "checkpoints": checkpoint_count, "entries": len(messages),
            "events": event_seq, "heartbeats": hb_counter, "scope": "consistency and signed saved entries; no coverage claim"}
