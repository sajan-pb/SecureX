"""Validate source messages against pinned registry keys and exact signed fields.

Event hashes are recomputed from the signed body, not trusted from the wire.
These checks establish signature integrity, not truth or sequence continuity.
"""

from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re

from cryptography.exceptions import InvalidSignature

from securetrace.crypto import canon, load_public, unb64


ZERO_HASH = "0" * 64
EVENT_FIELDS = {"source_id", "event_seq", "prev_event_hash", "event_time", "event", "event_hash", "signature"}
HEARTBEAT_FIELDS = {"source_id", "hb_counter", "last_event_seq", "last_event_hash", "sent_time", "signature"}


def utc_now():
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def validate_time(value):
    if not isinstance(value, str) or datetime.fromisoformat(value.replace("Z", "+00:00")).tzinfo is None:
        raise ValueError("Expected a timezone-aware timestamp")


def valid_hash(value):
    return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value) is not None


def load_registry(path: Path):
    path = Path(path)
    document = json.loads(path.read_text(encoding="utf-8"))
    if document.get("schema_version") != 1 or not isinstance(document.get("sources"), dict):
        raise ValueError("Invalid source registry")
    return {name: load_public(path.parent / registration["public_key_path"])
            for name, registration in document["sources"].items()}


def verify_message(message, public):
    if not isinstance(message, dict) or not isinstance(message.get("source_id"), str) or not message["source_id"]:
        raise ValueError("Invalid source message")
    fields = set(message)
    if fields == EVENT_FIELDS:
        if type(message["event_seq"]) is not int or message["event_seq"] <= 0:
            raise ValueError("Invalid event sequence")
        if not valid_hash(message["prev_event_hash"]) or not isinstance(message["event"], dict):
            raise ValueError("Invalid event payload or previous hash")
        validate_time(message["event_time"])
        body = {k: v for k, v in message.items() if k not in {"event_hash", "signature"}}
        if message["event_hash"] != hashlib.sha256(canon(body)).hexdigest():
            raise ValueError("Event hash mismatch")
        kind = "event"
    elif fields == HEARTBEAT_FIELDS:
        if (type(message["hb_counter"]) is not int or message["hb_counter"] <= 0
                or type(message["last_event_seq"]) is not int or message["last_event_seq"] < 0
                or not valid_hash(message["last_event_hash"])):
            raise ValueError("Invalid heartbeat counter or event anchor")
        if message["last_event_seq"] == 0 and message["last_event_hash"] != ZERO_HASH:
            raise ValueError("Invalid empty event-stream anchor")
        validate_time(message["sent_time"])
        body = {k: v for k, v in message.items() if k != "signature"}
        kind = "heartbeat"
    else:
        raise ValueError("Unexpected message fields")
    try:
        public.verify(unb64(message["signature"]), canon(body))
    except InvalidSignature as exc:
        raise ValueError("Source signature verification failed") from exc
    return kind
