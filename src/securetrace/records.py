"""Sign hash-chained observations and verify them against a retained signed head.

Sequence numbers expose middle deletions; a previously retained head also
exposes truncation. A chain alone cannot expose removal of its last record.
Hashes cover canonical bodies; signatures authenticate each body and its link.
"""

import hashlib

from cryptography.exceptions import InvalidSignature

from securetrace.crypto import b64, canon, unb64


ZERO = "0" * 64


def initialize_records(db):
    db.execute("CREATE TABLE IF NOT EXISTS records(seq INTEGER PRIMARY KEY, hash TEXT NOT NULL, envelope BLOB NOT NULL)")


def append_record(db, private, authority, reason, detected_at, **fields):
    last = db.execute("SELECT seq, hash FROM records ORDER BY seq DESC LIMIT 1").fetchone()
    body = {"authority": authority, "rec_seq": last["seq"] + 1 if last else 1,
            "prev_hash": last["hash"] if last else ZERO,
            "reason": reason, "detected_at": detected_at, **fields}
    digest = hashlib.sha256(canon(body)).hexdigest()
    envelope = {"body": body, "record_hash": digest, "signature": b64(private.sign(canon(body)))}
    db.execute("INSERT INTO records VALUES (?, ?, ?)", (body["rec_seq"], digest, canon(envelope)))
    return envelope


def signed_head(db, private, authority, now):
    last = db.execute("SELECT seq, hash FROM records ORDER BY seq DESC LIMIT 1").fetchone()
    body = {"kind": "record_chain_head", "authority": authority,
            "last_seq": last["seq"] if last else 0, "last_hash": last["hash"] if last else ZERO,
            "signed_at": now}
    return {"body": body, "signature": b64(private.sign(canon(body)))}


def verify_record_chain(records, public, authority, expected_head):
    """Require a complete chain from genesis to the caller's retained head."""
    try:
        head = expected_head["body"]
        public.verify(unb64(expected_head["signature"]), canon(head))
        if head["kind"] != "record_chain_head" or head["authority"] != authority:
            raise ValueError("Wrong record-chain head")
        previous, sequence = ZERO, 0
        for envelope in records:
            body = envelope["body"]
            sequence += 1
            if (body["authority"] != authority or type(body["rec_seq"]) is not int
                    or body["rec_seq"] != sequence or body["prev_hash"] != previous):
                raise ValueError("Broken record sequence or link")
            digest = hashlib.sha256(canon(body)).hexdigest()
            if envelope["record_hash"] != digest:
                raise ValueError("Record body hash mismatch")
            public.verify(unb64(envelope["signature"]), canon(body))
            previous = digest
        if sequence != head["last_seq"] or previous != head["last_hash"]:
            raise ValueError("Chain does not reach the retained head (possible truncation)")
    except (KeyError, TypeError, InvalidSignature) as exc:
        raise ValueError("Invalid record chain or signature") from exc
    return {"verified": True, "last_seq": sequence, "last_hash": previous}
