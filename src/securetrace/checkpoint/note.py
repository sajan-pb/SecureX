"""Sign and verify C2SP notes and the three-line SHA-256 checkpoint profile.

Trusted names AND key IDs must match. Unknown signatures are ignored; a bad
signature matching a trusted key rejects the note. Duplicate signature IDs,
noncanonical base64 and control characters are rejected. Extensions are not
supported by this project's checkpoint profile and are explicitly rejected.
"""

from dataclasses import dataclass
import hashlib
import re
import time

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from securetrace.crypto import b64, unb64
from securetrace.merkle.tree import EMPTY_ROOT


def valid_name(name: str) -> None:
    if (not isinstance(name, str) or not name or len(name.encode()) > 255
            or any(c.isspace() or c == "+" or ord(c) < 32 for c in name)):
        raise ValueError("Invalid note key name or log origin")


def valid_text(text: str) -> None:
    if not isinstance(text, str) or not text.endswith("\n") or any(ord(c) < 32 and c != "\n" for c in text):
        raise ValueError("Note text must end in LF and contain no other ASCII controls")
    text.encode("utf-8")


def key_id(name: str, public, signature_type: int = 1) -> bytes:
    valid_name(name)
    if signature_type not in (1, 4):
        raise ValueError("Unsupported signature type")
    raw = public.public_bytes(Encoding.Raw, PublicFormat.Raw)
    return hashlib.sha256(name.encode() + b"\n" + bytes([signature_type]) + raw).digest()[:4]


def parse_vkey(value: str):
    try:
        name, identifier, encoded = value.split("+")
        blob = unb64(encoded)
        if not re.fullmatch(r"[0-9a-f]{8}", identifier) or len(blob) != 33:
            raise ValueError("Invalid verifier key")
        public = Ed25519PublicKey.from_public_bytes(blob[1:])
        if key_id(name, public, blob[0]).hex() != identifier:
            raise ValueError("Verifier key ID mismatch")
    except (ValueError, IndexError) as exc:
        raise ValueError("Invalid verifier key") from exc
    return name, public, blob[0]


def parse_note(note: str):
    if not isinstance(note, str) or len(note.encode()) > 262144:
        raise ValueError("Note too large or invalid")
    valid_text(note)
    body, separator, signatures = note.rpartition("\n\n")
    if not separator:
        raise ValueError("Missing note signature separator")
    text = body + "\n"
    lines = signatures[:-1].split("\n")
    if not 1 <= len(lines) <= 64:
        raise ValueError("Invalid signature count")
    parsed, seen = [], set()
    for line in lines:
        parts = line.split(" ")
        if len(parts) != 3 or parts[0] != "—":
            raise ValueError("Malformed signature line")
        _, name, encoded = parts
        valid_name(name)
        blob = unb64(encoded)
        if len(blob) < 5 or (name, blob[:4]) in seen:
            raise ValueError("Malformed or duplicate signature")
        seen.add((name, blob[:4]))
        parsed.append((name, blob[:4], blob[4:]))
    return text, parsed


def signature_line(name, public, signature, signature_type=1):
    return f"— {name} {b64(key_id(name, public, signature_type) + signature)}\n"


def sign_note(text, name, private):
    valid_text(text)
    return text + "\n" + signature_line(name, private.public_key(), private.sign(text.encode()))


def _trusted_signature(note, name, public, signature_type):
    text, signatures = parse_note(note)
    identifier = key_id(name, public, signature_type)
    found = [signature for signer, key, signature in signatures if signer == name and key == identifier]
    if not found:
        raise ValueError("No signature from the required trusted key")
    return text, found[0]


def verify_note(note, name, public) -> str:
    text, signature = _trusted_signature(note, name, public, 1)
    try:
        public.verify(signature, text.encode())
    except InvalidSignature as exc:
        raise ValueError("Invalid log/note signature") from exc
    return text


@dataclass(frozen=True)
class Checkpoint:
    origin: str
    size: int
    root: bytes
    text: str


def checkpoint_text(origin, size, root) -> str:
    valid_name(origin)
    if type(size) is not int or not 0 <= size < 2**64 or not isinstance(root, bytes) or len(root) != 32:
        raise ValueError("Invalid checkpoint size or root")
    if size == 0 and root != EMPTY_ROOT:
        raise ValueError("Empty checkpoint root must be SHA-256(empty)")
    return f"{origin}\n{size}\n{b64(root)}\n"


def parse_checkpoint(text) -> Checkpoint:
    valid_text(text)
    lines = text[:-1].split("\n")
    if len(lines) != 3 or not re.fullmatch(r"0|[1-9][0-9]{0,19}", lines[1]):
        raise ValueError("Expected the three-line checkpoint profile")
    origin, number, encoded = lines
    root, size = unb64(encoded), int(number)
    if checkpoint_text(origin, size, root) != text:
        raise ValueError("Noncanonical checkpoint")
    return Checkpoint(origin, size, root, text)


def verify_checkpoint(note, log_name, log_public) -> Checkpoint:
    cp = parse_checkpoint(verify_note(note, log_name, log_public))
    if cp.origin != log_name:
        raise ValueError("Checkpoint origin differs from the pinned log origin")
    return cp


def cosign_message(text, timestamp):
    parse_checkpoint(text)
    if type(timestamp) is not int or not 0 <= timestamp < 2**63:
        raise ValueError("Timestamp outside supported nonnegative signed-64-bit range")
    return f"cosignature/v1\ntime {timestamp}\n{text}".encode()


def cosignature_line(text, name, private, timestamp=None):
    timestamp = int(time.time()) if timestamp is None else timestamp
    message = cosign_message(text, timestamp)
    signature = timestamp.to_bytes(8, "big") + private.sign(message)
    return signature_line(name, private.public_key(), signature, 4)


def cosignature_timestamp(signature: bytes) -> int:
    if len(signature) != 72:
        raise ValueError("Expected timestamp plus Ed25519 signature")
    timestamp = int.from_bytes(signature[:8], "big")
    if timestamp >= 2**63:
        raise ValueError("Timestamp outside supported range")
    return timestamp


def verify_cosignature(note, witness_name, witness_public) -> int:
    text, signature = _trusted_signature(note, witness_name, witness_public, 4)
    timestamp = cosignature_timestamp(signature)
    try:
        witness_public.verify(signature[8:], cosign_message(text, timestamp))
    except InvalidSignature as exc:
        raise ValueError("Invalid witness cosignature") from exc
    return timestamp
