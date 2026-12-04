"""Validate round trips, published examples and malformed/tampered note rejection.

The external cosignature examples test serialization and timestamp extraction,
not full independent cryptographic interoperability. See docs/C2SP_REFERENCE.md.
"""

import json
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from securetrace.checkpoint.note import (
    checkpoint_text, cosign_message, cosignature_line, cosignature_timestamp,
    key_id, parse_checkpoint, parse_note, parse_vkey, sign_note,
    verify_checkpoint, verify_cosignature, verify_note,
)
from securetrace.crypto import b64, unb64
from securetrace.merkle.tree import EMPTY_ROOT, MerkleLog


VECTORS = json.loads((Path(__file__).parent / "vectors/c2sp.json").read_text(encoding="utf-8"))


def test_published_c2sp_signed_note_example():
    vector = VECTORS["signed_note"]
    name, public, signature_type = parse_vkey(vector["vkey"])
    assert signature_type == 1
    assert verify_note(vector["note"], name, public) == "This is an example message.\n"


def test_published_vector_loads_under_legacy_default_encoding(monkeypatch):
    """Keep the external note valid when the OS default is not UTF-8."""
    import runpy

    original_read = Path.read_text

    def legacy_read(path, *args, **kwargs):
        if path.name == "c2sp.json" and not args and kwargs.get("encoding") is None:
            kwargs["encoding"] = "cp1252"
        return original_read(path, *args, **kwargs)

    monkeypatch.setattr(Path, "read_text", legacy_read)
    namespace = runpy.run_path(str(Path(__file__)))
    namespace["test_published_c2sp_signed_note_example"]()


def test_published_cosignature_message_serialization():
    vector = VECTORS["cosignature_serialization"]
    assert cosign_message(vector["text"], vector["timestamp"]) == vector["message"].encode()


def test_reference_implementation_timestamp_vector():
    vector = VECTORS["cosignature_timestamp"]
    assert cosignature_timestamp(unb64(vector["signature_with_key_id"])[4:]) == vector["timestamp"]


@pytest.mark.parametrize("size", [0, 1, 3, 64])
def test_sign_and_cosign_round_trip(size):
    log, witness = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    root = MerkleLog([str(n).encode() for n in range(size)]).root()
    text = checkpoint_text("lab/log", size, root)
    note = sign_note(text, "lab/log", log)
    note += cosignature_line(text, "lab/witness", witness, 1679315147)
    assert verify_checkpoint(note, "lab/log", log.public_key()).root == root
    assert verify_cosignature(note, "lab/witness", witness.public_key()) == 1679315147
    with pytest.raises(ValueError):
        verify_checkpoint(note, "other/log", log.public_key())
    with pytest.raises(ValueError):
        verify_cosignature(note, "lab/witness", log.public_key())


def test_tampered_text_signature_timestamp_and_key_id_fail():
    log, witness = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    text = checkpoint_text("lab/log", 1, MerkleLog([b"a"]).root())
    note = sign_note(text, "lab/log", log)
    cosigned = note + cosignature_line(text, "lab/witness", witness, 7)
    with pytest.raises(ValueError):
        verify_checkpoint(cosigned.replace("\n1\n", "\n2\n"), "lab/log", log.public_key())
    for at in (0, 4, 11, 12, 75):
        prefix, encoded = cosigned.rsplit(" ", 1)
        blob = bytearray(unb64(encoded.rstrip("\n")))
        blob[at] ^= 1
        with pytest.raises(ValueError):
            verify_cosignature(prefix + " " + b64(bytes(blob)) + "\n", "lab/witness", witness.public_key())
    prefix, encoded = note.rsplit(" ", 1)
    blob = unb64(encoded.rstrip("\n"))
    with pytest.raises(ValueError):
        verify_note(prefix + " " + b64(blob[:-1] + bytes([blob[-1] ^ 1])) + "\n", "lab/log", log.public_key())


def test_unknown_signatures_are_ignored_and_duplicates_rejected():
    log, other = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    text = checkpoint_text("lab/log", 0, EMPTY_ROOT)
    note = sign_note(text, "lab/log", log)
    # Sixteen signatures must be supported by signed-note implementations.
    many = note + "".join(sign_note(text, f"unknown/{n}", other).split("\n\n")[1] for n in range(15))
    assert verify_checkpoint(many, "lab/log", log.public_key()).size == 0
    duplicate = note + note.split("\n\n")[1]
    with pytest.raises(ValueError):
        parse_note(duplicate)


@pytest.mark.parametrize("name", ["", "bad name", "bad+name", "bad\tname", "bad\x00name", "x" * 256])
def test_invalid_names(name):
    with pytest.raises(ValueError):
        key_id(name, Ed25519PrivateKey.generate().public_key())


@pytest.mark.parametrize("text", ["log\n-1\nAA==\n", "log\n01\nAA==\n", "log\n1\nAA==\n",
                                 "log\n1\nAA==\r\n", "log\n1\nAA==", "log\n0\n" + b64(b"x" * 32) + "\n"])
def test_malformed_checkpoints(text):
    with pytest.raises(ValueError):
        parse_checkpoint(text)


@pytest.mark.parametrize("encoded", ["YQ", "YR==", "YQ==\n", " YQ==", "YQ===", "!!!!"])
def test_noncanonical_base64(encoded):
    with pytest.raises(ValueError):
        unb64(encoded)


@pytest.mark.parametrize("timestamp", [-1, True, 2**63, 1.5])
def test_invalid_cosignature_times(timestamp):
    with pytest.raises(ValueError):
        cosignature_line(checkpoint_text("log", 0, EMPTY_ROOT), "wit", Ed25519PrivateKey.generate(), timestamp)


if __name__ == "__main__":
    import argparse
    import hashlib
    from securetrace.fixtures.generator import json_bytes
    from securetrace.storage import write_new
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--result", type=Path, required=True)
    args = parser.parse_args()
    checks = []
    for name, function in (("C2SP signed-note worked example", test_published_c2sp_signed_note_example),
                           ("C2SP cosignature signed-message serialization", test_published_cosignature_message_serialization),
                           ("transparency-dev timestamp vector", test_reference_implementation_timestamp_vector)):
        function()
        checks.append({"check": name, "passed": True})
    for size in (0, 1, 3, 64):
        test_sign_and_cosign_round_trip(size)
        checks.append({"check": "local sign/verify/cosign/verify", "tree_size": size, "passed": True})
    result = {"experiment": "phase1_checkpoint_encoding_validation", "seed": None, "run_count": 1,
              "config": {"keys": "fresh random Ed25519 for each local round trip",
                         "vector_sha256": hashlib.sha256((Path(__file__).parent / "vectors/c2sp.json").read_bytes()).hexdigest()},
              "checks": checks, "references": VECTORS,
              "not_measured": ["execution against independent Go implementation", "full external cosignature signature vector"]}
    write_new(args.result, json_bytes(result))
    print({"passed": True, "result": str(args.result), "checks": len(checks)})
