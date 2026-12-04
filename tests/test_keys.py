"""Verify real key separation, registry portability and overwrite protection."""

import json

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat, load_pem_private_key, load_pem_public_key

from securetrace.keys import DEFAULT_SOURCES, generate_keys, generate_witness_key


def test_distinct_private_keys_match_public_registry(tmp_path):
    registry_path = generate_keys(tmp_path, initial_heartbeat_deadline_s=6)
    registry = json.loads(registry_path.read_text())
    assert set(registry["sources"]) == set(DEFAULT_SOURCES)
    public_bytes = []
    for private in tmp_path.rglob("private.pem"):
        key = load_pem_private_key(private.read_bytes(), password=None)
        assert isinstance(key, Ed25519PrivateKey)
        public_bytes.append(key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw))
    assert len(public_bytes) == len(DEFAULT_SOURCES) + 3
    assert len(set(public_bytes)) == len(public_bytes)
    for source, registration in registry["sources"].items():
        key = load_pem_private_key((tmp_path / "sources" / source / "keys/private.pem").read_bytes(), None)
        public = load_pem_public_key((registry_path.parent / registration["public_key_path"]).read_bytes())
        public.verify(key.sign(b"phase-0-key-pair-check"), b"phase-0-key-pair-check")
        assert registration["initial_heartbeat_deadline_s"] == 6
    assert b"PRIVATE" not in registry_path.read_bytes()
    assert not list((tmp_path / "public_keys").rglob("private.pem"))


def test_second_invocation_does_not_overwrite_any_key(tmp_path):
    generate_keys(tmp_path)
    before = {str(path): path.read_bytes() for path in tmp_path.rglob("*") if path.is_file()}
    with pytest.raises(FileExistsError):
        generate_keys(tmp_path)
    after = {str(path): path.read_bytes() for path in tmp_path.rglob("*") if path.is_file()}
    assert before == after


@pytest.mark.parametrize("sources", [(), ("same", "same"), ("../escape",), ("bad/name",), ("UPPER",)])
def test_invalid_source_ids_leave_no_keys(tmp_path, sources):
    with pytest.raises(ValueError):
        generate_keys(tmp_path, sources)
    assert not list(tmp_path.iterdir())


def test_windows_provisioning_creates_only_witness_private_key(tmp_path):
    public = generate_witness_key(tmp_path)
    assert public.exists()
    assert list(tmp_path.rglob("private.pem")) == [tmp_path / "witness/keys/private.pem"]
    assert not (tmp_path / "sources").exists()
    with pytest.raises(FileExistsError):
        generate_witness_key(tmp_path)
