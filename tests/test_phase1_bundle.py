"""Reverify the captured healthy artifacts and demonstrate modified-byte failure."""

from pathlib import Path
import shutil

import pytest

from securetrace.phase1.verify_bundle import verify_bundle


BUNDLE = Path(__file__).resolve().parents[1] / "results/phase1/healthy-local"
KEYS = (BUNDLE / "public_keys/log-server.pem", BUNDLE / "public_keys/witness.pem",
        BUNDLE / "public_keys/sources/login-quiet.pem")


def test_saved_healthy_artifacts_verify():
    result = verify_bundle(BUNDLE, *KEYS)
    assert result["verified"]


def test_changed_saved_entry_does_not_verify(tmp_path):
    copy = tmp_path / "bundle"
    shutil.copytree(BUNDLE, copy)
    path = copy / "messages.jsonl"
    original = path.read_bytes()
    modified = original.replace(b"login_attempt", b"changed_event", 1)
    assert modified != original
    path.write_bytes(modified)
    with pytest.raises(ValueError):
        verify_bundle(copy, *KEYS)


def test_changed_entry_serialization_fails_exact_byte_binding(tmp_path):
    copy = tmp_path / "bundle"
    shutil.copytree(BUNDLE, copy)
    path = copy / "messages.jsonl"
    path.write_bytes(path.read_bytes().replace(b'{"', b'{ "', 1))
    with pytest.raises(ValueError, match="binding"):
        verify_bundle(copy, *KEYS)
