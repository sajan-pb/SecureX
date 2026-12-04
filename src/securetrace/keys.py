"""Generate independent Ed25519 keys and a public-only source registry.

Private keys are random, never seed-derived, and never overwritten. This
module creates key material only; source/checkpoint signing is Phase 1 work.
"""

import json
import math
from pathlib import Path
import re

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import (
    Encoding, NoEncryption, PrivateFormat, PublicFormat,
)

from securetrace.storage import write_new


DEFAULT_SOURCES = ("login-quiet", "login-outage", "login-omission")
SOURCE_ID = re.compile(r"[a-z][a-z0-9_-]{0,63}\Z")


def generate_witness_key(data_root: Path) -> Path:
    """Provision only a witness key on the second machine; create no source keys."""
    root = Path(data_root).resolve()
    private_path = root / "witness/keys/private.pem"
    public_path = root / "public_keys/witness.pem"
    if any(path.exists() or path.is_symlink() for path in (private_path, public_path)):
        raise FileExistsError("Witness key already exists; no files were replaced")
    key = Ed25519PrivateKey.generate()
    write_new(private_path, key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()))
    write_new(public_path, key.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo))
    return public_path


def generate_keys(data_root: Path, sources: tuple[str, ...] = DEFAULT_SOURCES,
                  initial_heartbeat_deadline_s: float = 90.0) -> Path:
    """Create one key per source and distinct log, witness and custodian keys."""
    if not sources or len(set(sources)) != len(sources):
        raise ValueError("Provide nonempty, distinct source IDs")
    if any(not SOURCE_ID.fullmatch(source) for source in sources):
        raise ValueError("Source IDs must be safe lowercase names, at most 64 characters")
    # Also rejects NaN and infinities without depending on a service's settings.
    if not math.isfinite(initial_heartbeat_deadline_s) or initial_heartbeat_deadline_s <= 0:
        raise ValueError("Initial heartbeat deadline must be positive and finite")
    root = Path(data_root).resolve()
    pairs = [(root / "sources" / source / "keys/private.pem",
              root / "public_keys/sources" / f"{source}.pem") for source in sources]
    pairs += [(root / owner / "keys/private.pem", root / "public_keys" / f"{name}.pem")
              for owner, name in (("log_server", "log-server"), ("witness", "witness"),
                                  ("custodian", "custodian"))]
    registry_path = root / "public_keys/sources.json"
    targets = [path for pair in pairs for path in pair] + [registry_path]
    if any(path.exists() or path.is_symlink() for path in targets):
        raise FileExistsError("Key or registry already exists; no files were replaced")

    for private_path, public_path in pairs:
        key = Ed25519PrivateKey.generate()
        write_new(private_path, key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()))
        write_new(public_path, key.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo))
    registry = {
        "schema_version": 1,
        "sources": {source: {
            "public_key_path": f"sources/{source}.pem",
            "initial_heartbeat_deadline_s": initial_heartbeat_deadline_s,
        } for source in sources},
    }
    write_new(registry_path, (json.dumps(registry, indent=2, sort_keys=True) + "\n").encode())
    return registry_path
