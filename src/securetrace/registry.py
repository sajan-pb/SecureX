"""Load public source keys and per-source initial heartbeat deadlines.

Only public material is read. Names and deadlines are validated; registration
time and previously observed state are persisted by the witness, not reset here.
"""

from dataclasses import dataclass
import json
import math
from pathlib import Path

from securetrace.crypto import load_public
from securetrace.keys import SOURCE_ID


@dataclass(frozen=True)
class Registration:
    public: object
    initial_deadline_s: float


def read_registry(path: Path, default_deadline_s: float):
    path = Path(path)
    document = json.loads(path.read_text(encoding="utf-8"))
    if document.get("schema_version") != 1 or not isinstance(document.get("sources"), dict):
        raise ValueError("Invalid source registry")
    result = {}
    for source, entry in document["sources"].items():
        deadline = entry.get("initial_heartbeat_deadline_s", default_deadline_s)
        if (not SOURCE_ID.fullmatch(source) or type(deadline) not in (int, float)
                or not math.isfinite(deadline) or deadline <= 0):
            raise ValueError("Invalid registered source or deadline")
        result[source] = Registration(load_public(path.parent / entry["public_key_path"]), float(deadline))
    return result
