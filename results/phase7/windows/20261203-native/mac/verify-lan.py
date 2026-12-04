"""Verify pinned LAN checkpoints, one signed event, coverage and record chains."""
import json
import sys
from pathlib import Path
import httpx
from securetrace.checkpoint.note import verify_checkpoint, verify_cosignature
from securetrace.config import load_settings
from securetrace.crypto import load_public, unb64
from securetrace.merkle.tree import leaf_hash
from securetrace.merkle.verify import verify_inclusion, verify_consistency
from securetrace.records import verify_record_chain
from securetrace.sources.messages import verify_message, ZERO_HASH

phase = sys.argv[1]
assert phase in {"before", "after"}
base = Path("var/windows-lab-01").resolve()
settings = load_settings(base / "log.toml")
out = base / "mac-evidence" / phase
out.mkdir(parents=True, exist_ok=False)
log_key = load_public(settings.log_public_key_path)
witness_key = load_public(settings.witness_public_key_path)
source_key = load_public(base / "public_keys/sources/windows-check.pem")
with httpx.Client(timeout=10, trust_env=False) as client:
    def get(url, endpoint, **params):
        response = client.get(url.rstrip("/") + endpoint, params=params)
        response.raise_for_status()
        return response
    note = get(settings.witness_url, "/checkpoint").text
    cp = verify_checkpoint(note, settings.log_name, log_key)
    verify_cosignature(note, settings.witness_name, witness_key)
    coverage = get(settings.witness_url, "/coverage").json()
    records = get(settings.witness_url, "/records").json()
    verify_record_chain(records["records"], witness_key, settings.witness_name, records["head"])
    lookup = get(settings.log_server_url, "/lookup", src="windows-check", seq=1, size=cp.size).json()
    assert lookup["found"] and lookup["size"] == cp.size
    proof = get(settings.log_server_url, "/proof/inclusion", index=lookup["index"], size=cp.size).json()
    assert proof["size"] == cp.size and proof["index"] == lookup["index"]
    raw = unb64(proof["event_bytes"])
    event = json.loads(raw)
    assert verify_message(event, source_key) == "event"
    assert event["source_id"] == "windows-check" and event["event_seq"] == 1
    assert event["prev_event_hash"] == ZERO_HASH
    assert verify_inclusion(leaf_hash(raw), lookup["index"], cp.size,
                            [unb64(p) for p in proof["path"]], cp.root)
    assert any(row["src"] == "windows-check" and row["seq"] >= 1 for row in coverage["coverage"])
    artifacts = {"coverage.json": coverage, "records.json": records,
                 "lookup.json": lookup, "inclusion.json": proof}
    if phase == "after":
        previous = base / "mac-evidence/before"
        old_note = (previous / "checkpoint.note").read_text(encoding="utf-8")
        old_cp = verify_checkpoint(old_note, settings.log_name, log_key)
        verify_cosignature(old_note, settings.witness_name, witness_key)
        consistency = get(settings.log_server_url, "/proof/consistency",
                          first=old_cp.size, second=cp.size).json()
        assert verify_consistency(old_cp.size, cp.size, old_cp.root, cp.root,
                                  [unb64(p) for p in consistency["proof"]])
        old_coverage = json.loads((previous / "coverage.json").read_text(encoding="utf-8"))
        old_source = next(row for row in old_coverage["sources"] if row["src"] == "windows-check")
        new_source = next(row for row in coverage["sources"] if row["src"] == "windows-check")
        assert new_source["counter"] > old_source["counter"]
        old_records = json.loads((previous / "records.json").read_text(encoding="utf-8"))["records"]
        assert records["records"][:len(old_records)] == old_records
        artifacts["consistency.json"] = consistency
    (out / "checkpoint.note").write_bytes(note.encode("utf-8"))
    for filename, value in artifacts.items():
        (out / filename).write_text(json.dumps(value, indent=2), encoding="utf-8")
    result = {"checkpoint_and_event_verified": True, "phase": phase,
              "checkpoint_size": cp.size, "source_id": "windows-check",
              "verified_event_seq": 1, "witness_record_count": len(records["records"])}
    (out / "verification.json").write_text(json.dumps(result, indent=2), encoding="utf-8")
    print(json.dumps(result, indent=2))
