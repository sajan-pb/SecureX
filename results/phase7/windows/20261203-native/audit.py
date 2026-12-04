"""Reverify the returned native Windows evidence with independently pinned keys.

This checks captured outputs and signed artifacts, not cross-machine timing or
independent administration. Preserve the archive and use a fresh output path.
"""

import argparse
import hashlib
import json
from pathlib import Path
import tomllib

from securetrace.checkpoint.note import verify_checkpoint, verify_cosignature
from securetrace.crypto import load_public, unb64
from securetrace.merkle.tree import MerkleLog, leaf_hash
from securetrace.merkle.verify import verify_inclusion, verify_consistency
from securetrace.privacy.manifest import verify_bundle
from securetrace.records import verify_record_chain
from securetrace.sources.messages import verify_message, ZERO_HASH


ROOT = Path(__file__).resolve().parent
SESSION = ROOT / "received/resume-20261203-215927"
CONNECTED = SESSION / "connected-20261203-231904"
KEY_HASH = "45f2c8d5b513d9230c6f0fbc354d777db742964a5c139ea8895aca9aa41162d3"
CUSTODIAN_HASH = "86c7ef9b48bd7a4b3bea0dca4171441646f502be92e72d10b0de23088c16113c"


def read(path):
    raw = path.read_bytes()
    encoding = "utf-16" if raw.startswith((b"\xff\xfe", b"\xfe\xff")) else "utf-8-sig"
    return raw.decode(encoding)


def document(path):
    return json.loads(read(path))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    assert not args.output.exists(), "Use a fresh output path"
    assert int(read(SESSION / "pytest-exit-code.txt")) == 0
    assert "85 passed in 9.90s" in read(SESSION / "pytest-witness.txt")
    assert "Python 3.12.10" in read(SESSION / "python.txt")
    assert int(read(SESSION / "manifest-exit-code.txt")) == 0
    assert "1 failed, 84 passed in 8.23s" in read(ROOT / "received/pytest-witness.txt")
    assert int(read(ROOT / "received/pytest-exit-code.txt")) == 1
    patch = document(SESSION / "utf8-correction.json")
    old = (SESSION / "test_checkpoint.before.py.txt").read_bytes()
    new = old.replace(b'"vectors/c2sp.json").read_text()',
                      b'"vectors/c2sp.json").read_text(encoding="utf-8")')
    assert new != old
    assert hashlib.sha256(old).hexdigest() == patch["before_sha256"]
    assert hashlib.sha256(new).hexdigest() == patch["after_sha256"]
    witness_file = ROOT / "public-keys/windows-witness.pem"
    assert hashlib.sha256(witness_file.read_bytes()).hexdigest() == KEY_HASH
    assert (SESSION / "windows-witness-public.pem").read_bytes() == witness_file.read_bytes()
    assert KEY_HASH.upper() in read(CONNECTED / "after-restart/witness-public-fingerprint.txt")
    assert read(SESSION / "custodian-fingerprint.txt").strip() == CUSTODIAN_HASH
    cfg = tomllib.loads(read(SESSION / "windows-witness.toml"))["service"]
    assert cfg["log_server_url"] == "http://192.168.1.36:9000"
    assert cfg["witness_url"] == "http://192.168.1.34:9100"
    assert cfg["host"] == "0.0.0.0" and cfg["port"] == 9100
    assert cfg["heartbeat_interval_s"] == 2 and cfg["missed_heartbeats"] == 3
    assert cfg["data_dir"] == "../var/witness"
    assert "TcpTestSucceeded : True" in read(SESSION / "mac-connectivity.txt")
    assert "Private" in read(SESSION / "network-profile-private.txt")

    log_key = load_public(ROOT / "public-keys/log-server.pem")
    witness_key = load_public(witness_file)
    source_key = load_public(ROOT / "public-keys/sources/windows-check.pem")
    log_name, witness_name = "securetrace.example/log", "securetrace.example/witness"
    leaves = (ROOT / "mac/log-entries.jsonl").read_bytes().splitlines()
    tree = MerkleLog(leaves)
    event_seq, previous = 0, ZERO_HASH
    for raw in leaves:
        message = json.loads(raw)
        kind = verify_message(message, source_key)
        assert message["source_id"] == "windows-check"
        if kind == "event":
            assert message["event_seq"] == event_seq + 1
            assert message["prev_event_hash"] == previous
            event_seq, previous = message["event_seq"], message["event_hash"]
    assert event_seq == 1

    checkpoints, chains = {}, {}
    for label, folder, filename in [
        ("windows_before", CONNECTED, "checkpoint.note"),
        ("windows_after", CONNECTED / "after-restart", "checkpoint.note"),
        ("mac_before", ROOT / "mac/before", "checkpoint.note"),
        ("mac_after", ROOT / "mac/after", "checkpoint.note"),
    ]:
        note = read(folder / filename)
        cp = verify_checkpoint(note, log_name, log_key)
        verify_cosignature(note, witness_name, witness_key)
        assert tree.root(cp.size) == cp.root
        checkpoints[label] = cp
        state = document(folder / "coverage.json")
        row = next(r for r in state["coverage"] if r["src"] == "windows-check")
        assert row["seq"] == 1 and row["hash"] == previous
        records = document(folder / "records.json")
        verify_record_chain(records["records"], witness_key, witness_name, records["head"])
        chains[label] = records["records"]
        if label.startswith("windows"):
            assert document(folder / "health.json")["coverage_checks"] is True
        else:
            proof = document(folder / "inclusion.json")
            raw = unb64(proof["event_bytes"])
            assert json.loads(raw)["event_seq"] == 1
            assert verify_inclusion(leaf_hash(raw), proof["index"], cp.size,
                                    [unb64(p) for p in proof["path"]], cp.root)
    for prefix in ["windows", "mac"]:
        before, after = checkpoints[prefix + "_before"], checkpoints[prefix + "_after"]
        assert verify_consistency(before.size, after.size, before.root, after.root,
                                  tree.consistency_proof(before.size, after.size))
        old_chain, new_chain = chains[prefix + "_before"], chains[prefix + "_after"]
        assert new_chain[:len(old_chain)] == old_chain
    proof = document(ROOT / "mac/after/consistency.json")
    before, after = checkpoints["mac_before"], checkpoints["mac_after"]
    assert verify_consistency(before.size, after.size, before.root, after.root,
                              [unb64(p) for p in proof["proof"]])
    old_state = document(CONNECTED / "coverage.json")["sources"][0]
    new_state = document(CONNECTED / "after-restart/coverage.json")["sources"][0]
    assert new_state["counter"] > old_state["counter"]
    assert new_state["registered_at"] == old_state["registered_at"]

    native_manifest = document(SESSION / "manifest-verification.txt")
    assert native_manifest["verified"] is True and native_manifest["case_id"] == "case-outage"
    assert native_manifest == document(Path("results/phase7/mac-manifest-verification.json"))
    custodian = Path("results/phase4/authority/custodian.pem")
    assert hashlib.sha256(custodian.read_bytes()).hexdigest() == CUSTODIAN_HASH
    assert native_manifest == verify_bundle(Path("results/phase4/analyst/case-outage"),
                                            load_public(custodian), "case-outage")
    records = [r["body"] for r in chains["mac_after"]]
    assert [r["reason"] for r in records] == ["silent_source", "source_resumed"] * 2
    result = {
        "verified": True, "run_count": 1, "seed": None,
        "scope": "manual native Windows functionality and restart check, not a repeated attack/latency experiment",
        "python": "3.12.10", "portable_tests": {"passed": 85, "seconds": 9.90, "exit_code": 0},
        "original_failure_preserved": True, "utf8_patch_verified": True,
        "native_manifest": native_manifest, "witness_public_key_sha256": KEY_HASH,
        "mac_ip": "192.168.1.36", "windows_ip": "192.168.1.34",
        "checkpoint_sizes": {key: value.size for key, value in checkpoints.items()},
        "log_entries_reverified": len(leaves), "source_events_reverified": event_seq,
        "registered_at_preserved": True,
        "windows_heartbeat_counters": [old_state["counter"], new_state["counter"]],
        "verified_event_seq_before_after": [1, 1],
        "record_count_before_after": [len(chains["mac_before"]), len(chains["mac_after"])],
        "record_reasons": [r["reason"] for r in records],
        "resumptions": [{key: r.get(key) for key in ["resumed_counter", "skipped_count", "only_time_elapsed", "detected_at"]}
                        for r in records if r["reason"] == "source_resumed"],
        "limitations": ["true cross-machine clock offset/latency not measured", "independent administration not demonstrated",
                        "setup connection interruption and planned restart produced retained gap/recovery records",
                        "portable subset passed; entire Mac suite was not run on Windows"],
    }
    with args.output.open("x", encoding="utf-8") as handle:
        json.dump(result, handle, indent=2)
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
