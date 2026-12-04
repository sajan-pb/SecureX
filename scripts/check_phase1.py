"""Run real separate log/witness processes and save verified healthy-run evidence.

This is a consistency/signing check, not a coverage or latency experiment. It
restarts both services against their existing databases, verifies all retained
messages/proofs and saves no private keys. Each run requires fresh destinations.
"""

import argparse
from contextlib import ExitStack
import importlib.metadata
import json
from pathlib import Path
import platform
import sqlite3
import time

import httpx

from securetrace.checkpoint.note import verify_checkpoint, verify_cosignature
from securetrace.config import load_settings
from securetrace.crypto import b64, canon, load_public, unb64
from securetrace.fixtures.generator import build_fixture, json_bytes
from securetrace.keys import generate_keys
from securetrace.merkle.tree import EMPTY_ROOT, MerkleLog, leaf_hash
from securetrace.merkle.verify import verify_consistency, verify_inclusion
from securetrace.phase1.processes import AgentProcess, service_process, write_config
from securetrace.sources.agent import SourceAgent
from securetrace.sources.messages import ZERO_HASH, verify_message
from securetrace.storage import make_private_dir, write_new


def run(args):
    root, output = args.data_root.resolve(), args.output_dir.resolve()
    if root.exists() or output.exists():
        raise ValueError("Use fresh data and output directories; existing evidence is never replaced")
    if root.is_relative_to(output) or output.is_relative_to(root):
        raise ValueError("Keep private runtime data and public verification output separate")
    if args.log_port == args.witness_port:
        raise ValueError("Log and witness ports must differ")
    started = time.time()
    registry = generate_keys(root, initial_heartbeat_deadline_s=6)
    make_private_dir(output)
    log_url, witness_url = f"http://127.0.0.1:{args.log_port}", f"http://127.0.0.1:{args.witness_port}"
    common = {"source_registry_path": registry, "log_public_key_path": root / "public_keys/log-server.pem",
              "witness_public_key_path": root / "public_keys/witness.pem", "log_server_url": log_url,
              "witness_url": witness_url, "heartbeat_interval_s": 2.0, "missed_heartbeats": 3,
              "initial_heartbeat_deadline_s": 6.0}
    log_config, witness_config, source_config = (root / "config" / f"{name}.toml" for name in ("log", "witness", "source"))
    write_config(log_config, {**common, "port": args.log_port, "data_dir": root / "log_server", "key_path": root / "log_server/keys/private.pem"})
    write_config(witness_config, {**common, "port": args.witness_port, "data_dir": root / "witness", "key_path": root / "witness/keys/private.pem"})
    source_dir = root / "sources/login-quiet"
    write_config(source_config, {**common, "data_dir": source_dir, "key_path": source_dir / "keys/private.pem"})
    settings = load_settings(log_config, environ={})
    log_public = load_public(root / "public_keys/log-server.pem")
    witness_public = load_public(root / "public_keys/witness.pem")
    source_public = load_public(root / "public_keys/sources/login-quiet.pem")
    assert log_public.public_bytes_raw() != witness_public.public_bytes_raw()
    fixture, _ = build_fixture(args.seed)
    events = [json.loads(line) for line in fixture["case-quiet/events.jsonl"].splitlines()]
    checkpoints, process_runs, restart = [], [], {}
    old_size, old_root = 0, EMPTY_ROOT

    with httpx.Client(timeout=5, trust_env=False) as client:
        for batch in range(2):
            with ExitStack() as stack:
                log_process = stack.enter_context(service_process("log", log_config, log_url, output / "log-process.txt"))
                witness_process = stack.enter_context(service_process("witness", witness_config, witness_url, output / "witness-process.txt"))
                process_runs.append({"batch": batch, "log_pid": log_process.pid, "witness_pid": witness_process.pid})
                if batch == 1:
                    retained = client.get(witness_url + "/checkpoint")
                    retained.raise_for_status()
                    assert retained.text == checkpoints[-1]["note"]
                    restart["witness_checkpoint_retained"] = True
                    cp = verify_checkpoint(client.get(log_url + "/checkpoint").text, settings.log_name, log_public)
                    assert cp.size == old_size and cp.root == old_root
                    restart["log_prefix_retained"] = True
                agent = AgentProcess(source_config, "login-quiet")
                try:
                    if batch == 0:
                        initial = agent.command({"action": "heartbeat"})
                        assert initial["last_event_seq"] == 0 and initial["last_event_hash"] == ZERO_HASH
                    for record in events[batch * 3:(batch + 1) * 3]:
                        agent.command({"action": "event", "event": record["event"], "event_time": record["event_time"]})
                    hb = agent.command({"action": "heartbeat"})
                    if batch == 0:
                        before_restart = hb
                        agent.kill()
                        restart["source_was_force_killed"] = agent.process.returncode != 0
                        restart["source_exit_code"] = agent.process.returncode
                    else:
                        assert hb["last_event_seq"] == before_restart["last_event_seq"] + 3
                        assert hb["hb_counter"] == before_restart["hb_counter"] + 1
                        restart["source_counters_continued"] = True
                finally:
                    agent.close()
                # Drain the exact durable outbox created by the source subprocess.
                sender = SourceAgent("login-quiet", source_dir / "keys/private.pem", source_dir)
                sender.deliver_pending(log_url, witness_url, latest_only=False)
                note_response = client.get(log_url + "/checkpoint")
                note_response.raise_for_status()
                cp = verify_checkpoint(note_response.text, settings.log_name, log_public)
                proof_response = client.get(log_url + "/proof/consistency", params={"first": old_size, "second": cp.size})
                proof_response.raise_for_status()
                proof = proof_response.json()["proof"]
                assert verify_consistency(old_size, cp.size, old_root, cp.root, [unb64(p) for p in proof])
                response = client.post(witness_url + "/add-checkpoint", json={"note": note_response.text, "consistency_proof": proof})
                response.raise_for_status()
                combined = response.json()["note"]
                assert not response.json()["coverage_checked"]
                assert verify_checkpoint(combined, settings.log_name, log_public) == cp
                timestamp = verify_cosignature(combined, settings.witness_name, witness_public)
                checkpoints.append({"size": cp.size, "root": b64(cp.root), "note": combined,
                                    "cosignature_timestamp": timestamp, "consistency_from": old_size, "proof": proof})
                old_size, old_root = cp.size, cp.root

    messages = SourceAgent("login-quiet", source_dir / "keys/private.pem", source_dir).messages()
    tree = MerkleLog(canon(message) for message in messages)
    assert tree.root() == old_root and len(tree) == old_size
    proofs, expected_seq, expected_hash, hb_counter = [], 0, ZERO_HASH, 0
    for index, message in enumerate(messages):
        kind = verify_message(message, source_public)
        if kind == "event":
            expected_seq += 1
            assert message["event_seq"] == expected_seq and message["prev_event_hash"] == expected_hash
            expected_hash = message["event_hash"]
        else:
            hb_counter += 1
            assert message["hb_counter"] == hb_counter
            assert message["last_event_seq"] == expected_seq and message["last_event_hash"] == expected_hash
        path = tree.inclusion_proof(index, len(tree))
        assert verify_inclusion(leaf_hash(canon(message)), index, len(tree), path, old_root)
        proofs.append({"index": index, "size": len(tree), "path": [b64(node) for node in path]})
    with sqlite3.connect(root / "witness/state.sqlite3") as db:
        receipts = [{"message": json.loads(body), "rx_time": rx_time}
                    for body, rx_time in db.execute("SELECT body, rx_time FROM heartbeat_receipts ORDER BY id")]
    assert [r["message"] for r in receipts] == [m for m in messages if "hb_counter" in m]
    write_new(output / "messages.jsonl", b"".join(canon(message) + b"\n" for message in messages))
    write_new(output / "checkpoints.json", json_bytes(checkpoints))
    write_new(output / "inclusion-proofs.json", json_bytes(proofs))
    write_new(output / "heartbeat-receipts.json", json_bytes(receipts))
    for name in ("log-server.pem", "witness.pem", "sources/login-quiet.pem"):
        write_new(output / "public_keys" / name, (root / "public_keys" / name).read_bytes())
    result = {"experiment": "phase1_healthy_separate_processes", "seed": args.seed, "run_count": 1,
              "config": {"log_port": args.log_port, "witness_port": args.witness_port,
                         "log_name": settings.log_name, "witness_name": settings.witness_name,
                         "heartbeat_interval_s": 2.0, "missed_heartbeats": 3,
                         "heartbeat_schedule": "explicit healthy-check commands; not a timing experiment",
                         "log_data_dir": "log_server", "witness_data_dir": "witness",
                         "scope": "consistency only; no source coverage"},
              "environment": {"python": platform.python_version(), "platform": platform.platform(),
                              "cryptography": importlib.metadata.version("cryptography")},
              "processes": process_runs, "restart_checks": restart,
              "measured": {"events": expected_seq, "heartbeats": hb_counter, "leaves": len(messages),
                           "verified_checkpoints": len(checkpoints), "verified_inclusion_proofs": len(proofs),
                           "direct_heartbeat_receipts": len(receipts), "elapsed_s": time.time() - started},
              "verified": True, "not_measured": ["source coverage", "attack detection", "detection latency", "Windows execution"]}
    write_new(output / "healthy.json", json_bytes(result))
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seed", type=int, default=20261115)
    parser.add_argument("--data-root", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--log-port", type=int, default=9000)
    parser.add_argument("--witness-port", type=int, default=9100)
    run(parser.parse_args())
