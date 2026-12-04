"""Check durable source state, separate counters and real killed-process recovery."""

from copy import deepcopy
import json
import subprocess
import sys

import pytest

from securetrace.crypto import canon
from securetrace.keys import generate_keys
from securetrace.phase1.processes import AgentProcess, REPO, child_environment, write_config
from securetrace.sources.agent import SourceAgent
from securetrace.sources.messages import ZERO_HASH, verify_message


@pytest.fixture
def source(tmp_path):
    generate_keys(tmp_path)
    directory = tmp_path / "sources/login-quiet"
    return SourceAgent("login-quiet", directory / "keys/private.pem", directory)


def test_event_and_heartbeat_sequences_are_independent(source):
    first_hb = source.heartbeat()
    first = source.event({"action": "login"})
    second_hb = source.heartbeat()
    second = source.event({"action": "logout"})
    assert (first_hb["hb_counter"], first_hb["last_event_seq"], first_hb["last_event_hash"]) == (1, 0, ZERO_HASH)
    assert (first["event_seq"], second["event_seq"]) == (1, 2)
    assert second_hb["hb_counter"] == 2 and second_hb["last_event_seq"] == 1
    assert second_hb["last_event_hash"] == first["event_hash"]
    assert second["prev_event_hash"] == first["event_hash"]
    assert source.messages() == [first_hb, first, second_hb, second]


def test_invalid_event_rolls_back_without_consuming_a_counter(source):
    with pytest.raises(ValueError):
        source.event(None)
    assert source.event({"valid": True})["event_seq"] == 1
    assert source.heartbeat()["hb_counter"] == 1


def test_kill_and_restart_continues_sequence_hash_and_heartbeat(tmp_path):
    generate_keys(tmp_path)
    directory = tmp_path / "sources/login-quiet"
    config = tmp_path / "source.toml"
    write_config(config, {"data_dir": directory, "key_path": directory / "keys/private.pem"})
    first_process = AgentProcess(config, "login-quiet")
    try:
        first = first_process.command({"action": "event", "event": {"number": 1}})
        second = first_process.command({"action": "event", "event": {"number": 2}})
        hb = first_process.command({"action": "heartbeat"})
        first_process.kill()  # Actual forceful process kill, not graceful object recreation.
        assert first_process.process.returncode != 0
        restarted = AgentProcess(config, "login-quiet")
        try:
            next_hb = restarted.command({"action": "heartbeat"})
            third = restarted.command({"action": "event", "event": {"number": 3}})
        finally:
            restarted.close()
    finally:
        first_process.close()
    assert [first["event_seq"], second["event_seq"], third["event_seq"]] == [1, 2, 3]
    assert third["prev_event_hash"] == second["event_hash"]
    assert next_hb["hb_counter"] == hb["hb_counter"] + 1
    assert next_hb["last_event_seq"] == 2
    assert next_hb["last_event_hash"] == second["event_hash"]
    recovered = SourceAgent("login-quiet", directory / "keys/private.pem", directory)
    assert len(recovered.messages()) == 5
    assert all(verify_message(message, recovered.key.public_key()) for message in recovered.messages())


def test_state_refuses_a_different_source_or_key(source, tmp_path):
    generate_keys(tmp_path / "other")
    with pytest.raises(ValueError, match="different source or key"):
        SourceAgent("login-outage", tmp_path / "other/sources/login-outage/keys/private.pem", source.path.parent)


def test_periodic_heartbeats_continue_on_a_quiet_source(source, tmp_path):
    config = tmp_path / "heartbeat.toml"
    write_config(config, {"data_dir": source.path.parent, "key_path": source.path.parent / "keys/private.pem",
                          "heartbeat_interval_s": 0.02, "monitor_interval_s": 0.01})
    result = subprocess.run([sys.executable, str(REPO / "scripts/source_agent.py"), "--config", str(config),
                             "--source-id", "login-quiet", "--heartbeat-loop", "--heartbeat-count", "3"],
                            capture_output=True, text=True, timeout=10, env=child_environment())
    assert result.returncode == 0, result.stderr
    messages = [json.loads(line) for line in result.stdout.splitlines()]
    assert [m["hb_counter"] for m in messages] == [1, 2, 3]
    assert all(m["last_event_seq"] == 0 and m["last_event_hash"] == ZERO_HASH for m in messages)
    assert source.event({"after_quiet": True})["event_seq"] == 1


@pytest.mark.parametrize("field,value", [
    ("event_seq", 2), ("prev_event_hash", "1" * 64), ("event", {"forged": True}),
    ("event_hash", "2" * 64), ("source_id", "different"), ("signature", "AAAA"),
])
def test_modified_event_is_rejected(source, field, value):
    message = deepcopy(source.event({"action": "login"}))
    message[field] = value
    with pytest.raises(ValueError):
        verify_message(message, source.key.public_key())


def test_recompute_hash_cannot_repair_a_forged_event(source):
    import hashlib
    message = source.event({"action": "login"})
    message["event_seq"] = 10
    body = {k: v for k, v in message.items() if k not in {"event_hash", "signature"}}
    message["event_hash"] = hashlib.sha256(canon(body)).hexdigest()
    with pytest.raises(ValueError, match="signature"):
        verify_message(message, source.key.public_key())
