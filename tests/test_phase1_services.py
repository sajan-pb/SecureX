"""Check consistency-only signing path, pinned keys and persistent witness state.

These are not source-coverage or attack-experiment tests; those remain Phase 2/3.
"""

from dataclasses import replace

from fastapi.testclient import TestClient

from securetrace.checkpoint.note import verify_checkpoint, verify_cosignature
from securetrace.config import load_settings
from securetrace.crypto import load_public
from securetrace.keys import generate_keys
from securetrace.phase1.services import create_log_app, create_witness_app
from securetrace.sources.agent import SourceAgent


def settings_for(tmp_path):
    registry = generate_keys(tmp_path)
    base = load_settings(environ={})
    common = replace(base, source_registry_path=registry,
                     log_public_key_path=tmp_path / "public_keys/log-server.pem")
    log = replace(common, data_dir=tmp_path / "log_server", key_path=tmp_path / "log_server/keys/private.pem")
    witness = replace(common, data_dir=tmp_path / "witness", key_path=tmp_path / "witness/keys/private.pem")
    return log, witness


def test_healthy_checkpoints_and_state_survive_both_service_restarts(tmp_path):
    log_settings, witness_settings = settings_for(tmp_path)
    directory = tmp_path / "sources/login-quiet"
    agent = SourceAgent("login-quiet", directory / "keys/private.pem", directory)
    log = TestClient(create_log_app(log_settings))
    witness = TestClient(create_witness_app(witness_settings))
    event, heartbeat = agent.event({"action": "login"}), agent.heartbeat()
    assert log.post("/ingest", json=event).status_code == 200
    assert witness.post("/heartbeat", json=heartbeat).status_code == 200
    note = log.get("/checkpoint").text
    first = witness.post("/add-checkpoint", json={"note": note, "consistency_proof": []})
    assert first.status_code == 200
    first_note = first.json()["note"]
    assert not first.json()["coverage_checked"]
    repeated = witness.post("/add-checkpoint", json={"note": first_note, "consistency_proof": []})
    assert repeated.status_code == 200
    verify_cosignature(repeated.json()["note"], witness_settings.witness_name,
                       load_public(tmp_path / "public_keys/witness.pem"))
    log.close()
    witness.close()

    with TestClient(create_log_app(log_settings)) as log, TestClient(create_witness_app(witness_settings)) as witness:
        assert witness.get("/checkpoint").text == first_note
        assert log.post("/ingest", json=heartbeat).status_code == 200
        note = log.get("/checkpoint").text
        proof = log.get("/proof/consistency", params={"first": 1, "second": 2}).json()["proof"]
        response = witness.post("/add-checkpoint", json={"note": note, "consistency_proof": proof})
        assert response.status_code == 200
        combined = response.json()["note"]
        assert verify_checkpoint(combined, log_settings.log_name, load_public(log_settings.log_public_key_path)).size == 2
        verify_cosignature(combined, witness_settings.witness_name, load_public(tmp_path / "public_keys/witness.pem"))
        # A previously cosigned larger size cannot be rolled back after restart.
        assert witness.post("/add-checkpoint", json={"note": first_note, "consistency_proof": []}).status_code == 409


def test_bad_source_signatures_and_wrong_witness_endpoint(tmp_path):
    log_settings, witness_settings = settings_for(tmp_path)
    directory = tmp_path / "sources/login-quiet"
    agent = SourceAgent("login-quiet", directory / "keys/private.pem", directory)
    event = agent.event({"action": "login"})
    with TestClient(create_log_app(log_settings)) as log, TestClient(create_witness_app(witness_settings)) as witness:
        assert witness.post("/heartbeat", json=event).status_code == 422
        event["event"]["action"] = "changed"
        assert log.post("/ingest", json=event).status_code == 422
        assert witness.post("/add-checkpoint", json={"note": "malformed", "consistency_proof": []}).status_code == 422
