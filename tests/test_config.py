"""Check configuration isolation, precedence, portability and invalid-input rejection."""

from pathlib import Path

import pytest

from securetrace.config import load_settings


REPO = Path(__file__).resolve().parents[1]


def test_documented_defaults_and_environment_only_paths(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    settings = load_settings(environ={})
    assert settings.heartbeat_interval_s == 30
    assert settings.heartbeat_timeout_s == 90
    assert settings.data_dir == tmp_path / "var/witness"
    assert not settings.data_dir.exists()  # Merely reading config creates no state.
    assert settings.database_path == settings.data_dir / "state.sqlite3"


def test_config_paths_are_relative_to_file_not_working_directory(tmp_path, monkeypatch):
    directory = tmp_path / "config"
    directory.mkdir()
    config = directory / "test.toml"
    config.write_text('[service]\ndata_dir = "../data/witness"\nport = 9200\n', encoding="utf-8")
    monkeypatch.chdir(tmp_path.parent)
    settings = load_settings(config, environ={"SECURETRACE_PORT": "9300"})
    assert settings.port == 9300
    assert settings.data_dir == tmp_path / "data/witness"


def test_local_services_have_distinct_ports_keys_and_databases():
    log = load_settings(REPO / "config/local-log.example.toml", environ={})
    witness = load_settings(REPO / "config/local-witness.example.toml", environ={})
    assert log.port != witness.port
    assert log.database_path != witness.database_path
    assert log.key_path != witness.key_path
    assert witness.heartbeat_timeout_s == 6


def test_windows_example_uses_same_loader():
    settings = load_settings(REPO / "config/windows-witness.example.toml", environ={})
    assert settings.host == "0.0.0.0"
    assert settings.heartbeat_timeout_s == 90
    assert settings.key_path.is_absolute()


@pytest.mark.parametrize("key,value", [
    ("PORT", "0"), ("PORT", "65536"), ("PORT", "2.5"),
    ("MISSED_HEARTBEATS", "0"), ("MISSED_HEARTBEATS", "-1"),
    ("HEARTBEAT_INTERVAL_S", "nan"), ("HEARTBEAT_INTERVAL_S", "inf"),
    ("REORDER_WINDOW_S", "0"), ("REORDER_WINDOW_EVENTS", "0"),
    ("GRACE_PERIOD_S", "-1"), ("EVIDENCE_RETRY_COUNT", "-1"),
    ("EVIDENCE_RETRY_DELAY_S", "-1"), ("INITIAL_HEARTBEAT_DEADLINE_S", "0"),
    ("REQUEST_TIMEOUT_S", "0"), ("CHECKPOINT_STALL_S", "0"),
    ("MONITOR_INTERVAL_S", "91"), ("KEY_PATH", ""), ("HOST", ""),
    ("LOG_SERVER_URL", "file:///tmp/log"), ("LOG_SERVER_URL", "http://"),
    ("LOG_SERVER_URL", "http://log:70000"), ("LOG_SERVER_URL", "http://user:secret@log"),
    ("WITNESS_URL", "http://witness/path?key=secret"),
])
def test_invalid_environment_values_rejected(key, value):
    with pytest.raises(ValueError):
        load_settings(environ={f"SECURETRACE_{key}": value})


@pytest.mark.parametrize("text", [
    '[service]\nmissed_heartbeat = 3\n',
    '[service]\nport = true\n',
    '[service]\nport = 9100.5\n',
    '[witness]\nport = 9100\n',
])
def test_invalid_config_rejected(tmp_path, text):
    path = tmp_path / "bad.toml"
    path.write_text(text, encoding="utf-8")
    with pytest.raises(ValueError):
        load_settings(path, environ={})


def test_environment_typo_is_not_silently_ignored():
    with pytest.raises(ValueError, match="Unknown environment"):
        load_settings(environ={"SECURETRACE_MISSED_HEARTBEAT": "4"})


@pytest.mark.parametrize("missed", [2, 3, 4])
def test_experiment_thresholds_can_be_selected_without_code_changes(missed):
    settings = load_settings(environ={"SECURETRACE_HEARTBEAT_INTERVAL_S": "2",
                                      "SECURETRACE_MISSED_HEARTBEATS": str(missed)})
    assert settings.heartbeat_timeout_s == 2 * missed
