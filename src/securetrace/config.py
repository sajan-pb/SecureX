"""Load validated service settings from TOML and environment without creating files.

Environment values override the [service] table. Relative paths are resolved
against the config file's directory, or the working directory without a file.
Each service owns its data directory, SQLite path and private key path.
"""

from dataclasses import dataclass, fields
import math
from pathlib import Path
from typing import Mapping
import os
import tomllib
from urllib.parse import urlsplit


@dataclass(frozen=True)
class Settings:
    host: str = "127.0.0.1"
    port: int = 9100
    data_dir: Path = Path("var/witness")
    key_path: Path = Path("var/witness/keys/private.pem")
    source_registry_path: Path = Path("var/public_keys/sources.json")
    log_server_url: str = "http://127.0.0.1:9000"
    witness_url: str = "http://127.0.0.1:9100"
    log_name: str = "securetrace.example/log"
    witness_name: str = "securetrace.example/witness"
    log_public_key_path: Path = Path("var/public_keys/log-server.pem")
    witness_public_key_path: Path = Path("var/public_keys/witness.pem")
    heartbeat_interval_s: float = 30.0
    missed_heartbeats: int = 3
    initial_heartbeat_deadline_s: float = 90.0
    reorder_window_events: int = 50
    reorder_window_s: float = 30.0
    grace_period_s: float = 30.0
    checkpoint_stall_s: float = 300.0
    monitor_interval_s: float = 1.0
    evidence_retry_count: int = 3
    evidence_retry_delay_s: float = 1.0
    request_timeout_s: float = 5.0
    automatic_checkpoints: bool = True
    checkpoint_interval_s: float = 5.0
    delivery_retry_s: float = 0.5

    @property
    def heartbeat_timeout_s(self) -> float:
        return self.heartbeat_interval_s * self.missed_heartbeats

    @property
    def database_path(self) -> Path:
        return self.data_dir / "state.sqlite3"


PATH_FIELDS = {"data_dir", "key_path", "source_registry_path", "log_public_key_path", "witness_public_key_path"}
INT_FIELDS = {"port", "missed_heartbeats", "reorder_window_events", "evidence_retry_count"}
BOOL_FIELDS = {"automatic_checkpoints"}
FLOAT_FIELDS = {field.name for field in fields(Settings) if field.type is float}


def load_settings(
    config_path: Path | None = None, *, environ: Mapping[str, str] | None = None
) -> Settings:
    """Read settings; reject misspellings, invalid ranges and invalid URLs."""
    env = os.environ if environ is None else environ
    values = {}
    base = Path.cwd()
    if config_path is not None:
        config_path = Path(config_path).expanduser().resolve()
        base = config_path.parent
        with config_path.open("rb") as handle:
            document = tomllib.load(handle)
        if set(document) != {"service"} or not isinstance(document["service"], dict):
            raise ValueError("Config must contain exactly one [service] table")
        values.update(document["service"])

    known = {field.name for field in fields(Settings)}
    unknown = set(values) - known
    if unknown:
        raise ValueError(f"Unknown service settings: {sorted(unknown)}")
    unknown_env = {key for key in env if key.startswith("SECURETRACE_")
                   and key.removeprefix("SECURETRACE_").lower() not in known}
    if unknown_env:
        raise ValueError(f"Unknown environment settings: {sorted(unknown_env)}")

    defaults = Settings()
    for name in known:
        value = env.get(f"SECURETRACE_{name.upper()}", values.get(name, getattr(defaults, name)))
        if name in BOOL_FIELDS:
            if type(value) is bool:
                values[name] = value
            elif isinstance(value, str) and value.lower() in {"true", "false", "1", "0"}:
                values[name] = value.lower() in {"true", "1"}
            else:
                raise ValueError(f"{name} must be a boolean")
            continue
        if isinstance(value, bool):
            raise ValueError(f"{name} cannot be a boolean")
        if name in PATH_FIELDS:
            if not isinstance(value, (str, Path)) or not str(value).strip():
                raise ValueError(f"{name} must be a nonempty path")
            path = Path(value).expanduser()
            value = (path if path.is_absolute() else base / path).resolve()
        elif name in INT_FIELDS:
            if not isinstance(value, (int, str)):
                raise ValueError(f"{name} must be an integer")
            value = int(value)
        elif name in FLOAT_FIELDS:
            value = float(value)
            if not math.isfinite(value):
                raise ValueError(f"{name} must be finite")
        elif not isinstance(value, str) or not value.strip():
            raise ValueError(f"{name} must be a nonempty string")
        values[name] = value

    settings = Settings(**values)
    if not 1 <= settings.port <= 65535:
        raise ValueError("port must be between 1 and 65535")
    for name in (INT_FIELDS | FLOAT_FIELDS) - {"port"}:
        minimum = 0 if name in {"grace_period_s", "evidence_retry_delay_s", "evidence_retry_count"} else 1e-12
        if getattr(settings, name) < minimum:
            raise ValueError(f"{name} must be {'nonnegative' if minimum == 0 else 'positive'}")
    if settings.monitor_interval_s > settings.heartbeat_timeout_s:
        raise ValueError("monitor_interval_s must not exceed the heartbeat timeout")
    for name in ("log_server_url", "witness_url"):
        try:
            url = urlsplit(getattr(settings, name))
            valid = (url.scheme in {"http", "https"} and url.hostname and url.port != 0
                     and not url.username and not url.password and not url.query and not url.fragment)
        except ValueError as exc:
            raise ValueError(f"Invalid {name}") from exc
        if not valid:
            raise ValueError(f"{name} must be an HTTP(S) URL without credentials, query or fragment")
    return settings
