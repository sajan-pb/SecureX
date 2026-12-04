"""Portable subprocess helpers for lab services and source restart checks.

All children use the current interpreter and explicit configs. Readiness and
response waits have deadlines. Cleanup only stops children this helper started.
"""

from contextlib import contextmanager
import json
import os
from pathlib import Path
from queue import Queue, Empty
import subprocess
import sys
from threading import Thread
import time

import httpx

from securetrace.storage import write_new


REPO = Path(__file__).resolve().parents[3]


def child_environment():
    # Test/run configs are explicit; do not inherit unrelated service overrides.
    return {key: value for key, value in os.environ.items() if not key.startswith("SECURETRACE_")}


def write_config(path, values):
    lines = ["[service]"]
    for name, value in values.items():
        lines.append(f"{name} = {json.dumps(str(value) if isinstance(value, Path) else value)}")
    write_new(path, ("\n".join(lines) + "\n").encode())


def stop(process):
    if process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=5)


@contextmanager
def service_process(role, config, url, output, phase=1):
    with output.open("ab") as log:
        command = [sys.executable, str(REPO / f"scripts/start_{role}.py"), "--config", str(config)]
        if phase == 1:
            command.append("--phase1")
        process = subprocess.Popen(command,
                                   stdout=log, stderr=subprocess.STDOUT, env=child_environment())
        try:
            deadline = time.monotonic() + 15
            with httpx.Client(timeout=0.5, trust_env=False) as client:
                while True:
                    if process.poll() is not None:
                        raise RuntimeError(f"{role} exited; inspect {output}")
                    try:
                        response = client.get(url + "/health")
                        if response.status_code == 200 and response.json()["role"] == role:
                            break
                    except (httpx.HTTPError, ValueError, KeyError):
                        pass
                    if time.monotonic() > deadline:
                        raise RuntimeError(f"{role} readiness timed out; inspect {output}")
                    time.sleep(0.05)
            yield process
        finally:
            stop(process)


class AgentProcess:
    """Keep the actual CLI agent alive until the caller kills or closes it."""

    def __init__(self, config, source_id):
        self.process = subprocess.Popen(
            [sys.executable, str(REPO / "scripts/source_agent.py"), "--config", str(config), "--source-id", source_id],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True, encoding="utf-8", env=child_environment(),
        )
        self.responses = Queue()

        def read():
            for line in self.process.stdout:
                self.responses.put(line)
            self.responses.put(None)
        self.reader = Thread(target=read, daemon=True)
        self.reader.start()

    def command(self, value):
        self.process.stdin.write(json.dumps(value) + "\n")
        self.process.stdin.flush()
        try:
            line = self.responses.get(timeout=10)
        except Empty as exc:
            raise RuntimeError("Agent did not produce a committed response") from exc
        if line is None:
            raise RuntimeError("Agent exited: " + self.process.stderr.read())
        return json.loads(line)

    def kill(self):
        self.process.kill()
        self.process.wait(timeout=5)
        self.close()

    def close(self):
        stop(self.process)
        self.reader.join(timeout=5)
        for stream in (self.process.stdin, self.process.stdout, self.process.stderr):
            stream.close()
