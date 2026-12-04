"""Open private SQLite files with durable transactions and deterministic closing.

FULL synchronous commits persist counters and signed messages together. An
aborted transaction is rolled back. This cannot protect a deleted state file.
"""

from contextlib import contextmanager
from pathlib import Path
import sqlite3

from securetrace.storage import write_new


@contextmanager
def database(path: Path):
    path = Path(path)
    try:
        write_new(path, b"")
    except FileExistsError:
        pass
    connection = sqlite3.connect(path, timeout=10)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA synchronous=FULL")
    try:
        with connection:
            yield connection
    finally:
        connection.close()
