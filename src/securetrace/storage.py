"""Write new local artifacts exclusively with restrictive permission requests.

Existing files are never replaced. POSIX modes restrict Mac files; Windows
accounts and directory ACLs must enforce equivalent isolation during setup.
These helpers do not provide role authorization, which arrives in Phase 4.
"""

import os
from pathlib import Path


def make_private_dir(path: Path) -> None:
    """Create missing directories with mode 0700; leave existing directories alone."""
    if path.is_dir():
        return
    make_private_dir(path.parent)
    path.mkdir(mode=0o700, exist_ok=True)


def write_new(path: Path, content: bytes) -> None:
    """Create a mode-0600 file exclusively, so reruns cannot overwrite secrets."""
    make_private_dir(path.parent)
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "wb") as handle:
        handle.write(content)
