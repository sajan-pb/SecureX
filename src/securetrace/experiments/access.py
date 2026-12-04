"""Enforce explicit file capabilities during trusted in-process verification.

Python audit hooks reject file opens/SQLite connections outside the allowlist,
including pathlib/os.open and symlink escapes. This prevents harness truth leaks
in our trusted verifier code; it is not an OS sandbox for hostile native code.
No truth path, source private key or expected outcome is a verifier capability.
"""

from contextlib import contextmanager
from contextvars import ContextVar
import os
from pathlib import Path
import sys


_ACTIVE = ContextVar('securetrace_verifier_file_capabilities', default=None)


def _audit(event, args):
    policy = _ACTIVE.get()
    if policy is None or event not in ('open','sqlite3.connect'):
        return
    raw = args[0]
    if isinstance(raw, int):
        # Witness database creation can wrap a newly created fd. Pure artifact
        # verifiers are never handed descriptors and cannot open arbitrary ones.
        if policy['writable']:
            return
        raise PermissionError('Verifier has no descriptor capability')
    path = Path(os.fsdecode(raw)).resolve()
    writable = any(path == root or path.is_relative_to(root) for root in policy['writable'])
    mode = args[1] if event == 'open' else None
    flags = args[2] if event == 'open' else 0
    writing = (event == 'sqlite3.connect' or
               (isinstance(mode, str) and any(c in mode for c in 'wax+')) or
               (isinstance(flags, int) and flags & (os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC)))
    permitted = writable or (not writing and path in policy['readable'])
    policy['opens'].append({'path': str(path), 'write': bool(writing), 'permitted': permitted})
    if not permitted:
        raise PermissionError(f'Verifier file capability denied: {path.name}')


sys.addaudithook(_audit)


@contextmanager
def verifier_files(*, readable=(), writable=()):
    policy = {'readable': {Path(p).resolve() for p in readable},
              'writable': tuple(Path(p).resolve() for p in writable), 'opens': []}
    token = _ACTIVE.set(policy)
    try:
        yield policy
    finally:
        _ACTIVE.reset(token)
