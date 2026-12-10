"""A lock on an open file that goes with the process, on every platform the service and its
tests run on (8 December 2026: the automated checks on Windows stopped at `import fcntl`, a
module Unix alone has). On Unix the whole file is locked with flock; on Windows the first byte
is locked with the C runtime's locking call, which is what the operating system offers. Either
way a second process that tries the lock gets OSError at once, without waiting, and a process
that ends, by crash or otherwise, leaves no lock behind."""

from __future__ import annotations

import os
from typing import IO


def try_lock(handle: IO) -> None:
    """Take the lock on this open file without waiting; OSError when another process holds it."""
    if os.name == "nt":
        import msvcrt
        handle.seek(0)
        msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
    else:
        import fcntl
        fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)


def unlock(handle: IO) -> None:
    """Let the lock go (closing the file lets it go too)."""
    if os.name == "nt":
        import msvcrt
        handle.seek(0)
        msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)
    else:
        import fcntl
        fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
