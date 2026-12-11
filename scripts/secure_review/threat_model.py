"""Load the threat model a person wrote. It steers verification, so it must not come from the target."""

import hashlib
import os
import stat
from pathlib import Path

from . import intake, sanitize, secret_scan

MAX_BYTES = 4000


def load(name, target, state):
    """Return (text, SHA-256), or refuse."""
    path = Path(name)
    if not path.is_absolute():
        raise intake.UnsafeTarget("the threat model must be an absolute path")
    try:
        if path.is_symlink():
            raise intake.UnsafeTarget("the threat model must not be a symbolic link")
        path = path.resolve(strict=True)
        # O_NONBLOCK: opening a pipe must not hang before it can be rejected.
        descriptor = os.open(str(path), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(descriptor, "rb") as handle:
            if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
                raise intake.UnsafeTarget("the threat model must be a regular file")
            data = handle.read(MAX_BYTES + 1)
    except (OSError, RuntimeError):
        raise intake.UnsafeTarget("the threat model cannot be read")
    if intake.contains(target, path):
        raise intake.UnsafeTarget("the threat model is inside the target; write your own outside it")
    if state.exists() and intake.contains(state, path):
        raise intake.UnsafeTarget("the threat model is inside the report directory")
    if len(data) > MAX_BYTES:
        raise intake.UnsafeTarget("the threat model is larger than %d bytes" % MAX_BYTES)
    try:
        text = data.decode("utf-8").replace("\r\n", "\n").strip()
    except UnicodeDecodeError:
        raise intake.UnsafeTarget("the threat model is not UTF-8 text")
    if not text:
        raise intake.UnsafeTarget("the threat model is empty")
    if sanitize.HIDDEN.search(text):
        raise intake.UnsafeTarget("the threat model contains hidden characters")
    if secret_scan.has_known(text):
        raise intake.UnsafeTarget("the threat model looks like it holds a secret")
    if sanitize.INJECTION.search(text):
        raise intake.UnsafeTarget("the threat model contains text that tries to steer a reviewer")
    return text, hashlib.sha256(data).hexdigest()
