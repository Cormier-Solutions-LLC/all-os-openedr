"""Coordinate local Samba and NFS policy activation on one file server."""

import os
from contextlib import ExitStack, contextmanager
from pathlib import Path

from .evidence_log import exclusive_log


SHARE_POLICY_LOCK = Path("/run/all-os-openedr-share-policy.lock")


@contextmanager
def share_activation_lock():
    if os.geteuid() != 0:
        raise PermissionError("Run as root on the file server")
    with ExitStack() as activation:
        try:
            activation.enter_context(exclusive_log(SHARE_POLICY_LOCK, lock_path=SHARE_POLICY_LOCK))
        except BlockingIOError as error:
            raise ValueError("Another OpenEDR share policy activation is in progress") from error
        yield
