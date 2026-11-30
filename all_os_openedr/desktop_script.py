"""Collect one scoped script launch result for the Nautilus text dialog."""

import sys
from contextlib import redirect_stderr

from .launch_broker import client_main


def main(path, identity=None):
    arguments = ["--interactive", "--ordinary-script", "--download", path]
    if identity is not None:
        arguments.extend(("--terminal-selection", identity))
    # Own the connection in this process so canceling it also ends the broker session.
    with redirect_stderr(sys.stdout):
        status = client_main(arguments, input_enabled=False)
    print(f"\nScript exit status {status}")
    return 0
