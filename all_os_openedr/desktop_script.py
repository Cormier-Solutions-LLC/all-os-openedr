"""Collect one scoped script launch result for the Nautilus text dialog."""

import subprocess

from .launch_broker import OUTPUT_LIMIT, print_output


CLIENT = "/usr/bin/all-os-openedr-run"
CAPTURE_LIMIT = 4 * OUTPUT_LIMIT + 4096  # Allow UTF-8 expansion and the client's decision line.


def main(path):
    command = [CLIENT, "--interactive", "--ordinary-script", "--download", path]
    try:
        with subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                              stderr=subprocess.STDOUT) as client:
            output = client.stdout.read(CAPTURE_LIMIT + 1)
            truncated = len(output) > CAPTURE_LIMIT
            if truncated:
                client.stdout.close()
                client.kill()
            status = client.wait()
    except OSError:
        print("Could not run the installed All OS OpenEDR client.")
        return 0

    print_output(output[:CAPTURE_LIMIT].decode("utf-8", errors="replace"))
    if truncated:
        print("\nThe desktop capture stopped at its output limit.")
        print(f"Script client exit status {status}")
    else:
        print(f"\nScript exit status {status}")
    return 0
