import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory


def compare(baseline, current, expected):
    result = subprocess.run(
        [sys.executable, sys.argv[1], baseline, current], capture_output=True, text=True,
    )
    assert "sensitive-value" not in result.stdout + result.stderr, result.returncode
    if expected is None:
        assert result.returncode == 2 and not result.stdout
    else:
        assert result.returncode == 0, result.stderr
        assert json.loads(result.stdout) == {"changes": expected}, result.stdout


with TemporaryDirectory() as directory:
    baseline = Path(directory) / "baseline.conf"
    current = Path(directory) / "current.conf"
    baseline.write_bytes(
        b"\xef\xbb\xbf[Service]\r\nEnvironment=sensitive-value \\\r\n"
        b"  ; ignored\r\nNEXT=value\r\n"
        b"ExecStart=\r\nExecStart=/bin/true\r\nTimeoutStopSec=5\r\n"
        b"WorkingDirectory=/var/lib/value\\\\\r\n[Unit]\r\nDescription=Example\r\n"
    )
    current.write_text(
        "# comment\n[Unit]\nDescription = Example\n[Service]\n"
        "Environment=sensitive-value  NEXT=value\n"
        "ExecStart=/bin/true\nExecStart=\nPrivateTmp=yes\n"
        "WorkingDirectory=/var/lib/value\\\\\n",
        encoding="utf-8",
    )
    compare(baseline, baseline, [])
    compare(baseline, current, [
        {"section": "Service", "directive": "ExecStart", "change": "changed"},
        {"section": "Service", "directive": "PrivateTmp", "change": "added"},
        {"section": "Service", "directive": "TimeoutStopSec", "change": "removed"},
    ])
    current.write_bytes(b"[Service]\n\xffsensitive-value")
    compare(baseline, current, None)
    current.write_bytes(b"[Service]\nsensitive-value")
    compare(baseline, current, None)
    current.write_bytes(b"[Service]\n" + b"x" * 1024 * 1024)
    compare(baseline, current, None)
    current.unlink()
    current.symlink_to(baseline)
    compare(baseline, current, None)
    current.unlink()
    os.mkfifo(current)
    compare(baseline, current, None)
