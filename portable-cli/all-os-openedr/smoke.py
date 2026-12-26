"""Run after dotnet build -c Release, from this directory."""
import json
import os
from pathlib import Path
import subprocess
import tempfile

dll = os.environ.get("CLI_DLL", "bin/Release/net11.0/all-os-openedr.dll")

def call(*args, code=0, human=False):
    flags = [] if human else ["--json", "--non-interactive"]
    entry = [os.environ["CLI_TOOL"]] if "CLI_TOOL" in os.environ else [os.getenv("DOTNET", "dotnet"), dll]
    p = subprocess.run([*entry, *args, *flags],
                       stdin=subprocess.DEVNULL, capture_output=True, timeout=45)
    assert p.returncode == code, (args, p.returncode, p.stdout, p.stderr)
    if human:
        if code:
            assert p.stderr.strip() and not p.stdout
        else:
            assert p.stdout.strip()
        return p.stdout.decode()
    doc = json.loads(p.stdout)
    assert doc["version"] == 1 and doc["product"] == "all-os-openedr"
    assert doc["ok"] == (code == 0)
    events = [json.loads(line) for line in p.stderr.splitlines()]
    if code:
        assert doc["error"]["code"] == code
    elif args[0] != "discover":
        assert events[0]["stage"] == "started" and events[-1]["stage"] == "completed"
    return doc["result"]

manifest = call("discover")
assert manifest["hostVersion"] == "1.0.0-local.2"
assert manifest["displayName"] == "All OS OpenEDR" and manifest["commandName"] == "all-os-openedr"
help_text = call("--help", human=True)
assert help_text.startswith(manifest["displayName"] + " - ") and "Cormier" not in help_text
assert manifest["commandName"] + " " + manifest["commands"][0]["name"] in help_text
commands = manifest["commands"]
assert commands[0]["name"] in call("--help", human=True)
example = [commands[0]["name"], *commands[0]["example"]]
result = call(*example)
call(*example, human=True)
call("missing-command", code=2)
call("missing-command", code=2, human=True)
assert not call("discover")["prompts"]
call(*example, "--apply", "--preview", code=2)
with tempfile.TemporaryDirectory() as tmp:
    bad = Path(tmp) / "invalid"
    bad.write_text("invalid")
    call(example[0], bad, *example[2:], code=3)


assert result["observations"] == 1 and result["duplicates"] == 1
assert result["telemetry"] == "incomplete"
assert call("inspect", "empty.jsonl")["telemetry"] == "unknown"


# Exercise the actual manager handler with a disposable read-only index.
from http.server import ThreadingHTTPServer
import sys
from threading import Thread
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from all_os_openedr.manager import Manager
rows = [json.loads(line) for line in Path("events.jsonl").read_text().splitlines() if line.strip()]
secret = "fixture-read-only-manager-token-12345"
with ThreadingHTTPServer(("127.0.0.1", 0), Manager) as server:
    server.authorization = ("Bearer " + secret).encode()
    server.index = SimpleNamespace(search=lambda size: rows[:size])
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    origin = f"http://127.0.0.1:{server.server_port}"
    prior = os.environ.get("OPENEDR_MANAGER_TOKEN")
    try:
        os.environ["OPENEDR_MANAGER_TOKEN"] = secret
        assert call("events", origin) == call("inspect", "events.jsonl")
        os.environ["OPENEDR_MANAGER_TOKEN"] = "fixture-expired-manager-token-123456"
        call("events", origin, code=3)
    finally:
        if prior is None:
            os.environ.pop("OPENEDR_MANAGER_TOKEN", None)
        else:
            os.environ["OPENEDR_MANAGER_TOKEN"] = prior
        server.shutdown()
        thread.join()
