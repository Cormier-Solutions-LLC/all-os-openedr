"""Run after dotnet build -c Release, from this directory."""
import hashlib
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
    for marker in (b"fixture-private", b"fixture-read-only-manager-token", b"fixture-expired-manager-token"):
        assert marker not in p.stdout + p.stderr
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
from unittest.mock import patch
from check_summary import fixture, rows

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from all_os_openedr.manager import Manager
secret = "fixture-read-only-manager-token-12345"
with tempfile.TemporaryDirectory() as token_directory, ThreadingHTTPServer(("127.0.0.1", 0), Manager) as server:
    server.token_path = Path(token_directory) / "token"
    server.token_path.write_text(secret, encoding="ascii")
    server.index = index = fixture()
    index.search = lambda size: rows[:size]
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    origin = f"http://127.0.0.1:{server.server_port}"
    prior = os.environ.get("OPENEDR_MANAGER_TOKEN")
    try:
        os.environ["OPENEDR_MANAGER_TOKEN"] = secret
        assert call("events", origin) == call("inspect", "events.jsonl")
        assert call("status", origin, "007") == index.agent_summary("007", 25)
        assert call("query", origin, "007", "1") == index.agent_summary("007", 1)
        fleet = call("fleet", origin, "008,007")
        assert [(row["agentId"], row["healthFreshness"]) for row in fleet["agents"]] == [
            ("008", "unknown"), ("007", "stale")]
        single = call("status", origin, "007")
        for field in ("sensors", "forwarder", "integrityPolicy"):
            assert fleet["agents"][0][field] == "unknown"
            assert fleet["agents"][1][field] == single[field] != "unknown"
        with patch.object(index, "fleet_health", return_value={"schema": 1, "agents": [
            {key: value for key, value in fleet["agents"][1].items()
             if key not in {"sensors", "forwarder", "integrityPolicy"}}
        ]}):
            older = call("fleet", origin, "007")["agents"][0]
            assert older["sensors"] == older["forwarder"] == older["integrityPolicy"] == "unknown"
        assert [row["workspaceProtection"] for row in fleet["agents"]] == ["unknown", "kernel_rule_mismatch"]
        assert [row["nativeApprovals"] for row in fleet["agents"]] == ["unknown", "denied_approval_present"]
        assert [row["signedStops"] for row in fleet["agents"]] == ["unknown", "pending"]
        assert [row["localStops"] for row in fleet["agents"]] == ["unknown", "superseded"]
        assert [row["launchBroker"] for row in fleet["agents"]] == ["unknown", "filesystem_isolation_failed"]
        assert [row["intakeBroker"] for row in fleet["agents"]] == ["unknown", "broker_unavailable"]
        with patch.object(
            index, "fleet_health", return_value={"schema": 1, "agents": [
                {key: value for key, value in row.items()
                 if key not in {"workspaceProtection", "nativeApprovals", "signedStops", "localStops",
                                "launchBroker", "intakeBroker"}}
                for row in fleet["agents"]
            ]}
        ):
            assert all(row["workspaceProtection"] == row["nativeApprovals"]
                       == row["signedStops"] == row["localStops"]
                       == row["launchBroker"] == row["intakeBroker"] == "unknown"
                       for row in call("fleet", origin, "008,007")["agents"])
        for row in (dict(fleet["agents"][0], sensors="ready"),
                    dict(fleet["agents"][0], forwarder="connected"),
                    dict(fleet["agents"][0], integrityPolicy="enforcing"),
                    dict(fleet["agents"][1], sensors="fixture-private"),
                    dict(fleet["agents"][1], forwarder=["connected"]),
                    dict(fleet["agents"][1], integrityPolicy="fixture-private"),
                    dict(fleet["agents"][0], nativeApprovals="consistent"),
                    dict(fleet["agents"][1], nativeApprovals="fixture-private"),
                    dict(fleet["agents"][0], signedStops="pending"),
                    dict(fleet["agents"][1], signedStops="fixture-private"),
                    dict(fleet["agents"][0], localStops="pending"),
                    dict(fleet["agents"][1], localStops="fixture-private"),
                    dict(fleet["agents"][0], launchBroker="ready"),
                    dict(fleet["agents"][1], launchBroker="fixture-private"),
                    dict(fleet["agents"][0], intakeBroker="not_configured"),
                    dict(fleet["agents"][1], intakeBroker=["ready"])):
            with patch.object(index, "fleet_health", return_value={"schema": 1, "agents": [row]}):
                call("fleet", origin, row["agentId"], code=3)
        for selection in ("007,007", "007,,008", "007,all", ",".join(map(str, range(51)))):
            call("fleet", origin, selection, code=3)
        call("query", origin, "all", "25", code=3)
        call("query", origin, "007", "101", code=3)
        with tempfile.TemporaryDirectory() as tmp:
            health = Path(tmp) / "fleet.json"
            command = ("fleet-export", origin, "008,007", health)
            expected = {"schema": 1, "agents": [
                {k: v for k, v in row.items() if k != "agentId"} for row in fleet["agents"]]}
            preview = call(*command)
            assert not health.exists() and not preview["saved"] and preview["report"] == expected
            with patch.object(index, "fleet_health", return_value={"schema": 1, "agents": fleet["agents"][::-1]}):
                call(*command, "--apply", code=3)
                assert not health.exists()
            saved = call(*command, "--apply")
            assert saved == dict(preview, saved=True)
            assert json.loads(health.read_bytes()) == expected
            assert saved["sha256"] == hashlib.sha256(health.read_bytes()).hexdigest()
            call(*command, "--apply", code=4)
            assert json.loads(health.read_bytes()) == expected
            out = Path(tmp) / "evidence.json"
            export = ("export", origin, "007", "100", out)
            preview = call(*export)
            assert not out.exists() and not preview["saved"]
            saved = call(*export, "--apply")
            assert saved == dict(preview, saved=True)
            assert saved["sha256"] == hashlib.sha256(out.read_bytes()).hexdigest()
            assert json.loads(out.read_bytes()) == saved["report"] == index.agent_summary("007", 100)
            call(*export, "--apply", code=4)
            assert json.loads(out.read_bytes()) == saved["report"]
            index.rows = index.health = []
            empty = call("status", origin, "007")
            assert empty["agentVersion"] == empty["enrollment"] == empty["agentHealth"] == empty["telemetry"] == "unknown"
            assert empty["healthFreshness"] == "unknown"
            index.rows = rows
            index.agent = "008"
            call("status", origin, "007", code=5)
            index.health = [dict(rows[0], openedr_event="endpoint.protection_health")]
            call("fleet", origin, "007", code=5)
            def old_summary(*args):
                return {key: value for key, value in empty.items()
                        if key not in {"healthFreshness", "workspaceProtection", "nativeApprovals",
                                       "signedStops", "localStops", "launchBroker", "intakeBroker"}}

            index.agent_summary = old_summary
            assert call("status", origin, "007") == empty
            index.agent_summary = lambda *args: dict(empty, workspaceProtection="kernel_rule_mismatch")
            call("status", origin, "007", code=3)
            index.agent_summary = lambda *args: dict(empty, nativeApprovals="denied_approval_present")
            call("status", origin, "007", code=3)
            index.agent_summary = lambda *args: dict(empty, signedStops="pending")
            call("status", origin, "007", code=3)
            index.agent_summary = lambda *args: dict(empty, localStops="pending")
            call("status", origin, "007", code=3)
            index.agent_summary = lambda *args: dict(empty, launchBroker="ready")
            call("status", origin, "007", code=3)
            index.agent_summary = lambda *args: dict(empty, intakeBroker="not_configured")
            call("status", origin, "007", code=3)
            index.agent_summary = lambda *args: dict(empty, healthFreshness="fresh")
            call("status", origin, "007", code=3)
            index.agent_summary = lambda *args: dict(empty, agentHealth="fixture-private")
            call("status", origin, "007", code=3)
        os.environ["OPENEDR_MANAGER_TOKEN"] = "fixture-expired-manager-token-123456"
        call("events", origin, code=3)
        call("status", origin, "007", code=3)
    finally:
        if prior is None:
            os.environ.pop("OPENEDR_MANAGER_TOKEN", None)
        else:
            os.environ["OPENEDR_MANAGER_TOKEN"] = prior
        server.shutdown()
        thread.join()
