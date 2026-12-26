"""Offline contract for the manager and installed CLI. No cluster or credentials required."""
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from all_os_openedr.manager import Index, SUMMARY_ROUTE

rows = [json.loads(line) for line in Path(__file__).with_name("events.jsonl").read_text().splitlines() if line]
health = dict(rows[0], openedr_event="endpoint.protection_health", openedr_observed_at="2026-10-05T12:00:00Z",
              openedr_health_status="degraded", openedr_health_local="ready", openedr_health_sensors="ready",
              openedr_health_forwarder="state_stale", openedr_health_ima="enforcing", openedr_host="fixture-private")


def fixture():
    index = Index.__new__(Index)

    def execute(query):
        filters = query["query"]["bool"]["filter"]
        assert filters[:2] == [{"term": {"agent.id": "007"}}, {"term": {"data.openedr_source": "all-os-openedr"}}]
        assert "data.openedr_host" not in query["_source"] and "*" not in query["_source"]
        if len(filters) == 3:
            assert filters[-1] == {"term": {"data.openedr_event": "endpoint.protection_health"}}
            assert query["size"] == 1
            records = index.health
        else:
            assert len(filters) == 2
            records = index.rows[:query["size"]]
        return [{"agent": {"id": index.agent}, "data": item} for item in records]

    index.execute = execute
    index.rows = rows
    index.health = [health]
    index.agent = "007"
    return index


if __name__ == "__main__":
    for limit in ("0", "101", "1&limit=2", "-2", ""):
        assert not SUMMARY_ROUTE.fullmatch("/v1/agents/007/summary?limit=" + limit)
    assert not SUMMARY_ROUTE.fullmatch("/v1/agents/all/summary?limit=10")
    index = fixture()
    report = index.agent_summary("007", 100)
    assert report["agentHealth"] == "degraded" and report["forwarder"] == "state_stale"
    assert report["gaps"] == report["duplicates"] == report["observations"] == 1
    assert report["telemetry"] == "incomplete" and "fixture-private" not in json.dumps(report)
    index.health = [dict(health, openedr_health_ima="fixture-private")]
    assert index.agent_summary("007", 1)["integrityPolicy"] == "unknown"
    index.health = []
    assert index.agent_summary("007", 1)["reportedAt"] is None
    index.agent = "008"
    try:
        index.agent_summary("007", 1)
    except ValueError:
        pass
    else:
        raise AssertionError("Wrong agent accepted")
