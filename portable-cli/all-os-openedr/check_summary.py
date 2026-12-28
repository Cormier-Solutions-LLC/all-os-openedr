"""Offline contract for the manager and installed CLI. No cluster or credentials required."""
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from all_os_openedr.manager import FLEET_ROUTE, Index, SUMMARY_ROUTE

rows = [json.loads(line) for line in Path(__file__).with_name("events.jsonl").read_text().splitlines() if line]
stale_at = (datetime.now(timezone.utc) - timedelta(hours=1)).isoformat()
health = dict(rows[0], openedr_event="endpoint.protection_health", openedr_observed_at=stale_at,
              openedr_health_status="degraded", openedr_health_local="ready", openedr_health_sensors="ready",
              openedr_health_forwarder="state_stale", openedr_health_ima="enforcing",
              openedr_health_workspace="kernel_rule_mismatch",
              openedr_health_ima_approvals="denied_approval_present", openedr_health_signed_stops="pending",
              openedr_health_local_stops="superseded",
              openedr_health_broker="filesystem_isolation_failed", openedr_health_intake="broker_unavailable",
              openedr_host="fixture-private")


def latest_health(records, timestamp_filter):
    cutoff = datetime.fromisoformat(timestamp_filter["range"]["data.openedr_observed_at"]["lte"])
    eligible = [item for item in records if datetime.fromisoformat(item["openedr_observed_at"]) <= cutoff]
    return sorted(eligible, key=lambda item: datetime.fromisoformat(item["openedr_observed_at"]), reverse=True)[:1]


def fixture():
    index = Index.__new__(Index)

    def execute(query):
        filters = query["query"]["bool"]["filter"]
        assert filters[:2] == [{"term": {"agent.id": "007"}}, {"term": {"data.openedr_source": "all-os-openedr"}}]
        assert "data.openedr_host" not in query["_source"] and "*" not in query["_source"]
        if len(filters) == 4:
            assert filters[2] == {"term": {"data.openedr_event": "endpoint.protection_health"}}
            assert query["size"] == 1
            assert query["sort"] == [
                {"data.openedr_observed_at": {"order": "desc", "unmapped_type": "date"}},
                {"timestamp": {"order": "desc", "unmapped_type": "date"}},
            ]
            assert "data.openedr_health_ima_approvals" in query["_source"]
            assert "data.openedr_health_signed_stops" in query["_source"]
            assert "data.openedr_health_local_stops" in query["_source"]
            assert {"data.openedr_health_broker", "data.openedr_health_intake"} <= set(query["_source"])
            records = latest_health(index.health, filters[3])
        else:
            assert len(filters) == 2
            assert query["sort"] == [{"timestamp": {"order": "desc", "unmapped_type": "date"}}]
            records = index.rows[:query["size"]]
        return [{"agent": {"id": index.agent}, "data": item} for item in records]

    index.execute = execute
    index.rows = rows
    index.health = [health]
    index.agent = "007"

    def search_response(query):
        scope = query["query"]["bool"]["filter"]
        ids = scope[-1]["terms"]["agent.id"]
        assert query["size"] == 0
        assert scope[:2] == [{"term": {"data.openedr_source": "all-os-openedr"}},
                             {"term": {"data.openedr_event": "endpoint.protection_health"}}]
        group = query["aggs"]["agents"]
        assert group["filters"]["filters"] == {agent_id: {"term": {"agent.id": agent_id}} for agent_id in ids}
        top_hits = group["aggs"]["latest"]["top_hits"]
        assert top_hits["size"] == 1
        assert "data.openedr_host" not in top_hits["_source"]
        assert "data.openedr_health_ima_approvals" in top_hits["_source"]
        assert "data.openedr_health_signed_stops" in top_hits["_source"]
        assert "data.openedr_health_local_stops" in top_hits["_source"]
        assert {"data.openedr_health_broker", "data.openedr_health_intake"} <= set(top_hits["_source"])
        assert top_hits["sort"] == [
            {"data.openedr_observed_at": {"order": "desc", "unmapped_type": "date"}},
            {"timestamp": {"order": "desc", "unmapped_type": "date"}},
        ]
        buckets = {}
        eligible = latest_health(index.health, scope[2])
        for agent_id in ids:
            hits = [{"_source": {"agent": {"id": index.agent}, "data": item}} for item in eligible
                    if agent_id == "007"]
            buckets[agent_id] = {"latest": {"hits": {"hits": hits}}}
        return {"aggregations": {"agents": {"buckets": buckets}}}

    index.search_response = search_response
    return index


if __name__ == "__main__":
    for limit in ("0", "101", "1&limit=2", "-2", ""):
        assert not SUMMARY_ROUTE.fullmatch("/v1/agents/007/summary?limit=" + limit)
    assert not SUMMARY_ROUTE.fullmatch("/v1/agents/all/summary?limit=10")
    index = fixture()
    assert not FLEET_ROUTE.fullmatch("/v1/fleet/health?agents=all")
    assert not FLEET_ROUTE.fullmatch("/v1/fleet/health?agents=" + ",".join(str(agent_id) for agent_id in range(51)))
    report = index.fleet_health(["008", "007"])
    assert [agent["agentId"] for agent in report["agents"]] == ["008", "007"]
    assert [agent["healthFreshness"] for agent in report["agents"]] == ["unknown", "stale"]
    assert [agent["workspaceProtection"] for agent in report["agents"]] == ["unknown", "kernel_rule_mismatch"]
    assert [agent["nativeApprovals"] for agent in report["agents"]] == ["unknown", "denied_approval_present"]
    assert [agent["signedStops"] for agent in report["agents"]] == ["unknown", "pending"]
    assert [agent["localStops"] for agent in report["agents"]] == ["unknown", "superseded"]
    assert [agent["launchBroker"] for agent in report["agents"]] == ["unknown", "filesystem_isolation_failed"]
    assert [agent["intakeBroker"] for agent in report["agents"]] == ["unknown", "broker_unavailable"]
    assert "fixture-private" not in json.dumps(report)
    report = index.agent_summary("007", 100)
    assert report["agentHealth"] == "degraded" and report["forwarder"] == "state_stale"
    assert report["healthFreshness"] == "stale" and report["reportedAt"] == stale_at
    assert report["nativeApprovals"] == "denied_approval_present"
    assert report["signedStops"] == "pending"
    assert report["localStops"] == "superseded"
    assert report["launchBroker"] == "filesystem_isolation_failed" and report["intakeBroker"] == "broker_unavailable"
    assert report["gaps"] == report["duplicates"] == report["observations"] == 1
    assert report["telemetry"] == "incomplete" and "fixture-private" not in json.dumps(report)
    index.health = [dict(health, openedr_health_ima="fixture-private")]
    assert index.agent_summary("007", 1)["integrityPolicy"] == "unknown"
    assert index.agent_summary("007", 1)["workspaceProtection"] == "kernel_rule_mismatch"
    index.health = [dict(health, openedr_health_workspace="fixture-private")]
    assert index.agent_summary("007", 1)["workspaceProtection"] == "unknown"
    older_report = dict(health)
    del older_report["openedr_health_ima_approvals"]
    del older_report["openedr_health_signed_stops"]
    del older_report["openedr_health_local_stops"]
    del older_report["openedr_health_broker"], older_report["openedr_health_intake"]
    for item in (older_report, dict(health, openedr_health_ima_approvals="fixture-private",
                                   openedr_health_signed_stops="fixture-private",
                                   openedr_health_local_stops="fixture-private",
                                   openedr_health_broker="fixture-private",
                                   openedr_health_intake=["ready", "fixture-private"])):
        index.health = [item]
        assert index.agent_summary("007", 1)["nativeApprovals"] == "unknown"
        assert index.fleet_health(["007"])["agents"][0]["nativeApprovals"] == "unknown"
        assert index.agent_summary("007", 1)["signedStops"] == "unknown"
        assert index.fleet_health(["007"])["agents"][0]["signedStops"] == "unknown"
        assert index.agent_summary("007", 1)["localStops"] == "unknown"
        assert index.fleet_health(["007"])["agents"][0]["localStops"] == "unknown"
        summary = index.agent_summary("007", 1)
        fleet = index.fleet_health(["007"])["agents"][0]
        assert summary["launchBroker"] == summary["intakeBroker"] == "unknown"
        assert fleet["launchBroker"] == fleet["intakeBroker"] == "unknown"
    now = datetime.now(timezone.utc)
    current = dict(health, openedr_observed_at=now.isoformat(), openedr_health_local="degraded",
                   openedr_health_ima_approvals="consistent", openedr_health_signed_stops="clear",
                   openedr_health_local_stops="pending",
                   openedr_health_broker="ready", openedr_health_intake="not_configured")
    future = dict(health, openedr_observed_at=(now + timedelta(hours=1)).isoformat())
    index.health = [health, future, current]
    report = index.agent_summary("007", 1)
    assert report["healthFreshness"] == "fresh" and report["reportedAt"] == current["openedr_observed_at"]
    assert report["localProtection"] == "degraded"
    assert report["nativeApprovals"] == "consistent"
    assert report["signedStops"] == "clear"
    assert report["localStops"] == "pending"
    fleet_agent = index.fleet_health(["007"])["agents"][0]
    assert fleet_agent["nativeApprovals"] == "consistent" and fleet_agent["healthFreshness"] == "fresh"
    assert fleet_agent["signedStops"] == "clear"
    assert fleet_agent["localStops"] == "pending"
    assert report["launchBroker"] == fleet_agent["launchBroker"] == "ready"
    assert report["intakeBroker"] == fleet_agent["intakeBroker"] == "not_configured"
    index.health = [future]
    assert index.agent_summary("007", 1)["healthFreshness"] == "unknown"
    index.health = []
    assert index.agent_summary("007", 1)["reportedAt"] is None
    index.agent = "008"
    try:
        index.agent_summary("007", 1)
    except ValueError:
        pass
    else:
        raise AssertionError("Wrong agent accepted")
