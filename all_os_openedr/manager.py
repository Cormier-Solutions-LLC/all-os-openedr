"""Read-only API for reviewing OpenEDR observations indexed by Wazuh."""

import base64
import hmac
import json
import os
import re
import ssl
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.error import URLError
from urllib.parse import urlencode, urlsplit
from urllib.request import HTTPRedirectHandler, HTTPSHandler, ProxyHandler, Request, build_opener

from .broker_health_states import REPORTED_BROKER_STATES
from .containment_records import (
    ACTIVITY_FIELDS, AUDIT_BOUNDARIES, AUDIT_LOSS_START, AUDIT_LOST,
    CONTAINMENT_EVENTS, CONTAINMENT_FIELDS, DECISION_EVENT,
    EVENT_FIELDS, MAX_ACTIVITY, activity_window,
)
from .process_tree import BOOT_ID, KERNEL_ORDER, MONOTONIC, containment_process_tree, positive_integer

CONTAINMENT_ROUTE = re.compile(r"/v1/containment/([0-9a-f]{32})")
PROCESSES_ROUTE = re.compile(r"/v1/containment/([0-9a-f]{32})/processes")
ACTIVITY_ROUTE = re.compile(r"/v1/containment/([0-9a-f]{32})/activity")
SUMMARY_ROUTE = re.compile(r"/v1/agents/([0-9]{1,16})/summary\?limit=([1-9][0-9]?|100)")
FLEET_ROUTE = re.compile(r"/v1/fleet/health\?agents=([0-9]{1,16}(?:,[0-9]{1,16}){0,49})")
MAX_RESPONSE = 1024 * 1024
HEALTH_MAX_AGE = timedelta(minutes=15)
HEALTH_CLOCK_SKEW = timedelta(minutes=1)
EVENT_SCOPE = {"term": {"data.openedr_source": "all-os-openedr"}}
EVENT_ORDER = {"timestamp": {"order": "desc", "unmapped_type": "date"}}
HEALTH_ORDER = [{"data.openedr_observed_at": {"order": "desc", "unmapped_type": "date"}}, EVENT_ORDER]
COMMON_FIELDS = ("openedr_source", "openedr_schema", "openedr_event")
HEALTH_SOURCE = ["agent.id", *(f"data.{field}" for field in (
    *COMMON_FIELDS, "openedr_observed_at", "openedr_health_status", "openedr_health_local",
    "openedr_health_broker", "openedr_health_intake",
    "openedr_health_forwarder", "openedr_health_sensors", "openedr_health_ima", "openedr_health_workspace",
    "openedr_health_ima_approvals", "openedr_health_signed_stops", "openedr_health_local_stops",
))]
STOP_STATES = ("clear", "pending", "superseded", "policy_unverified")


def health_filters(now):
    return [
        EVENT_SCOPE,
        {"term": {"data.openedr_event": "endpoint.protection_health"}},
        {"range": {"data.openedr_observed_at": {"lte": (now + HEALTH_CLOCK_SKEW).isoformat()}}},
    ]


def agent_record(source, agent_id):
    data = source.get("data", {})
    if (source.get("agent", {}).get("id") != agent_id
            or data.get("openedr_source") != "all-os-openedr"
            or str(data.get("openedr_schema")) != "1"
            or not isinstance(data.get("openedr_event"), str)):
        raise ValueError("Unexpected index record")
    return data


def health_report(source, agent_id, now):
    health = {}
    observed = None
    freshness = "unknown"
    if source is not None:
        health = agent_record(source, agent_id)
        if health["openedr_event"] != "endpoint.protection_health":
            raise ValueError("Unexpected health record")
        stamp = datetime.fromisoformat(health["openedr_observed_at"])
        if stamp.tzinfo is None or stamp > now + HEALTH_CLOCK_SKEW:
            raise ValueError("Invalid health timestamp")
        observed = stamp.astimezone(timezone.utc).isoformat()
        freshness = "stale" if now - stamp > HEALTH_MAX_AGE else "fresh"

    def status(name, allowed=("ready", "degraded")):
        value = health.get("openedr_health_" + name)
        return value if isinstance(value, str) and value in allowed else "unknown"

    return {
        "reportedAt": observed, "healthFreshness": freshness, "agentHealth": status("status"),
        "localProtection": status("local"), "sensors": status("sensors"),
        "launchBroker": status("broker", REPORTED_BROKER_STATES),
        "intakeBroker": status("intake", REPORTED_BROKER_STATES),
        "nativeApprovals": status("ima_approvals", (
                    "consistent", "denied_approval_present", "policy_unverified", "not_configured")),
        "signedStops": status("signed_stops", STOP_STATES),
        "localStops": status("local_stops", STOP_STATES),
        "workspaceProtection": status("workspace", (
                    "enforcing", "not_configured", "workspace_not_covered", "interpreter_not_covered",
                    "profile_not_enforced", "profile_unverified", "policy_unverified", "kernel_rule_mismatch")),
        "forwarder": status("forwarder", (
                    "connected", "disconnected", "pending", "state_stale",
                    "service_inactive", "service_unavailable", "state_invalid", "state_changing", "state_unavailable")),
        "integrityPolicy": status("ima", (
                    "enforcing", "intake_read_enforcing", "not_enforced", "approved_probe_failed",
                    "probes_unavailable", "probe_failed", "execution_volume_unavailable", "execution_volume_unconfigured",
                    "intake_read_required", "intake_read_unverified", "intake_read_probe_failed",
                    "intake_read_checks_incomplete", "intake_read_not_enforced")),
    }


class NoRedirects(HTTPRedirectHandler):
    def redirect_request(self, request, fp, code, msg, headers, newurl):
        return None


class Index:
    def __init__(self):
        url = urlsplit(os.environ["OPENSEARCH_URL"])
        if (url.scheme != "https" or not url.hostname or url.username is not None
                or url.path not in ("", "/") or url.query or url.fragment):
            raise ValueError("OPENSEARCH_URL must be an HTTPS origin")
        prefix = os.environ.get("OPENSEARCH_INDEX_PREFIX", "openedr-alerts-v1")
        if not re.fullmatch(r"[a-z0-9][a-z0-9.-]{0,95}", prefix):
            raise ValueError("Invalid OpenSearch index prefix")
        credentials = os.environ["OPENSEARCH_USERNAME"] + ":" + os.environ["OPENSEARCH_PASSWORD"]
        self.authorization = "Basic " + base64.b64encode(credentials.encode()).decode()
        self.base = f"https://{url.netloc}/{prefix}-*"
        context = ssl.create_default_context(cafile=os.environ.get("OPENSEARCH_CA_FILE"))
        self.client = build_opener(ProxyHandler({}), NoRedirects(), HTTPSHandler(context=context))

    def search(self, size, *, launch_id=None):
        fields = EVENT_FIELDS if launch_id is None else CONTAINMENT_FIELDS
        query = {
            "size": size,
            "_source": [f"data.{field}" for field in fields],
            "query": {"match_phrase": {"data.openedr_source": "all-os-openedr"}},
        }
        if launch_id is not None:
            query["query"] = {"bool": {"filter": [
                query["query"],
                {"term": {"data.openedr_containment_launch_id": launch_id}},
                {"terms": {"data.openedr_event": CONTAINMENT_EVENTS}},
            ]}}
            query["sort"] = [
                {"data.openedr_observed_at": {"order": "asc", "unmapped_type": "date"}},
                {"data.openedr_event": {"order": "desc", "unmapped_type": "keyword"}},
            ]
        elif size:
            query["sort"] = [{"timestamp": {"order": "desc", "unmapped_type": "date"}}]
        records = []
        for source in self.execute(query):
            event = source.get("data", {})
            if event.get("openedr_source") != "all-os-openedr":
                continue
            if launch_id is not None and (event.get("openedr_containment_launch_id") != launch_id
                                          or event.get("openedr_event") not in CONTAINMENT_EVENTS):
                continue
            records.append({field: event[field] for field in fields if field in event})
        return records

    def execute(self, query, *, timeout=3):
        payload = self.search_response(query, timeout=timeout)
        return [hit["_source"] for hit in payload["hits"]["hits"]]

    def search_response(self, query, *, timeout=3):
        options = urlencode({"allow_no_indices": "false", "allow_partial_search_results": "false"})
        request = Request(
            f"{self.base}/_search?{options}",
            data=json.dumps(query).encode(),
            headers={"Authorization": self.authorization, "Content-Type": "application/json"},
        )
        with self.client.open(request, timeout=timeout) as response:
            data = response.read(MAX_RESPONSE + 1)
        if len(data) > MAX_RESPONSE:
            raise ValueError("OpenSearch response exceeds size limit")
        payload = json.loads(data)
        shards = payload["_shards"]
        if (payload["timed_out"] is not False or type(shards["total"]) is not int
                or shards["total"] < 1 or type(shards["failed"]) is not int or shards["failed"] != 0):
            raise ValueError("OpenSearch search did not complete against the configured scope")
        return payload

    def agent_summary(self, agent_id, size):
        """Summarize a bounded event window and the latest separate health report."""
        now = datetime.now(timezone.utc)
        agent_filter = {"term": {"agent.id": agent_id}}
        query = {
            "size": size,
            "_source": ["agent.id", *(f"data.{field}" for field in (*COMMON_FIELDS, "openedr_event_id"))],
            "query": {"bool": {"filter": [agent_filter, EVENT_SCOPE]}},
            "sort": [EVENT_ORDER],
        }
        seen = set()
        duplicates = observations = gaps = 0
        for hit in self.execute(query):
            row = agent_record(hit, agent_id)
            event_id = row.get("openedr_event_id")
            if not isinstance(event_id, str) or not event_id.strip():
                raise ValueError("Missing event ID")
            if event_id in seen:
                duplicates += 1
                continue
            seen.add(event_id)
            observations += row["openedr_event"] == "process.observed"
            gaps += row["openedr_event"] == "process.stream_gap"

        latest = self.execute({
            "size": 1, "_source": HEALTH_SOURCE,
            "query": {"bool": {"filter": [agent_filter, *health_filters(now)]}},
            "sort": HEALTH_ORDER,
        })
        return {
            "schema": 1, "limit": size, "events": len(seen), "observations": observations,
            "duplicates": duplicates, "gaps": gaps,
            "telemetry": "incomplete" if gaps else "observed" if observations else "unknown",
            **health_report(latest[0] if latest else None, agent_id, now),
            # The indexed health event is not an authoritative enrollment or version record.
            "enrollment": "unknown", "agentVersion": "unknown",
        }

    def fleet_health(self, agent_ids):
        now = datetime.now(timezone.utc)
        payload = self.search_response({
            "size": 0,
            "query": {"bool": {"filter": [*health_filters(now), {"terms": {"agent.id": agent_ids}}]}},
            "aggs": {"agents": {
                "filters": {"filters": {agent_id: {"term": {"agent.id": agent_id}} for agent_id in agent_ids}},
                "aggs": {"latest": {"top_hits": {"size": 1, "_source": HEALTH_SOURCE, "sort": HEALTH_ORDER}}},
            }},
        })
        buckets = payload["aggregations"]["agents"]["buckets"]
        if buckets.keys() != set(agent_ids):
            raise ValueError("Unexpected fleet response")
        reports = []
        for agent_id in agent_ids:
            hits = buckets[agent_id]["latest"]["hits"]["hits"]
            if len(hits) > 1:
                raise ValueError("Unexpected fleet health records")
            reports.append({"agentId": agent_id, **health_report(hits[0]["_source"] if hits else None, agent_id, now)})
        return {"schema": 1, "agents": reports}

    def containment_activity(self, launch_id):
        result = {"launch_id": launch_id, "events": [], "truncated": False}
        session_field = "openedr_containment_audit_session"

        def search(fields, terms, size, ordered=False, filters=()):
            query = {
                "_source": ["agent.id", *(f"data.{field}" for field in fields)],
                "size": size,
                "query": {"bool": {"filter": [
                    {"term": {"data.openedr_source": "all-os-openedr"}},
                    *({"term": {field: value}} for field, value in terms.items()),
                    *filters,
                ]}},
            }
            if ordered:
                query["sort"] = KERNEL_ORDER
            return self.execute(query)

        fork_field = "openedr_containment_fork_after_ns"
        records = search(("openedr_host", "openedr_boot_id", "openedr_uid", session_field, fork_field), {
            "data.openedr_event": "executable.sandbox_created",
            "data.openedr_containment_launch_id": launch_id,
        }, 2)
        if len(records) != 1:
            return {**result, "status": "ambiguous_launch" if records else "creation_unavailable"}
        creation = records[0].get("data", {})
        agent = records[0].get("agent", {}).get("id")
        host, boot = creation.get("openedr_host"), creation.get("openedr_boot_id")
        uid = positive_integer(creation.get("openedr_uid"))
        session = creation.get(session_field)
        session = 0 if type(session) in (int, str) and session in (0, "0") else positive_integer(session)
        if (session is None or session >= 2**32 - 1 or uid is None or uid >= 2**32 - 1
                or not isinstance(agent, str) or not re.fullmatch(r"[0-9]{1,16}", agent)
                or not isinstance(host, str) or not 0 < len(host) <= 256
                or not isinstance(boot, str) or not BOOT_ID.fullmatch(boot)):
            return {**result, "status": "audit_session_unavailable"}
        scope = {
            "agent.id": agent, "data.openedr_host": host, "data.openedr_boot_id": boot,
            "data.openedr_uid": uid,
        }
        hits = search(ACTIVITY_FIELDS, {
            **scope, f"data.{session_field}": session,
            "data.openedr_event": "executable.sandbox_activity",
        }, MAX_ACTIVITY + 1, ordered=True)
        events = [hit.get("data", {}) for hit in hits]
        limited = any(event.get("openedr_containment_activity_result") == "limit_reached" for event in events)
        if positive_integer(creation.get(fork_field)) is not None:
            decisions = search((MONOTONIC,), {
                **scope, "data.openedr_event": DECISION_EVENT,
                "data.openedr_containment_launch_id": launch_id,
            }, 2)
            if len(decisions) == 1:
                window = activity_window(creation, decisions[0].get("data", {}))
                if window is not None:
                    start, end = window
                    markers = search((), scope, 1, filters=({"bool": {"minimum_should_match": 1, "should": [
                        {"bool": {"filter": [
                            {"terms": {"data.openedr_event": list(AUDIT_BOUNDARIES)}},
                            {"range": {f"data.{MONOTONIC}": {"gte": start, "lte": end}}},
                        ]}},
                        {"bool": {"filter": [
                            {"term": {"data.openedr_event": AUDIT_LOST}},
                            {"range": {f"data.{MONOTONIC}": {"gte": start}}},
                            {"range": {f"data.{AUDIT_LOSS_START}": {"gte": 1, "lte": end}}},
                        ]}},
                    ]}},))
                    if markers:
                        result.update(partial=True, coverage_interrupted=True)
        return {
            **result, "status": "observed" if events else "activity_unavailable",
            "truncated": limited or len(events) > MAX_ACTIVITY,
            "events": [
                {field: event[field] for field in ACTIVITY_FIELDS if field in event}
                for event in events if event.get("openedr_containment_activity_result") != "limit_reached"
            ][:MAX_ACTIVITY],
        }


def read_authorizations(path):
    # A request header is bounded at 64 KiB, so two usable tokens fit under this limit.
    limit = 128 * 1024
    with path.open("rb") as stream:
        contents = stream.read(limit + 1)
    tokens = tuple(line.strip() for line in contents.strip().split(b"\n"))
    if (len(contents) > limit or len(tokens) not in (1, 2) or len(set(tokens)) != len(tokens)
            or any(len(token) < 32 or any(byte < 33 or byte > 126 for byte in token) for token in tokens)):
        raise ValueError("Provide one or two distinct ASCII management tokens of at least 32 characters")
    return tuple(b"Bearer " + token for token in tokens)


class Manager(BaseHTTPRequestHandler):
    timeout = 5

    def log_message(self, format, *args):
        # Request paths and client-controlled values may contain sensitive data.
        pass

    def reply(self, status, payload=None):
        content = b"" if payload is None else json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(content)))
        self.end_headers()
        if content:
            self.wfile.write(content)

    def do_GET(self):
        if self.path == "/healthz":
            self.reply(200, {"status": "ok"})
            return
        containment = CONTAINMENT_ROUTE.fullmatch(self.path)
        processes = PROCESSES_ROUTE.fullmatch(self.path)
        activity = ACTIVITY_ROUTE.fullmatch(self.path)
        summary = SUMMARY_ROUTE.fullmatch(self.path)
        fleet = FLEET_ROUTE.fullmatch(self.path)
        if self.path not in ("/readyz", "/v1/events") and not (containment or processes or activity or summary or fleet):
            self.reply(404)
            return
        ready = self.path == "/readyz"
        try:
            authorizations = read_authorizations(self.server.token_path)
            if not ready:
                provided = self.headers.get("Authorization", "").encode("utf-8")
                authorized = False
                for expected in authorizations:
                    authorized |= hmac.compare_digest(provided, expected)
                if not authorized:
                    self.reply(401)
                    return
            if summary is not None:
                payload = self.server.index.agent_summary(summary[1], int(summary[2]))
            elif fleet is not None:
                agent_ids = fleet[1].split(",")
                if len(set(agent_ids)) != len(agent_ids):
                    self.reply(400)
                    return
                payload = self.server.index.fleet_health(agent_ids)
            elif activity is not None:
                payload = self.server.index.containment_activity(activity[1])
            elif processes is not None:
                payload = containment_process_tree(self.server.index, processes[1])
            elif containment is not None:
                payload = {"events": self.server.index.search(4, launch_id=containment[1])}
            else:
                events = self.server.index.search(0 if ready else 25)
                payload = {"status": "ready"} if ready else {"events": events}
        except (AttributeError, OSError, OverflowError, URLError, KeyError, TypeError, ValueError):
            self.reply(503, {"status": "unavailable"})
            return
        self.reply(200, payload)


def main():
    token_path = Path(os.environ["MANAGER_TOKEN_FILE"])
    read_authorizations(token_path)
    index = Index()
    with ThreadingHTTPServer(("0.0.0.0", 8080), Manager) as server:
        server.token_path = token_path
        server.index = index
        server.serve_forever()


if __name__ == "__main__":
    main()
