#!/usr/bin/env python3
"""Verify exact native Wazuh alert delivery with the scoped OpenEDR reader."""

import argparse
from datetime import datetime
import json
import os
from pathlib import Path
import re
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from all_os_openedr.manager import COMMON_FIELDS, EVENT_ORDER, EVENT_SCOPE, Index, agent_record


def verify(index, agent_id, event_id, rule_id):
    filters = {
        "agent.id": agent_id,
        "data.openedr_event_id": event_id,
        "rule.id": rule_id,
    }
    found = index.execute({
        "size": 1,
        "query": {"bool": {"filter": [EVENT_SCOPE, *({"term": {field: value}} for field, value in filters.items())]}},
        "sort": [EVENT_ORDER],
        "_source": ["agent.id", "rule.id", "timestamp",
                    *(f"data.{field}" for field in (*COMMON_FIELDS, "openedr_event_id", "openedr_observed_at"))],
    })
    if not found:
        return None
    source, = found
    data = agent_record(source, agent_id)
    if data["openedr_event_id"] != event_id or str(source["rule"]["id"]) != rule_id:
        raise ValueError("Indexer returned a different alert")
    observed, alerted = data["openedr_observed_at"], source["timestamp"]
    if any(datetime.fromisoformat(stamp).tzinfo is None for stamp in (observed, alerted)):
        raise ValueError("Indexer returned an alert without qualified timestamps")
    return {
        "agentId": agent_id, "eventId": event_id, "event": data["openedr_event"], "ruleId": rule_id,
        "observedAt": observed, "alertedAt": alerted,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--agent-id", required=True, help="Wazuh agent ID, including any leading zeros")
    parser.add_argument("--event-id", required=True, help="Exact OpenEDR event ID from the endpoint record")
    parser.add_argument("--rule-id", required=True, help="Expected Wazuh rule ID")
    args = parser.parse_args()
    if not re.fullmatch(r"[0-9]{1,16}", args.agent_id) or not re.fullmatch(r"[0-9]{1,16}", args.rule_id):
        parser.error("Agent and rule IDs must be numeric")
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}", args.event_id):
        parser.error("Use the exact OpenEDR event ID")
    prefix = os.environ.setdefault("OPENSEARCH_INDEX_PREFIX", "wazuh-alerts-4.x")
    if prefix != "wazuh-alerts-4.x" and not prefix.startswith("wazuh-alerts-4.x-"):
        parser.error("Use a native Wazuh alert index prefix")
    try:
        result = verify(Index(), args.agent_id, args.event_id, args.rule_id)
    except (KeyError, TypeError, ValueError, OSError) as error:
        print(f"Unable to verify indexed Wazuh delivery. {error}", file=sys.stderr)
        return 2
    if result is None:
        print("No indexed Wazuh alert matched the supplied agent, event and rule IDs.", file=sys.stderr)
        return 1
    print(json.dumps(result))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
