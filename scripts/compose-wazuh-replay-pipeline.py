#!/usr/bin/env python3
"""Add replay fingerprints to a copy of Wazuh's native alerts pipeline."""

import argparse
import json
from pathlib import Path
import sys


PROCESSORS = Path(__file__).resolve().parents[1] / "integrations/wazuh/openedr-native-replay-pipeline.json"


def compose(native, addition):
    processors = native.get("processors")
    if not isinstance(processors, list) or not all(isinstance(item, dict) for item in processors):
        raise ValueError("Expected a native Wazuh alerts pipeline definition")
    parsers = [index for index, item in enumerate(processors)
               if item.get("json", {}).get("field") == "message"
               and item["json"].get("add_to_root") is True]
    routes = [index for index, item in enumerate(processors)
              if item.get("date_index_name", {}).get("field") == "timestamp"]
    removals = [index for index, item in enumerate(processors)
                if item.get("remove", {}).get("field") == "message"]
    if (len(parsers) != 1 or len(routes) != 1 or len(removals) != 1
            or not parsers[0] < routes[0] < removals[0]):
        raise ValueError("Expected native Wazuh message parsing, date routing and message removal in order")
    insertion = removals[0]
    tag = addition["fingerprint"]["tag"]
    tagged = [index for index, item in enumerate(processors) if any(
        isinstance(options, dict) and options.get("tag") == tag for options in item.values()
    )]
    if tagged:
        if tagged == [insertion - 1] and processors[insertion - 1] == addition:
            return native
        raise ValueError("The pipeline contains a different or misplaced OpenEDR replay processor")
    return {**native, "processors": [*processors[:insertion], addition, *processors[insertion:]]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("definition", type=Path, help="Backed-up native pipeline JSON")
    parser.add_argument("--pipeline-id", help="Select the named definition from an ingest API response")
    args = parser.parse_args()
    try:
        native = json.loads(args.definition.read_text(encoding="utf-8"))
        if args.pipeline_id is not None:
            native = native[args.pipeline_id]
        addition, = json.loads(PROCESSORS.read_text(encoding="utf-8"))["processors"]
        result = compose(native, addition)
    except (AttributeError, KeyError, OSError, TypeError, ValueError) as error:
        parser.error(str(error))
    json.dump(result, sys.stdout, indent=2)
    print()


if __name__ == "__main__":
    main()
