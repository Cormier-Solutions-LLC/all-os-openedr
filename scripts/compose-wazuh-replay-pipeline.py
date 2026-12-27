#!/usr/bin/env python3
"""Append stable OpenEDR IDs to a copy of Wazuh's native alerts pipeline."""

import argparse
import json
from pathlib import Path
import sys


PROCESSORS = Path(__file__).resolve().parents[1] / "integrations/wazuh/openedr-native-replay-pipeline.json"


def compose(native, addition):
    processors = native.get("processors")
    if not isinstance(processors, list) or not all(isinstance(item, dict) for item in processors):
        raise ValueError("Expected a native Wazuh alerts pipeline definition")
    if not any(item.get("date_index_name", {}).get("field") == "timestamp" for item in processors):
        raise ValueError("The pipeline does not have native Wazuh date routing")
    tag = addition["script"]["tag"]
    tagged = [item for item in processors if any(
        isinstance(options, dict) and options.get("tag") == tag for options in item.values()
    )]
    if tagged:
        if tagged == [addition] and processors[-1] == addition:
            return native
        raise ValueError("The pipeline contains a different or misplaced OpenEDR replay processor")
    return {**native, "processors": [*processors, addition]}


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
