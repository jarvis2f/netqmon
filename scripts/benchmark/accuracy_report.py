#!/usr/bin/env python3
"""Score labeled replay against the collector's paginated flow query."""
import argparse
import csv
import json
from collections import Counter, defaultdict
from pathlib import Path
from urllib.parse import urlencode
from urllib.request import urlopen


def load_labels(path):
    with path.open(newline="") as handle:
        rows = list(csv.DictReader(handle))
    labels = {
        (row["client_ip"], int(row["client_port"])): (row["session_id"], row["expected_application_id"])
        for row in rows
    }
    if not rows or len(labels) != len(rows) or len({session for session, _ in labels.values()}) != len(rows):
        raise ValueError("labels must include unique session IDs and client tuples")
    return labels


def query_flows(base_url):
    params = {"limit": 200}
    cursors = set()
    while True:
        with urlopen(f"{base_url.rstrip('/')}/internal/flows?{urlencode(params)}", timeout=30) as response:
            page = json.load(response)
        yield from page["data"]
        cursor = page["pagination"]["next_cursor"]
        if not cursor:
            break
        if cursor in cursors:
            raise ValueError("collector repeated a pagination cursor")
        cursors.add(cursor)
        params["cursor"] = cursor


def score(labels, flows, top_n):
    predictions = {}
    unmatched_flows = 0
    for flow in flows:
        label = labels.get((flow["client_ip"], flow["client_port"]))
        if label is None:
            unmatched_flows += 1
            continue
        session, _ = label
        if session in predictions:
            raise ValueError(f"multiple flow rows for session {session}; use a fresh collector")
        predictions[session] = flow["application"]
    misses = defaultdict(Counter)
    correct = classified = unknown = missing = 0
    for session, expected in labels.values():
        actual = predictions.get(session)
        if session not in predictions:
            missing += 1
        elif not actual or actual == "unknown" or actual.startswith("protocol:"):
            unknown += 1
        else:
            classified += 1
        if actual == expected:
            correct += 1
        else:
            misses[expected][actual or ("<missing>" if session not in predictions else "<unknown>")] += 1
    total = len(labels)
    return {
        "total": total,
        "classified": classified,
        "unknown": unknown,
        "missing": missing,
        "unmatched_flows": unmatched_flows,
        "unknown_rate": unknown / total,
        "top1_correct": correct,
        "top1_accuracy": correct / total,
        "confusions": {
            expected: dict(sorted(counts.items(), key=lambda item: (-item[1], item[0]))[:top_n])
            for expected, counts in sorted(misses.items())
        },
        "predictions": predictions,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--labels", type=Path, required=True)
    parser.add_argument("--collector", required=True, help="collector internal HTTP base URL")
    parser.add_argument("--top-n", type=int, default=5)
    parser.add_argument("--compare", type=Path, help="previous JSON accuracy report for the same labels")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if args.top_n < 1:
        parser.error("--top-n must be positive")
    labels = load_labels(args.labels)
    report = score(labels, query_flows(args.collector), args.top_n)
    if args.compare:
        previous = json.loads(args.compare.read_text())["predictions"]
        differences = [
            session for session, _ in labels.values()
            if session not in previous or session not in report["predictions"]
            or previous[session] != report["predictions"][session]
        ]
        report["comparison"] = {
            "differences": len(differences),
            "agreement": 1 - len(differences) / len(labels),
            "different_session_ids": differences,
        }
    result = json.dumps(report, indent=2, sort_keys=True) + "\n"
    if args.output:
        args.output.write_text(result)
    else:
        print(result, end="")
    return int(bool(report["missing"] or report["unmatched_flows"]))


if __name__ == "__main__":
    raise SystemExit(main())
