#!/usr/bin/env python3
"""Render the pinned OpenWrt SDK matrix for the packaging workflow (Python 3.11+)."""

import argparse
import json
import os
from pathlib import Path

MATRIX_PATH = Path(__file__).with_name("openwrt-sdk-matrix.json")
FIELDS = (
    "channel",
    "sdk_version",
    "format",
    "platform",
    "arch",
    "target",
    "subtarget",
    "archive",
    "sha256",
)


def load(path=MATRIX_PATH):
    return json.loads(path.read_text(encoding="utf-8"))


def render(data, selection):
    entries = data["entries"]
    if selection == "blocking":
        entries = [entry for entry in entries if entry["blocking"]]
    elif selection == "experimental":
        entries = [entry for entry in entries if not entry["blocking"]]
    if not entries:
        raise SystemExit(f"No SDK matrix entries for selection {selection}")
    return {"include": [{field: entry[field] for field in FIELDS} for entry in entries]}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--set",
        dest="selection",
        choices=("all", "blocking", "experimental"),
        default="blocking",
        help="Which entries to render",
    )
    parser.add_argument(
        "--output-key",
        help="Append the rendered matrix to $GITHUB_OUTPUT under this key instead of writing it to stdout",
    )
    parser.add_argument("--matrix", type=Path, default=MATRIX_PATH)
    args = parser.parse_args()

    rendered = render(load(args.matrix), args.selection)

    if args.output_key:
        output = os.environ.get("GITHUB_OUTPUT")
        if not output:
            raise SystemExit("--output-key requires GITHUB_OUTPUT")
        with open(output, "a", encoding="utf-8") as handle:
            handle.write(
                f"{args.output_key}={json.dumps(rendered, separators=(',', ':'))}\n"
            )
        return

    print(json.dumps(rendered, indent=2))


if __name__ == "__main__":
    main()
