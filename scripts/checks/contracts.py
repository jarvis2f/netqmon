"""Check repository-local agent navigation and package versions (Python 3.11+)."""
import json
import re
import subprocess
import sys
import tomllib
from pathlib import Path


def versions():
    expected = tomllib.loads(Path("Cargo.toml").read_text())["workspace"]["package"]["version"]
    for name in ("netqmon", "luci-app-netqmon"):
        path = Path(f"packaging/openwrt/{name}/Makefile")
        declarations = re.findall(r"^PKG_VERSION:=(.*)$", path.read_text(), re.M)
        if declarations != [expected]:
            yield f"{path}: expected PKG_VERSION:={expected}"
    path = Path("apps/controller-ui/package.json")
    if json.loads(path.read_text())["version"] != expected:
        yield f"{path}: expected {expected}"


def documentation():
    scopes = [Path(p) for p in ("AGENTS.md", "apps/controller-ui/AGENTS.md")]
    scopes += list(Path("crates").glob("*/AGENTS.md"))
    scopes += list(Path("bpf").glob("AGENTS.md")) + list(Path("packaging/openwrt").glob("AGENTS.md"))
    names = subprocess.check_output(["git", "ls-files", "--cached", "--others", "--exclude-standard", "-z", "*.md"])
    files = {Path(name) for name in names.decode().split("\0") if name and not name.startswith("crates/libbpf-sys/")}
    targets = set()
    for rule in re.findall(r"^([a-z][a-z0-9 -]*):", Path("Makefile").read_text(), re.M):
        targets.update(rule.split())
    for file in sorted(files):
        if not file.is_file():
            continue  # A tracked manual can be deleted by the current change.
        body = file.read_text()
        for example in re.findall(r"(?:^`?|`)make ([a-z][a-z-]+)(?:`|$)", body, re.M):
            if example not in targets:
                yield f"{file}: unknown make target {example}"
        for target in re.findall(r"\[[^\]\n]*\]\(([^ )\n]+)\)", body):
            path = target.split("#")[0]
            if path and "://" not in path and not (file.parent / path).exists():
                yield f"{file}: missing link {target}"
        if file.name == "SKILL.md" and not body.startswith(f"---\nname: {file.parent.name}\ndescription: "):
            yield f"{file}: skill identity mismatch"
    for scope in scopes:
        entry = scope.with_name("CLAUDE.md")
        if entry.read_text().strip() != "@AGENTS.md":
            yield f"{entry}: expected @AGENTS.md"


if __name__ == "__main__":
    errors = list(documentation() if sys.argv[1] == "docs" else versions())
    for error in errors:
        print(error, file=sys.stderr)
    sys.exit(bool(errors))
