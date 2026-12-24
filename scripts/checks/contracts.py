"""Check repository-local agent navigation, doc hygiene, branch naming and package versions."""
from __future__ import annotations

import json
import re
import subprocess
import sys
from pathlib import Path

EXEMPT_BRANCHES = frozenset({"main", "benchmark-results"})
BRANCH_NAME_RE = re.compile(r"^(feat|fix|chore)/[a-z0-9][a-z0-9._-]*$")

DOC_LINT_IGNORE = "doc-lint-ignore"
MAX_PROSE_PARAGRAPH_CHARS = 1800
MAX_BILINGUAL_H2_DIFF = 2

FORBIDDEN_DOC_DIRS = frozenset({"agent-engineering"})
FORBIDDEN_DOC_NAMES = frozenset(
    {"audit.md", "progress.md", "validation.md", "exercises.json", "files.txt"}
)

STAGE_LOG_PATTERNS = (
    ("stage status wording", re.compile(r"\bremains?\s+(?:outstanding|incomplete)\b", re.I)),
    ("per-run validation note", re.compile(r"\b(?:not rerun after|did not count as passed|not establish full performance)\b", re.I)),
    ("benchmark host snapshot", re.compile(r"\b(?:zero-swap|2\s*v?CPU\s*/\s*1\s*GiB|15\s*minutes?\s*[×x]\s*3)\b", re.I)),
    ("single-run narrative", re.compile(r"\bin one [^\n.]{1,40}\brun\b", re.I)),
    ("batch ratio snapshot", re.compile(r"\b\d{1,3}(?:,\d{3})+/\d{1,3}(?:,\d{3})+\b")),
    ("beta version snapshot", re.compile(r"\bv\d+\.\d+\.\d+-beta\.\d+\b")),
    ("internal benchmark ticket id", re.compile(r"\bTB-\d+\b")),
    (
        "Chinese stage status / benchmark snapshot",
        re.compile(r"尚未生产就绪|请勿将其视为生产就绪|验证仍不完整|仍待完成|零\s*swap|15\s*分钟\s*[×x]\s*3"),
    ),
)


def versions():
    import tomllib

    expected = tomllib.loads(Path("Cargo.toml").read_text())["workspace"]["package"]["version"]
    for name in ("netqmon", "luci-app-netqmon"):
        path = Path(f"packaging/openwrt/{name}/Makefile")
        declarations = re.findall(r"^PKG_VERSION:=(.*)$", path.read_text(), re.M)
        if declarations != [expected]:
            yield f"{path}: expected PKG_VERSION:={expected}"
    path = Path("apps/controller-ui/package.json")
    if json.loads(path.read_text())["version"] != expected:
        yield f"{path}: expected {expected}"


def is_durable_doc(path: Path) -> bool:
    return path == Path("README.md") or (path.parts and path.parts[0] == "docs" and path.suffix == ".md")


def check_forbidden_doc_paths(paths):
    for path in sorted(paths):
        if not path.parts or path.parts[0] != "docs":
            continue
        if any(part in FORBIDDEN_DOC_DIRS for part in path.parts[1:-1]):
            yield f"{path}: process ledger directory is not allowed in docs/ (record in PR or CI summary)"
        elif path.name in FORBIDDEN_DOC_NAMES:
            yield f"{path}: process ledger file is not allowed in docs/ (record in PR or CI summary)"


def check_doc_hygiene(path: Path, body: str):
    if not is_durable_doc(path):
        return
    in_fence = False
    para_lines = []
    para_start = 0
    para_ignored = False

    def flush_paragraph():
        nonlocal para_lines, para_start, para_ignored
        if para_lines and not para_ignored:
            text = " ".join(para_lines)
            if len(text) > MAX_PROSE_PARAGRAPH_CHARS:
                yield (
                    f"{path}:{para_start}: prose paragraph exceeds {MAX_PROSE_PARAGRAPH_CHARS} chars "
                    f"({len(text)}); split or move run logs to PR description"
                )
        para_lines = []
        para_start = 0
        para_ignored = False

    for lineno, raw in enumerate(body.splitlines(), 1):
        stripped = raw.strip()
        if stripped.startswith("```"):
            yield from flush_paragraph()
            in_fence = not in_fence
            continue
        if in_fence:
            continue

        line_ignored = DOC_LINT_IGNORE in raw
        if not line_ignored:
            for label, pattern in STAGE_LOG_PATTERNS:
                match = pattern.search(raw)
                if match:
                    yield (
                        f"{path}:{lineno}: disallowed {label} ({match.group(0)!r}); "
                        "record per-run evidence in PR description or CI summary"
                    )

        is_structural = (
            not stripped
            or stripped.startswith(("#", "|", "-", "*", ">", "<!--"))
            or re.match(r"^\d+\.\s", stripped)
        )
        if is_structural:
            yield from flush_paragraph()
        else:
            if not para_lines:
                para_start = lineno
            if line_ignored:
                para_ignored = True
            para_lines.append(stripped)

    yield from flush_paragraph()


def _count_h2(body: str) -> int:
    in_fence = False
    count = 0
    for line in body.splitlines():
        if line.strip().startswith("```"):
            in_fence = not in_fence
            continue
        if not in_fence and line.startswith("## "):
            count += 1
    return count


def check_bilingual_parity(file_bodies: dict[Path, str]):
    for path in sorted(file_bodies):
        if not (path.parts and path.parts[0] == "docs" and path.name.endswith(".zh-CN.md")):
            continue
        en_path = (
            Path("README.md")
            if path.name == "README.zh-CN.md"
            else path.with_name(path.name.replace(".zh-CN.md", ".md"))
        )
        if en_path not in file_bodies:
            continue
        en_h2 = _count_h2(file_bodies[en_path])
        zh_h2 = _count_h2(file_bodies[path])
        if abs(en_h2 - zh_h2) > MAX_BILINGUAL_H2_DIFF:
            yield (
                f"{path}: bilingual heading drift against {en_path} "
                f"(zh-CN has {zh_h2} '##' headings vs {en_h2})"
            )


def documentation():
    scopes = [Path(p) for p in ("AGENTS.md", "apps/controller-ui/AGENTS.md")]
    scopes += list(Path("crates").glob("*/AGENTS.md"))
    scopes += list(Path("bpf").glob("AGENTS.md")) + list(Path("packaging/openwrt").glob("AGENTS.md"))
    all_docs_raw = subprocess.check_output(
        ["git", "ls-files", "--cached", "--others", "--exclude-standard", "-z", "docs/"]
    )
    all_doc_paths = {Path(name) for name in all_docs_raw.decode().split("\0") if name and Path(name).is_file()}
    yield from check_forbidden_doc_paths(all_doc_paths)

    names = subprocess.check_output(["git", "ls-files", "--cached", "--others", "--exclude-standard", "-z", "*.md"])
    files = {Path(name) for name in names.decode().split("\0") if name and not name.startswith("crates/libbpf-sys/")}
    targets = set()
    for rule in re.findall(r"^([a-z][a-z0-9 -]*):", Path("Makefile").read_text(), re.M):
        targets.update(rule.split())
    file_bodies = {}
    for file in sorted(files):
        if not file.is_file():
            continue  # A tracked manual can be deleted by the current change.
        body = file.read_text()
        file_bodies[file] = body
        for example in re.findall(r"(?:^`?|`)make ([a-z][a-z-]+)(?:`|$)", body, re.M):
            if example not in targets:
                yield f"{file}: unknown make target {example}"
        for target in re.findall(r"\[[^\]\n]*\]\(([^ )\n]+)\)", body):
            path = target.split("#")[0]
            if path and "://" not in path and not (file.parent / path).exists():
                yield f"{file}: missing link {target}"
        if file.name == "SKILL.md" and not body.startswith(f"---\nname: {file.parent.name}\ndescription: "):
            yield f"{file}: skill identity mismatch"
        yield from check_doc_hygiene(file, body)
    yield from check_bilingual_parity(file_bodies)
    for scope in scopes:
        entry = scope.with_name("CLAUDE.md")
        if entry.read_text().strip() != "@AGENTS.md":
            yield f"{entry}: expected @AGENTS.md"


def check_branch_name(branch: str):
    if branch in EXEMPT_BRANCHES or BRANCH_NAME_RE.match(branch):
        return
    suggestion = re.sub(r"^(?:feature|features)/", "feat/", branch)
    suggestion = re.sub(r"^(?:bugfix|hotfix)/", "fix/", suggestion)
    hint = f" (e.g. git branch -m {suggestion})" if suggestion != branch and BRANCH_NAME_RE.match(suggestion) else ""
    yield (
        f"invalid branch name {branch!r}: must match feat/*, fix/* or chore/* "
        f"(lowercase [a-z0-9._-]){hint}"
    )


def current_branch() -> str | None:
    proc = subprocess.run(
        ["git", "symbolic-ref", "-q", "--short", "HEAD"],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        return None
    return proc.stdout.strip() or None


def branches(names: list[str]):
    targets = names
    if not targets:
        head = current_branch()
        if head is None:
            return
        targets = [head]
    for name in targets:
        yield from check_branch_name(name)


if __name__ == "__main__":
    mode = sys.argv[1]
    if mode == "docs":
        errors = list(documentation())
    elif mode == "versions":
        errors = list(versions())
    elif mode == "branch":
        errors = list(branches(sys.argv[2:]))
    else:
        print(f"unknown contracts mode: {mode}", file=sys.stderr)
        sys.exit(2)
    for error in errors:
        print(error, file=sys.stderr)
    sys.exit(bool(errors))
