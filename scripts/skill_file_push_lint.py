#!/usr/bin/env python3
"""Reject hand-rolled Incus binary pushes in Claude and Codex skills."""

from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SKILL_DIRS = (Path(".claude/skills"), Path(".codex/skills"))
_FORBIDDEN = re.compile(
    r"\bincus(?:\s+--?[A-Za-z0-9][A-Za-z0-9-]*"
    r"(?:=\S+|\s+(?!file\b)(?!-)[^\s;|&]+)?)*\s+file\s+push\b",
    re.IGNORECASE,
)


def _iter_logical_lines(text: str) -> list[tuple[int, str]]:
    """Collapse backslash-newline continuations while keeping start line numbers."""
    physical = text.splitlines()
    logical: list[tuple[int, str]] = []
    idx = 0
    while idx < len(physical):
        start_line = idx + 1
        buf = physical[idx]
        while buf.endswith("\\") and idx + 1 < len(physical):
            idx += 1
            buf = buf[:-1] + " " + physical[idx].lstrip()
        logical.append((start_line, buf))
        idx += 1
    return logical


def findings(root: Path = ROOT) -> list[str]:
    """Return skill-file locations that document or execute a manual binary push."""
    found: list[str] = []
    for rel_dir in SKILL_DIRS:
        skill_root = root / rel_dir
        if not skill_root.is_dir():
            found.append(f"{rel_dir}: skills directory is missing")
            continue
        scanned = 0
        for path in sorted(skill_root.rglob("*")):
            if not path.is_file() or "__pycache__" in path.parts:
                continue
            raw = path.read_bytes()
            if b"\x00" in raw:
                continue
            scanned += 1
            text = raw.decode("utf-8", errors="replace")
            for number, line in _iter_logical_lines(text):
                if _FORBIDDEN.search(line):
                    found.append(
                        f"{path.relative_to(root)}:{number}: {line.strip()}"
                    )
        if scanned == 0:
            found.append(f"{rel_dir}: no skill files found")
    return found


def main() -> int:
    matches = findings()
    if matches:
        print(
            "Skill lint: hand-rolled Incus binary pushes are forbidden:",
            file=sys.stderr,
        )
        print("\n".join(matches), file=sys.stderr)
        return 1
    print(
        "Skill lint: no hand-rolled Incus binary pushes (.claude/skills, .codex/skills)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
