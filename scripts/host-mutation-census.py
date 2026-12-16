#!/usr/bin/env python3
"""Fail-closed census of kernel-mutating Go test sources in guarded packages."""
from __future__ import annotations

import argparse
import os
import re
import sys
from pathlib import Path

# Required-guard packages whose package TestMain must begin with
# `testguard.ExitIfUnsafe()`. Every package here fails closed if its directory
# or TestMain guard is missing.
PACKAGES = (
    "pkg/cluster",
    "pkg/daemon",
    "pkg/dataplane",
    "pkg/dataplane/userspace",
    "pkg/flowexport",
    "pkg/lldp",
    "pkg/nftables",
    "pkg/ra",
    "pkg/routing",
    "pkg/snmp",
)
# Recursive discovery roots (#20211): every Go test file under these roots
# (including packages outside PACKAGES and nested subpackages) is scanned so
# host-mutating tests can never escape the census by living in an unlisted or
# nested directory.
SCAN_ROOTS = ("pkg", "cmd", "test")
SKIP_DIR_NAMES = frozenset({"testdata", "vendor"})
MARKERS = {
    "netlink": re.compile(
        r"\bnetlink\.(?:LinkAdd|LinkDel|LinkSet[A-Z]\w*|"
        r"Addr(?:Add|Del|Replace)|Route(?:Add|Del|Replace)|"
        r"Rule(?:Add|Del|Replace)|Neigh(?:Add|Del|Replace))\b"
    ),
    "nft": re.compile(
        r"\b(?:NewNetlinkInstaller|nftables\.New|gnft\.New)\s*\(|"
        r"(?:exec\.)?Command(?:Context)?\([^\n]*\"nft\"|"
        r"\.Install(?:HostInbound|Lo0|TransitBarrier|ArmedTransitFence)\s*\("
    ),
    # iproute2 CLI mutations in the textual dispatch shapes matched below:
    # exec.Command("ip", ...) / CommandContext(..., "ip", ...), the
    # run-helper form with its object immediately after "ip" (flag-between
    # forms such as run("ip", "-6", "addr", ...) are not matched), the
    # table form exec.Command("ip", args...), the LookPath-variable form
    # exec.Command(ip, ...), and embedded-shell mutation verbs (see
    # EMBEDDED_SHELL below). Sources using self-isolating
    # `unshare -rn bash -c` stay registered; package TestMain and
    # testguard-run remain the isolation backstop.
    "ip": re.compile(
        r"(?:exec\.)?Command(?:Context)?\(\s*\"ip\"|"
        r"\b\w+\(\s*\"ip\"\s*,\s*\"(?:link|addr|route|rule)\"|"
        r"\"ip\"\s*,\s*args\.\.\.|"
        r"(?:exec\.)?Command(?:Context)?\(\s*(?:ctx\s*,\s*)?ip\b"
    ),
    "bpf": re.compile(
        r"\b(?:ebpf\.(?:NewMap|NewMapWithOptions|NewProgram|"
        r"LoadCollection|LoadAndAssign)|unix\.SYS_BPF|BPF_MAP_CREATE)\b"
    ),
}

# Embedded-shell form: an `ip link/addr/route/rule add|set|del|replace|change`
# command anchored at a payload line start, but only inside a shell payload.
# A payload is a Go string literal whose decoded content contains a line
# starting with `set -e`, `set -eux`, or `set -x` — the shell-script opener
# used by the `bash -c` / `sh -c` cells in this tree. Comments, interpreted
# string literals (error substrings, `t.Fatalf` labels, single commands such
# as the operator-command expectation in linksetup tests), and prose never
# satisfy both conditions, so they do not create census rows on their own.
# Deliberately unmatched and relied on the TestMain/testguard-run backstop:
# flag-prefixed forms (`ip -6 route add`), long verbs (`delete`, `flush`),
# and other objects (`neigh`, `xfrm`, ...).
EMBEDDED_VERB = re.compile(
    r"(?m)^[ \t]*ip[ \t]+(?:link|addr|route|rule)[ \t]+"
    r"(?:add|set|del|replace|change)\b"
)
SHELL_OPENER = re.compile(r"(?m)^[ \t]*set[ \t]+-[a-zA-Z]*[ex][a-zA-Z]*(?:[ \t]|$)")


def _go_string_literals(text: str) -> list[str]:
    """Decoded contents of every Go string literal in *text*.

    Comments and rune literals are skipped so a backtick or quote inside
    them cannot open a phantom literal. Interpreted literals are returned
    with common escapes decoded; raw literals verbatim.
    """
    literals: list[str] = []
    i, n = 0, len(text)
    state = "code"
    buf: list[str] = []
    while i < n:
        c = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        if state == "code":
            if c == "/" and nxt == "/":
                state = "line_comment"
                i += 2
            elif c == "/" and nxt == "*":
                state = "block_comment"
                i += 2
            elif c == "`":
                state = "raw"
                buf = []
                i += 1
            elif c == '"':
                state = "interpreted"
                buf = []
                i += 1
            elif c == "'":
                state = "rune"
                i += 1
            else:
                i += 1
        elif state == "line_comment":
            if c == "\n":
                state = "code"
            i += 1
        elif state == "block_comment":
            if c == "*" and nxt == "/":
                state = "code"
                i += 2
            else:
                i += 1
        elif state == "raw":
            if c == "`":
                literals.append("".join(buf))
                state = "code"
            else:
                buf.append(c)
            i += 1
        elif state == "interpreted":
            if c == "\\" and nxt:
                buf.append({"n": "\n", "t": "\t", "r": "\r"}.get(nxt, nxt))
                i += 2
            elif c == '"':
                literals.append("".join(buf))
                state = "code"
                i += 1
            else:
                buf.append(c)
                i += 1
        else:  # rune literal
            if c == "\\":
                i += 2
            elif c == "'":
                state = "code"
                i += 1
            else:
                i += 1
    if state in ("raw", "interpreted"):
        literals.append("".join(buf))
    return literals


SHELL_OPENER_HINT = re.compile(r"set(?:[ \t]|\\t)+-[a-zA-Z]*[ex]")
GO_COMMENT_OR_LITERAL_RE = re.compile(
    r'"(?:[^"\\\n]|\\.)*"|`[^`]*`|\'(?:[^\'\\\n]|\\.)\'|//[^\n]*|/\*.*?\*/',
    re.S,
)
PER_TEST_ISOLATION_RE = re.compile(
    r'\btestguard\.EnterNewNetns\w*\s*\(|'
    r'(?:exec\.)?Command(?:Context)?\([^\n]*"unshare"|'
    r'"netns"\s*,\s*"add"|'
    r'\bunix\.CLONE_NEWNET\b|'
    r'\bnetns\.New\s*\('
)


def _strip_go_comments(text: str) -> str:
    """Replace `//` and `/* */` comments with spaces, preserving literals/newlines."""
    def _repl(match: re.Match[str]) -> str:
        token = match.group(0)
        if token.startswith("//") or token.startswith("/*"):
            return "".join("\n" if ch == "\n" else " " for ch in token)
        return token

    return GO_COMMENT_OR_LITERAL_RE.sub(_repl, text)


def has_embedded_shell_ip(text: str) -> bool:
    """True iff a shell payload literal in *text* runs an ip mutation."""
    if not SHELL_OPENER_HINT.search(text) or "ip" not in text:
        return False
    return any(
        SHELL_OPENER.search(literal) and EMBEDDED_VERB.search(literal)
        for literal in _go_string_literals(text)
    )


TESTMAIN = re.compile(
    r"(?ms)^func\s+TestMain\s*\([^)]*\)\s*\{(?P<body>.*?)^\}"
)


def _iter_test_sources(root: Path) -> list[Path]:
    """Recursively discover all `*_test.go` files under SCAN_ROOTS."""
    discovered: list[Path] = []
    for rel_root in SCAN_ROOTS:
        base = root / rel_root
        if not base.is_dir():
            continue
        for current, dirs, files in os.walk(base):
            dirs[:] = sorted(
                d for d in dirs if not d.startswith(".") and d not in SKIP_DIR_NAMES
            )
            current_path = Path(current)
            for name in sorted(files):
                if name.endswith("_test.go"):
                    discovered.append(current_path / name)
    return discovered


def _package_guard_kind(sources: list[Path]) -> tuple[str, list[str]]:
    """Inspect a package's TestMain bodies (comments stripped) and return (guard_kind, bodies)."""
    main_bodies: list[str] = []
    for source in sources:
        stripped = _strip_go_comments(source.read_text(encoding="utf-8"))
        main_bodies.extend(match.group("body") for match in TESTMAIN.finditer(stripped))
    if len(main_bodies) == 1:
        body = main_bodies[0].lstrip()
        if body.startswith("testguard.ExitIfUnsafe()"):
            return "exit-if-unsafe", main_bodies
        if re.search(r"\btestguard\.Run\s*\(", body):
            return "testguard-run", main_bodies
    return "none", main_bodies


def package_candidates(
    root: Path,
) -> tuple[dict[str, tuple[tuple[str, ...], str]], list[str]]:
    candidates: dict[str, tuple[tuple[str, ...], str]] = {}
    errors: list[str] = []
    sources_by_pkg: dict[str, list[Path]] = {}
    for source in _iter_test_sources(root):
        pkg = source.parent.relative_to(root).as_posix()
        sources_by_pkg.setdefault(pkg, []).append(source)

    # 1. Fail-closed checks for every required-guard package in PACKAGES.
    for package in PACKAGES:
        directory = root / package
        if not directory.is_dir():
            errors.append(f"missing guarded package directory: {package}")
            continue
        sources = sorted(directory.glob("*_test.go"))
        if not sources:
            errors.append(f"no Go test sources in guarded package: {package}")
            continue
        sources_by_pkg.setdefault(package, sources)
        guard_kind, main_bodies = _package_guard_kind(sources)
        if len(main_bodies) != 1:
            errors.append(
                f"{package}: expected one package TestMain, found {len(main_bodies)}"
            )
        elif guard_kind != "exit-if-unsafe":
            errors.append(
                f"{package}: TestMain must begin with testguard.ExitIfUnsafe()"
            )

    # 2. Scan every discovered Go test package recursively (including PACKAGES,
    #    unlisted packages, and nested subpackages).
    guarded_set = set(PACKAGES)
    for package, sources in sorted(sources_by_pkg.items()):
        if package in guarded_set:
            pkg_guard = "exit-if-unsafe"
            pkg_has_isolation = True
        else:
            pkg_guard, _ = _package_guard_kind(sources)
            pkg_has_isolation = pkg_guard in ("exit-if-unsafe", "testguard-run") or any(
                PER_TEST_ISOLATION_RE.search(_strip_go_comments(s.read_text(encoding="utf-8")))
                for s in sources
            )
        for source in sorted(sources):
            text = source.read_text(encoding="utf-8")
            classes = [name for name, marker in MARKERS.items() if marker.search(text)]
            if "ip" not in classes and has_embedded_shell_ip(text):
                classes.append("ip")
            ordered_classes = tuple(name for name in MARKERS if name in classes)
            if not ordered_classes:
                continue
            rel = source.relative_to(root).as_posix()
            if pkg_guard in ("exit-if-unsafe", "testguard-run"):
                file_guard = pkg_guard
            elif pkg_has_isolation:
                file_guard = "per-test-netns"
            elif ordered_classes == ("bpf",):
                file_guard = "bpf-only"
            else:
                file_guard = "unguarded"
                errors.append(
                    f"{rel}: unguarded host-mutation test outside PACKAGES "
                    "(add package TestMain with testguard.ExitIfUnsafe()/"
                    "testguard.Run() or per-test netns isolation)"
                )
            candidates[rel] = (ordered_classes, file_guard)
    return candidates, errors


def expected_row(
    path: str, classes: tuple[str, ...], guard_kind: str = "exit-if-unsafe"
) -> tuple[str, str, str, str]:
    class_text = "+".join(classes)
    if guard_kind == "exit-if-unsafe":
        isolation = "private-net+mount"
        proof = "package-TestMain:testguard.ExitIfUnsafe;testguard-run"
    elif guard_kind == "testguard-run":
        isolation = "per-test-netns"
        proof = "package-TestMain:testguard.Run;testguard-run"
    elif guard_kind == "per-test-netns":
        isolation = "per-test-netns"
        proof = "per-test-netns-primitive;testguard-run"
    elif guard_kind == "bpf-only":
        isolation = "bpf-capability-gated"
        proof = "testguard-run"
    else:
        isolation = "unguarded"
        proof = "none"
    if "bpf" in classes:
        proof += ";vm-test-root-for-privileged-map-cells"
    return path, class_text, isolation, proof


def read_tsv(path: Path, columns: int) -> tuple[list[tuple[str, ...]], list[str]]:
    errors: list[str] = []
    rows: list[tuple[str, ...]] = []
    if not path.is_file():
        return rows, [f"missing registry/floors file: {path}"]
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        row = tuple(line.split("\t"))
        if len(row) != columns or any(not item for item in row):
            errors.append(f"{path}:{number}: expected {columns} nonempty TSV columns")
            continue
        rows.append(row)
    return rows, errors


def check(root: Path) -> tuple[list[str], dict[str, int], int]:
    errors: list[str] = []
    candidates, package_errors = package_candidates(root)
    errors.extend(package_errors)
    registry_path = root / "test/host-mutation-census.tsv"
    registry_rows, registry_errors = read_tsv(registry_path, 4)
    errors.extend(registry_errors)
    actual: dict[str, tuple[str, str, str]] = {}
    for path, class_text, isolation, proof in registry_rows:
        if path in actual:
            errors.append(f"duplicate registry path: {path}")
            continue
        actual[path] = (class_text, isolation, proof)

    expected = {
        path: expected_row(path, classes, guard_kind)[1:]
        for path, (classes, guard_kind) in candidates.items()
    }
    for path in sorted(expected.keys() - actual.keys()):
        errors.append(f"unregistered host-mutation test source: {path}")
    for path in sorted(actual.keys() - expected.keys()):
        errors.append(f"stale/non-mutating registry row: {path}")
    for path in sorted(expected.keys() & actual.keys()):
        if actual[path] != expected[path]:
            errors.append(
                f"{path}: registry metadata drift; expected {expected[path]!r}, got {actual[path]!r}"
            )

    counts: dict[str, int] = {}
    for classes, _guard_kind in candidates.values():
        for name in classes:
            counts[name] = counts.get(name, 0) + 1
    floor_rows, floor_errors = read_tsv(root / "scripts/host-mutation-census.floors", 2)
    errors.extend(floor_errors)
    floors: dict[str, int] = {}
    for name, count_text in floor_rows:
        if name in floors:
            errors.append(f"duplicate class floor: {name}")
            continue
        if not count_text.isdecimal():
            errors.append(f"invalid class floor for {name}: {count_text!r}")
            continue
        floors[name] = int(count_text)
    for name in sorted(set(counts) | set(floors)):
        count, floor = counts.get(name, 0), floors.get(name)
        if floor is None:
            errors.append(f"missing floor for discovered mutation class {name}")
        elif count < floor:
            errors.append(f"{name} census below floor: found {count}, requires at least {floor}")
        elif name not in counts:
            errors.append(f"class floor has no corresponding source candidates: {name}")
    return errors, counts, len(candidates)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parent.parent)
    parser.add_argument("--list", action="store_true", help="print detected registry rows")
    args = parser.parse_args()
    root = args.root.resolve()
    if args.list:
        candidates, package_errors = package_candidates(root)
        for path, (classes, guard_kind) in sorted(candidates.items()):
            print("\t".join(expected_row(path, classes, guard_kind)))
        for error in package_errors:
            print(f"ERROR\t{error}", file=sys.stderr)
        return 1 if package_errors else 0
    errors, counts, total = check(root)
    if errors:
        for error in errors:
            print(f"FAIL: {error}", file=sys.stderr)
        return 1
    print(
        "host-mutation census: "
        + ", ".join(f"{name}={counts[name]}" for name in sorted(counts))
        + f"; {total} registered Go test sources; package guards and bidirectional floors PASS"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
