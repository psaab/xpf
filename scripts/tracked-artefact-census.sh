#!/bin/sh
# scripts/tracked-artefact-census.sh — admission census for tracked artefacts
# (#17317, R4-Q59-02).
#
# WHAT IT ASSERTS
#
#   Every git-tracked file (`git ls-files -s -z`, skipping mode 160000
#   submodule gitlinks) must satisfy BOTH:
#     1. Effective size = max(staged index blob size, worktree lstat size if
#        present) <= 1 MiB (1,048,576 bytes; override via
#        TRACKED_ARTEFACT_MAX_BYTES). Checking both index and worktree closes
#        staged-blob truncation in the working tree while avoiding symlink
#        traversal outside the repo (`lstat`).
#     2. Path does NOT match any banned artefact class:
#          - perf.data / *.perf.data / *-perf.data / *_perf.data / *.perf.data.old
#          - *.pcap / *.pcapng (case-insensitive)
#          - *.o (case-insensitive)
#          - .gocache/* (at any depth)
#          - target/* (at any depth)
#
#   unless explicitly listed with a non-empty reason in
#   scripts/tracked-artefact-allowlist.txt (tab-separated: `<path>\t<reason>`).
#
# TWO-WAY RATCHET
#
#   * Any tracked file exceeding the size ceiling or matching a banned pattern
#     that is absent from the allowlist FAILS (exit 1).
#   * Any allowlist row whose path is no longer tracked OR no longer triggers
#     the size/type rule FAILS (exit 1) — remove stale rows in the same commit
#     so the allowlist only shrinks.
#   * Malformed allowlist rows (missing tab/reason, duplicate path, leading
#     `./` or `/`, or glob wildcards `*`/`?`) FAIL (exit 1).
#   * An empty `git ls-files` sweep FAILS (exit 1) so a broken invocation
#     cannot report a vacuous PASS.
#
# HERMETIC / NO-GIT LANE BEHAVIOUR
#
#   When invoked on a directory that is not a git work-tree root (e.g. a
#   non-`--with-git` runner lane running `make selftest`, a bare repo, or an
#   exported directory nested inside an enclosing git repo), this script exits
#   77 (named SKIP) UNLESS `XPF_REQUIRE_GIT=1` or `TRACKED_ARTEFACT_ROOT` is
#   explicitly set (in which case it exits 2 FAIL).
#
# USAGE
#   sh scripts/tracked-artefact-census.sh
#   TRACKED_ARTEFACT_ROOT=<repo> TRACKED_ARTEFACT_ALLOWLIST=<file> \
#       sh scripts/tracked-artefact-census.sh
set -eu

# shellcheck disable=SC1007
HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
# shellcheck disable=SC1007
DEFAULT_ROOT=$(CDPATH= cd -- "$HERE/.." && pwd)

EXPLICIT_ROOT=0
if [ "${TRACKED_ARTEFACT_ROOT+set}" = set ]; then
	EXPLICIT_ROOT=1
	ROOT=$TRACKED_ARTEFACT_ROOT
else
	ROOT=$DEFAULT_ROOT
fi

ALLOWLIST=${TRACKED_ARTEFACT_ALLOWLIST:-scripts/tracked-artefact-allowlist.txt}
MAX_BYTES=${TRACKED_ARTEFACT_MAX_BYTES:-1048576}
REQUIRE_GIT=${XPF_REQUIRE_GIT:-0}

missing_dep() {
	if [ "$REQUIRE_GIT" = "1" ] || [ "$EXPLICIT_ROOT" = "1" ]; then
		echo "tracked-artefact census: FAIL: $1" >&2
		exit 2
	fi
	echo "tracked-artefact census: SKIP: $1"
	exit 77
}

if ! command -v git >/dev/null 2>&1; then
	missing_dep "git is not installed"
fi

if ! command -v python3 >/dev/null 2>&1; then
	missing_dep "python3 is not installed"
fi

if [ ! -d "$ROOT" ]; then
	echo "tracked-artefact census: FAIL: root directory does not exist: $ROOT" >&2
	exit 2
fi

# shellcheck disable=SC1007
ROOT_CANON=$(CDPATH= cd -- "$ROOT" && pwd -P)
IN_WORKTREE=$(git -C "$ROOT_CANON" rev-parse --is-inside-work-tree 2>/dev/null || true)
GIT_TOP=$(git -C "$ROOT_CANON" rev-parse --show-toplevel 2>/dev/null || true)
if [ "$IN_WORKTREE" != "true" ] || [ -z "$GIT_TOP" ]; then
	missing_dep "not a git work tree ($ROOT); run with --with-git or XPF_REQUIRE_GIT=1"
fi

# shellcheck disable=SC1007
GIT_TOP_CANON=$(CDPATH= cd -- "$GIT_TOP" && pwd -P)
if [ "$GIT_TOP_CANON" != "$ROOT_CANON" ]; then
	missing_dep "not a git work-tree root ($ROOT is nested inside $GIT_TOP); run with --with-git or XPF_REQUIRE_GIT=1"
fi

case "$ALLOWLIST" in
/*) ALLOWLIST_PATH=$ALLOWLIST ;;
*) ALLOWLIST_PATH="$ROOT_CANON/$ALLOWLIST" ;;
esac

python3 -I - "$ROOT_CANON" "$ALLOWLIST_PATH" "$MAX_BYTES" <<'PY'
import os
import re
import subprocess
import sys

root, allowlist_path, max_bytes_raw = sys.argv[1], sys.argv[2], sys.argv[3]

try:
    max_bytes = int(max_bytes_raw)
    if max_bytes <= 0:
        raise ValueError("must be > 0")
except ValueError as exc:
    sys.stderr.write(
        f"tracked-artefact census: FAIL: invalid TRACKED_ARTEFACT_MAX_BYTES={max_bytes_raw!r}: {exc}\n"
    )
    sys.exit(2)

BANNED_RULES = (
    ("perf.data", re.compile(r"(?:^|/|[-_.])perf\.data(?:\.old)?$", re.IGNORECASE)),
    ("pcap", re.compile(r"\.pcap(?:ng)?$", re.IGNORECASE)),
    ("object", re.compile(r"\.o$", re.IGNORECASE)),
    ("gocache", re.compile(r"(?:^|/)\.gocache/")),
    ("target", re.compile(r"(?:^|/)target/")),
)

WILDCARD_RE = re.compile(r"[*?]")


def fmt_path(p):
    return p.encode("utf-8", "surrogateescape").decode("utf-8", "backslashreplace")


def load_allowlist(path):
    if not os.path.isfile(path):
        sys.stderr.write(f"tracked-artefact census: FAIL: allowlist not found: {path}\n")
        sys.exit(2)
    entries = {}
    errors = []
    with open(path, "r", encoding="utf-8") as fh:
        for lineno, raw in enumerate(fh, 1):
            line = raw.rstrip("\r\n")
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            if "\t" not in line:
                errors.append(
                    f"{path}:{lineno}: missing tab separator (expected '<path>\\t<reason>')"
                )
                continue
            rel_path, reason = line.split("\t", 1)
            reason = reason.strip()
            if not rel_path or rel_path != rel_path.strip():
                errors.append(f"{path}:{lineno}: empty or whitespace-padded path {rel_path!r}")
                continue
            if rel_path.startswith("/") or rel_path.startswith("./"):
                errors.append(
                    f"{path}:{lineno}: path must be repo-relative without leading '/' or './': {rel_path!r}"
                )
                continue
            if WILDCARD_RE.search(rel_path):
                errors.append(
                    f"{path}:{lineno}: wildcards are forbidden in allowlist paths: {rel_path!r}"
                )
                continue
            if not reason:
                errors.append(f"{path}:{lineno}: missing reason for {rel_path!r}")
                continue
            if rel_path in entries:
                errors.append(f"{path}:{lineno}: duplicate allowlist entry: {rel_path!r}")
                continue
            entries[rel_path] = reason
    return entries, errors


def list_tracked_index(repo_root):
    proc = subprocess.run(
        ["git", "-C", repo_root, "ls-files", "-s", "-z"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )
    if proc.returncode != 0:
        sys.stderr.write(
            f"tracked-artefact census: FAIL: git ls-files -s failed: {proc.stderr.decode('utf-8', 'replace').strip()}\n"
        )
        sys.exit(2)
    path_shas = {}
    for rec in proc.stdout.split(b"\0"):
        if not rec:
            continue
        meta_b, sep, rel_b = rec.partition(b"\t")
        if not sep:
            sys.stderr.write(
                f"tracked-artefact census: FAIL: malformed git ls-files -s record: {rec!r}\n"
            )
            sys.exit(2)
        parts = meta_b.decode("ascii").split(" ")
        if len(parts) < 3:
            sys.stderr.write(
                f"tracked-artefact census: FAIL: malformed git ls-files -s metadata: {meta_b!r}\n"
            )
            sys.exit(2)
        mode, sha = parts[0], parts[1]
        if mode == "160000":
            # Skip submodule gitlink entries (commit objects, not repo blobs).
            continue
        rel_path = rel_b.decode("utf-8", "surrogateescape")
        path_shas.setdefault(rel_path, set()).add(sha)
    return path_shas


def batch_blob_sizes(repo_root, shas):
    if not shas:
        return {}
    ordered = sorted(shas)
    payload = ("\n".join(ordered) + "\n").encode("ascii")
    proc = subprocess.run(
        ["git", "-C", repo_root, "cat-file", "--batch-check=%(objectsize)"],
        input=payload,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )
    if proc.returncode != 0:
        sys.stderr.write(
            f"tracked-artefact census: FAIL: git cat-file --batch-check failed: "
            f"{proc.stderr.decode('utf-8', 'replace').strip()}\n"
        )
        sys.exit(2)
    lines = proc.stdout.decode("ascii", "replace").splitlines()
    if len(lines) != len(ordered):
        sys.stderr.write(
            f"tracked-artefact census: FAIL: git cat-file --batch-check returned "
            f"{len(lines)} lines for {len(ordered)} objects\n"
        )
        sys.exit(2)
    sizes = {}
    for sha, line in zip(ordered, lines):
        try:
            sizes[sha] = int(line)
        except ValueError:
            sys.stderr.write(
                f"tracked-artefact census: FAIL: unexpected cat-file size for {sha}: {line!r}\n"
            )
            sys.exit(2)
    return sizes


allowlist, parse_errors = load_allowlist(allowlist_path)
path_shas = list_tracked_index(root)

if not path_shas:
    sys.stderr.write(
        "tracked-artefact census: FAIL: git ls-files returned 0 tracked files (vacuous sweep refused)\n"
    )
    sys.exit(1)

all_shas = set()
for shas in path_shas.values():
    all_shas.update(shas)
blob_sizes = batch_blob_sizes(root, all_shas)

tracked_set = set(path_shas.keys())
flagged = {}
read_errors = []

for rel_path in sorted(tracked_set):
    index_size = max(blob_sizes[sha] for sha in path_shas[rel_path])
    full = os.path.join(root, rel_path)
    try:
        wt_size = os.lstat(full).st_size
    except FileNotFoundError:
        wt_size = 0
    except OSError as exc:
        read_errors.append(f"{fmt_path(rel_path)}: cannot lstat tracked file ({exc})")
        continue
    size = max(index_size, wt_size)
    reasons = []
    if size > max_bytes:
        reasons.append(f"size>{max_bytes} ({size} B)")
    for rule_name, rx in BANNED_RULES:
        if rx.search(rel_path):
            reasons.append(f"banned:{rule_name}")
    if reasons:
        flagged[rel_path] = (size, reasons)

unallowlisted = []
for rel_path in sorted(flagged):
    if rel_path not in allowlist:
        size, reasons = flagged[rel_path]
        unallowlisted.append((rel_path, size, reasons))

stale_missing = []
stale_unneeded = []
for rel_path in sorted(allowlist):
    if rel_path not in tracked_set:
        stale_missing.append(rel_path)
    elif rel_path not in flagged:
        stale_unneeded.append(rel_path)

print(
    f"tracked-artefact census: scanned {len(tracked_set)} tracked files "
    f"({len(flagged)} flagged, {len(allowlist)} allowlisted, max {max_bytes} B)"
)

failed = False

if parse_errors:
    failed = True
    sys.stderr.write("FAIL: malformed allowlist entries:\n")
    for err in parse_errors:
        sys.stderr.write(f"  {err}\n")

if read_errors:
    failed = True
    sys.stderr.write("FAIL: unreadable tracked files:\n")
    for err in read_errors:
        sys.stderr.write(f"  {err}\n")

if unallowlisted:
    failed = True
    sys.stderr.write(
        "FAIL: unallowlisted tracked artefacts exceeding size ceiling or matching banned types:\n"
    )
    for rel_path, size, reasons in unallowlisted:
        sys.stderr.write(f"  {fmt_path(rel_path)}  ({size} B; {', '.join(reasons)})\n")
    sys.stderr.write(
        "  Remedy: remove/reduce the artefact (see docs/pr/README.md), or if genuinely\n"
        f"  deliberate add `<path>\\t<reason>` to {allowlist_path}.\n"
    )

if stale_missing:
    failed = True
    sys.stderr.write(
        "FAIL (GOOD NEWS): stale allowlist entries no longer tracked (delete these rows):\n"
    )
    for rel_path in stale_missing:
        sys.stderr.write(f"  {fmt_path(rel_path)}\n")

if stale_unneeded:
    failed = True
    sys.stderr.write(
        "FAIL (GOOD NEWS): stale allowlist entries no longer exceeding limits or matching banned types (delete these rows):\n"
    )
    for rel_path in stale_unneeded:
        sys.stderr.write(f"  {fmt_path(rel_path)}\n")

if failed:
    sys.stderr.write("tracked-artefact census: FAIL\n")
    sys.exit(1)

print("tracked-artefact census: OK")
PY
