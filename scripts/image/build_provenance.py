#!/usr/bin/env python3
"""Shared build-input provenance probe for Makefile and appliance bake."""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys


class ProvenanceError(RuntimeError):
    """Build inputs cannot be safely attested under the current Go flags."""


# Make's packaged Go build inputs. Keep these package paths in lockstep with
# `build`, `build-ctl`, and `build-cni` (invoked by debian/rules);
# `source_tree_dirty` asks Go for their actual transitive sources (#19677).
GO_BUILD_TARGETS = ("./cmd/xpfd", "./cmd/cli", "./cmd/xpf-cni")

# These GOFLAGS can redirect the source/module/compiler input away from files
# the repository probe can attest. Refuse them rather than sign a false-clean
# identity. Ordinary flags such as -tags remain supported and are honored by
# `go list` below.
UNATTESTABLE_GOFLAGS = ("-overlay", "-modfile", "-toolexec", "-pkgdir")

# Untracked files in these build-input roots can be consumed by package/bake.
# Tracked changes are checked across the whole tree to preserve the existing
# dirty-tree convention; unrelated untracked notes and test artifacts stay clean.
UNTRACKED_BUILD_INPUTS = (
    ".cargo",
    "Makefile",
    "cmd",
    "debian",
    "go.mod",
    "go.sum",
    "go.work",
    "go.work.sum",
    "internal",
    "pkg",
    "proto",
    "scripts/dist",
    "scripts/image",
    "test/incus/xpfd.service",
    "userspace-dp",
    "vendor",
)


def _split_go_flags(raw):
    # EXACT port of Go cmd/internal/quoted.Split (used for GOFLAGS at
    # cmd/go/internal/base/goflags.go:41). Do NOT "improve" this with
    # shlex semantics: two rounds of hand-rolled tokenizing produced
    # two bypass classes (adjacent-quote, post-close content). Rules,
    # verbatim from quoted.go: whitespace is ONLY space/tab/CR/LF; a
    # quote counts ONLY at the start of a field; the closing quote ENDS
    # the field (post-close content is a new field); NO unescaping
    # anywhere (backslash is literal); unterminated quote is an error.
    fields = []
    s = raw
    while len(s) > 0:
        while len(s) > 0 and s[0] in (" ", "\t", "\n", "\r"):
            s = s[1:]
        if len(s) == 0:
            break
        if s[0] == '"' or s[0] == "'":
            quote = s[0]
            s = s[1:]
            i = 0
            while i < len(s) and s[i] != quote:
                i += 1
            if i >= len(s):
                raise ProvenanceError(
                    "cannot parse GOFLAGS for provenance: "
                    f"unterminated {quote} string")
            fields.append(s[:i])
            s = s[i + 1:]
            continue
        i = 0
        while i < len(s) and s[i] not in (" ", "\t", "\n", "\r"):
            i += 1
        fields.append(s[:i])
        s = s[i:]
    return fields


def _query_go_env(root):
    # Read effective Go env vars from cwd=root so relative GOENV paths and
    # parent `go.work` discovery resolve from the probed repository root
    # (Astra F2, #20482). Keeping GOFLAGS as argv[2] preserves compatibility
    # with unit tests that stub `["go", "env", "GOFLAGS", ...]`. On ANY
    # discovery failure refuse (Astra F1).
    vars_to_query = ("GOFLAGS", "GOWORK", "GOROOT", "GOMODCACHE", "GOCACHE")
    try:
        env_result = subprocess.run(
            ["go", "env", *vars_to_query],
            cwd=root,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True, check=False)
    except OSError as e:
        raise ProvenanceError(
            f"cannot discover effective GOFLAGS/GOWORK for provenance: {e}") from e
    if env_result.returncode != 0:
        detail = os.fsdecode(env_result.stderr).strip()
        raise ProvenanceError(
            "cannot discover effective GOFLAGS/GOWORK for provenance: "
            f"go env exited {env_result.returncode}: {detail}")
    raw_out = os.fsdecode(env_result.stdout)
    if not raw_out.strip():
        return {k: "" for k in vars_to_query}
    lines = raw_out.splitlines()
    if len(lines) == len(vars_to_query):
        return {k: v.strip() for k, v in zip(vars_to_query, lines)}
    # Fallback when a variable (e.g., quoted GOFLAGS) contains an embedded newline.
    try:
        json_result = subprocess.run(
            ["go", "env", "-json", *vars_to_query],
            cwd=root,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True, check=False)
    except OSError as e:
        raise ProvenanceError(
            f"cannot discover effective GOFLAGS/GOWORK for provenance: {e}") from e
    if json_result.returncode != 0:
        detail = os.fsdecode(json_result.stderr).strip()
        raise ProvenanceError(
            "cannot discover effective GOFLAGS/GOWORK for provenance: "
            f"go env -json exited {json_result.returncode}: {detail}")
    try:
        parsed = json.loads(os.fsdecode(json_result.stdout))
    except (json.JSONDecodeError, TypeError) as e:
        raise ProvenanceError(
            f"cannot discover effective GOFLAGS/GOWORK for provenance: {e}") from e
    return {k: str(parsed.get(k) or "").strip() for k in vars_to_query}


def _check_go_flags(root):
    go_env = _query_go_env(root)
    raw = go_env.get("GOFLAGS", "")
    if not raw:
        # go env succeeded but reports no flags. Reachable only with
        # whitespace-only GOFLAGS (go env echoes it, .strip() empties
        # it) or a lying/fake go (rc 0 + empty stdout while flags
        # exist). Re-read os.environ as a last-resort additive net:
        # it can only ADD flags to check, never remove any.
        raw = os.environ.get("GOFLAGS", "")
    flags = _split_go_flags(raw)
    for token in flags:
        # Go accepts -flag and --flag identically: strip ALL leading
        # dashes before matching so neither spelling evades the check.
        normalized = "-" + token.lstrip("-").split("=", 1)[0]
        for flag in UNATTESTABLE_GOFLAGS:
            if normalized == flag:
                raise ProvenanceError(
                    f"GOFLAGS {flag} redirects build inputs that source "
                    "provenance cannot attest; unset that flag before "
                    "building")

    # #20482: Refuse active Go workspaces (explicit GOWORK, GOENV file, or
    # auto-discovered go.work in root or any parent directory). A workspace
    # can substitute mutable out-of-root modules into packaged Go builds.
    gowork = go_env.get("GOWORK", "")
    if not gowork:
        env_gowork = os.environ.get("GOWORK", "").strip()
        if env_gowork not in ("", "off", "auto"):
            gowork = env_gowork
    if gowork not in ("", "off"):
        raise ProvenanceError(
            f"active Go workspace (GOWORK={gowork}) redirects build inputs "
            "that source provenance cannot attest; set GOWORK=off or remove "
            "go.work before building")
    return go_env


def _warn_scan_failure(command, result):
    detail = os.fsdecode(result.stderr).strip()
    if detail:
        print(f"WARNING: {command} could not completely enumerate build "
              f"inputs: {detail}", file=sys.stderr)
    else:
        print(f"WARNING: {command} exited {result.returncode} while probing "
              "build inputs", file=sys.stderr)


def _path_within(base, path):
    if not base:
        return False
    try:
        return os.path.commonpath((base, path)) == base
    except ValueError:
        return False


def _compiled_sources(root, go_env=None):
    """Return repo-relative files consumed by the packaged Makefile Go builds."""
    try:
        result = subprocess.run(
            ["go", "list", "-deps", "-compiled", "-json", *GO_BUILD_TARGETS],
            cwd=root, env={**os.environ, "CGO_ENABLED": "0"},
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)
    except OSError as e:
        print(f"WARNING: cannot enumerate compiled Go inputs: {e}",
              file=sys.stderr)
        return None
    if result.returncode != 0 or result.stderr:
        _warn_scan_failure("go list", result)
        return None

    try:
        text = result.stdout.decode("utf-8", "strict")
    except UnicodeDecodeError as e:
        print(f"WARNING: cannot decode compiled Go input list: {e}",
              file=sys.stderr)
        return None
    real_root = os.path.realpath(root)
    trusted_external = []
    if isinstance(go_env, dict):
        for key in ("GOROOT", "GOMODCACHE", "GOCACHE"):
            val = str(go_env.get(key) or "").strip()
            if val:
                trusted_external.append(os.path.realpath(val))
    decoder = json.JSONDecoder()
    offset = 0
    sources = set()
    try:
        while offset < len(text):
            while offset < len(text) and text[offset].isspace():
                offset += 1
            if offset == len(text):
                break
            package, offset = decoder.raw_decode(text, offset)
            if package.get("Error") or package.get("DepsErrors"):
                print("WARNING: go list reported an incomplete package graph",
                      file=sys.stderr)
                return None
            directory = package.get("Dir")
            if not directory:
                continue
            is_standard = bool(package.get("Standard"))
            for field in (
                    "CompiledGoFiles", "GoFiles", "CgoFiles",
                    "EmbedFiles", "CFiles", "CXXFiles", "MFiles",
                    "HFiles", "FFiles", "SFiles", "SwigFiles",
                    "SwigCXXFiles", "SysoFiles"):
                for name in package.get(field, ()):
                    path = name if os.path.isabs(name) else os.path.join(
                        directory, name)
                    path = os.path.abspath(path)
                    real_path = os.path.realpath(path)
                    if _path_within(real_root, real_path):
                        sources.add(os.path.relpath(real_path, real_root))
                        continue
                    if is_standard or any(
                            _path_within(base, real_path)
                            for base in trusted_external):
                        continue
                    # #20482: Never silently drop an out-of-root non-stdlib,
                    # non-module-cache compiled source (e.g., local replace
                    # or workspace module outside the repository root).
                    raise ProvenanceError(
                        f"compiled Go input {path!r} lies outside repository "
                        f"root {root!r} and cannot be attested")
    except (UnicodeDecodeError, json.JSONDecodeError, TypeError) as e:
        print(f"WARNING: cannot parse compiled Go input list: {e}",
              file=sys.stderr)
        return None
    return sources


def _ignored_compiled_sources(root, go_env=None):
    sources = _compiled_sources(root, go_env=go_env)
    if sources is None:
        return None
    if not sources:
        return False
    input_paths = b"".join(os.fsencode(path) + b"\0"
                           for path in sorted(sources))
    try:
        result = subprocess.run(
            ["git", "-C", root, "check-ignore", "-q", "-z", "--stdin"],
            input=input_paths, stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE, check=False)
    except OSError as e:
        print(f"WARNING: cannot check ignored compiled inputs: {e}",
              file=sys.stderr)
        return None
    if result.stderr or result.returncode not in (0, 1):
        _warn_scan_failure("git check-ignore", result)
        return None
    return result.returncode == 0


def _ls_files(root, *args):
    command = ["git", "-C", root, "ls-files", "-z", *args]
    try:
        result = subprocess.run(
            command, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            check=False)
    except OSError as e:
        print(f"WARNING: cannot enumerate build inputs with git ls-files: {e}",
              file=sys.stderr)
        return None
    # Git can warn (for example, on an unreadable directory) and still exit
    # zero. Any stderr means enumeration is incomplete or uncertain.
    if result.returncode != 0 or result.stderr:
        _warn_scan_failure("git ls-files", result)
        return None
    return result.stdout


def source_tree_dirty(root):
    """Return whether tracked or consumed build inputs differ from HEAD.

    Tracked changes are compared with HEAD so staged-only edits are included.
    Untracked files are considered only in build-input roots. Go's package
    graph enumerates the exact compiled inputs of Make's packaged Go targets;
    ignored files in that set are checked directly, covering info-exclude and
    global-ignore rules without marking ignored files in unused packages.
    Git/Go enumeration warnings fail closed as dirty. No subprocess timeout is
    configured, so a hung Git or Go process can block the probe.
    """
    root = os.path.abspath(os.fspath(root))
    if not os.path.isdir(root):
        raise ProvenanceError(
            f"cannot attest build inputs: root {root!r} is not a directory")
    go_env = _check_go_flags(root)
    try:
        tracked = subprocess.run(
            ["git", "-C", root, "diff", "HEAD", "--quiet"],
            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
            check=False)
    except OSError:
        return True
    if tracked.returncode != 0 or tracked.stderr:
        return True
    untracked = _ls_files(
        root, "--others", "--exclude-standard", "--",
        *UNTRACKED_BUILD_INPUTS)
    if untracked is None:
        return True
    ignored_compiled = _ignored_compiled_sources(root, go_env=go_env)
    if ignored_compiled is None:
        return True
    return tracked.returncode != 0 or bool(untracked) or ignored_compiled


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", default=os.path.dirname(os.path.dirname(
        os.path.dirname(os.path.abspath(__file__)))))
    parser.add_argument("--dirty-suffix", action="store_true")
    args = parser.parse_args()
    if not args.dirty_suffix:
        parser.error("--dirty-suffix is required")
    try:
        dirty = source_tree_dirty(args.root)
    except ProvenanceError as e:
        print(f"ERROR: {e}", file=sys.stderr)
        return 2
    print(".dirty" if dirty else "")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
