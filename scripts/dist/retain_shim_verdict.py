#!/usr/bin/env python3
"""Validate and attach the shim verifier verdict to a GitHub release."""

from __future__ import annotations

import hashlib
import json
import math
import os
import subprocess
import sys
from datetime import datetime
from pathlib import Path
from typing import Callable


_OBJECT = Path("pkg/dataplane/userspace_xdp_bpfel.o")
_VERDICT = Path("pkg/dataplane/userspace_xdp_gate_verdict.json")
_MANIFEST = Path("pkg/dataplane/userspace_xdp_manifest.json")
_TOOLCHAIN_TOML = Path("userspace-xdp/rust-toolchain.toml")
_HEADER = Path("bpf/headers/xpf_common.h")

# Mirrors ShimPinnedBPFLinkerVersion in pkg/dataplane and
# PINNED_BPF_LINKER_VERSION in build-userspace-xdp.sh (#15218).
_PINNED_BPF_LINKER = "0.10.2"


def _parse_c_define_int_value(content: str, name: str) -> str | None:
    """Parse `#define <name> <digits>` from C header text, stripping optional
    trailing `//...` or `/*...*/` comments for parity with Go's
    parseCDefineIntValue (#20881)."""
    for raw_line in content.splitlines():
        line = raw_line
        slash_idx = line.find("//")
        if slash_idx >= 0:
            line = line[:slash_idx]
        while True:
            start = line.find("/*")
            if start < 0:
                break
            end = line.find("*/", start + 2)
            if end < 0:
                line = line[:start]
                break
            line = line[:start] + " " + line[end + 2 :]
        f = line.split()
        if (
            len(f) == 3
            and f[0] == "#define"
            and f[1] == name
            and f[2].isascii()
            and f[2].isdigit()
        ):
            return f[2]
    return None


def _max_interfaces(repo_root: Path) -> str:
    try:
        content = (repo_root / _HEADER).read_text(encoding="utf-8")
    except OSError as exc:
        raise ValueError(f"cannot read MAX_INTERFACES: {exc}") from exc
    val = _parse_c_define_int_value(content, "MAX_INTERFACES")
    if val is not None:
        return val
    raise ValueError("MAX_INTERFACES not found in bpf/headers/xpf_common.h")


def _well_known_digest(repo_root: Path) -> str:
    # Mirrors ShimCodegenEnvDigest in pkg/dataplane (#16657): SHA-256
    # over the canonical stream the scrubbed recipe passes to cargo.
    tc = _pinned_toolchain(repo_root)
    mi = _max_interfaces(repo_root)
    s = (
        "CARGO_HOME=<repo-controlled-empty>\n"
        "CARGO_ENCODED_RUSTFLAGS=\n"
        "CARGO_PROFILE_RELEASE_CODEGEN_UNITS=\n"
        "CARGO_PROFILE_RELEASE_DEBUG=\n"
        "CARGO_PROFILE_RELEASE_DEBUG_ASSERTIONS=\n"
        "CARGO_PROFILE_RELEASE_INCREMENTAL=\n"
        "CARGO_PROFILE_RELEASE_LTO=\n"
        "CARGO_PROFILE_RELEASE_OPT_LEVEL=\n"
        "CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS=\n"
        "CARGO_PROFILE_RELEASE_PANIC=\n"
        "CARGO_PROFILE_RELEASE_STRIP=\n"
        "CARGO_TARGET_BPFEL_UNKNOWN_NONE_LINKER=\n"
        "CARGO_TARGET_BPFEL_UNKNOWN_NONE_RUSTFLAGS=\n"
        f"MAX_INTERFACES={mi}\n"
        "RUSTC=\n"
        "RUSTC_WRAPPER=\n"
        "RUSTC_WORKSPACE_WRAPPER=\n"
        "RUSTDOCFLAGS=\n"
        "RUSTFLAGS=\n"
        f"RUSTUP_TOOLCHAIN={tc}\n"
    )
    return hashlib.sha256(s.encode()).hexdigest()


def _pinned_toolchain(repo_root: Path) -> str:
    """Parse the pinned channel exactly as the build recipe does."""
    try:
        lines = (repo_root / _TOOLCHAIN_TOML).read_text(encoding="utf-8").splitlines()
    except OSError as exc:
        raise ValueError(f"cannot read toolchain pin: {exc}") from exc
    in_toolchain = False
    channels: list[str] = []
    for line in lines:
        trimmed = line.strip()
        if trimmed.startswith("["):
            in_toolchain = trimmed == "[toolchain]"
            continue
        if not in_toolchain or "=" not in trimmed:
            continue
        key, _, value = trimmed.partition("=")
        if key.strip() != "channel":
            continue
        channels.append(value.split("#", 1)[0].strip().strip("\"'"))
    if len(channels) != 1 or not channels[0].startswith("nightly-"):
        raise ValueError("toolchain pin (rust-toolchain.toml) is missing or ambiguous")
    return channels[0]


def validate_verdict(
    repo_root: Path,
    *,
    expected_kernel: str | None = None,
) -> Path:
    """Fail closed unless the sidecar is a complete verdict for this object."""
    object_path = repo_root / _OBJECT
    verdict_path = repo_root / _VERDICT
    manifest_path = repo_root / _MANIFEST
    try:
        verdict = json.loads(verdict_path.read_text(encoding="utf-8"))
        actual_hash = hashlib.sha256(object_path.read_bytes()).hexdigest()
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"cannot read release object/verdict: {exc}") from exc

    if (
        not isinstance(verdict, dict)
        or type(verdict.get("schema_version")) is not int
        or verdict["schema_version"] != 3
    ):
        raise ValueError("unsupported or missing shim gate-verdict schema")
    if verdict.get("object_sha256") != actual_hash:
        raise ValueError("shim gate verdict does not match the release object's SHA-256")
    # #20208: when the freshness manifest is present in the release tree, bind
    # both the tracked object SHA-256 and kernel-independent build_digest to
    # the verdict rather than comparing against an unrelated upload runner's
    # `uname -r`.
    if manifest_path.is_file():
        try:
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        except (OSError, UnicodeError, json.JSONDecodeError) as exc:
            raise ValueError(f"cannot read release shim manifest: {exc}") from exc
        if not isinstance(manifest, dict):
            raise ValueError("release shim manifest is malformed")
        manifest_obj = manifest.get("object")
        if not isinstance(manifest_obj, dict) or manifest_obj.get("sha256") != actual_hash:
            raise ValueError("release shim manifest does not match the release object's SHA-256")
        manifest_digest = manifest.get("build_digest")
        if not isinstance(manifest_digest, str) or not manifest_digest.strip():
            raise ValueError("release shim manifest has no build_digest")
        if verdict.get("build_digest") != manifest_digest:
            raise ValueError(
                "shim gate verdict build_digest does not match userspace_xdp_manifest.json"
            )
    label = verdict.get("verdict")
    override = verdict.get("override_consumed")
    if not isinstance(label, str) or label not in {"PASS", "OVERRIDDEN"} or not isinstance(override, bool):
        raise ValueError("shim gate verdict has an invalid verdict/override field")
    if override != (label == "OVERRIDDEN"):
        raise ValueError("shim gate verdict and override bit disagree")
    if not isinstance(verdict.get("reason"), str) or not verdict["reason"].strip():
        raise ValueError("shim gate verdict has no reason")
    try:
        verified_at = datetime.fromisoformat(verdict["verified_at"].replace("Z", "+00:00"))
    except (KeyError, AttributeError, TypeError, ValueError) as exc:
        raise ValueError("shim gate verdict has no valid verification timestamp") from exc
    if verified_at.tzinfo is None:
        raise ValueError("shim gate verdict timestamp must include a timezone")

    # #15218: provenance. A verdict that cannot prove a pinned build
    # under the scrubbed codegen env is not retained: an unpinned or
    # RUSTFLAGS-tainted install must not reach a release as a PASS.
    provenance = verdict.get("provenance")
    if not isinstance(provenance, dict):
        raise ValueError("shim gate verdict records no build provenance")
    if provenance.get("pinned") is not True:
        raise ValueError("shim gate verdict was built with an unpinned toolchain")
    if provenance.get("toolchain") != _pinned_toolchain(repo_root):
        raise ValueError("shim gate verdict toolchain does not match the rust-toolchain.toml pin")
    if provenance.get("bpf_linker") != _PINNED_BPF_LINKER:
        raise ValueError("shim gate verdict bpf-linker does not match the pin")
    if provenance.get("codegen_env_digest") != _well_known_digest(repo_root):
        raise ValueError("shim gate verdict was built under an unscrubbed codegen environment")
    # #16701 / #20208: every verdict MUST record the measuring kernel release
    # as non-empty provenance. Release retention runs on an ubuntu-latest
    # packaging runner whose uname -r is unrelated to the Debian measuring
    # kernel that verified the shim, so only enforce kernel equality when the
    # caller explicitly passes expected_kernel / --match-running-kernel.
    measured_kernel = provenance.get("kernel_release")
    if not isinstance(measured_kernel, str) or not measured_kernel.strip():
        raise ValueError("shim gate verdict records no kernel release")
    if expected_kernel is not None:
        if not isinstance(expected_kernel, str) or not expected_kernel.strip():
            raise ValueError("expected kernel release is empty")
        if measured_kernel != expected_kernel:
            raise ValueError(
                f"shim gate verdict kernel release {measured_kernel!r} "
                f"does not match expected kernel {expected_kernel!r}"
            )

    stats = verdict.get("stats")
    if not isinstance(stats, dict) or not isinstance(stats.get("measured"), bool):
        raise ValueError("shim gate verdict has no verifier stats")
    if stats["measured"]:
        if not all(type(stats.get(key)) is int and stats[key] > 0 for key in ("processed_insns", "insn_limit")):
            raise ValueError("measured shim gate verdict has invalid verifier counts")
        if not all(
            type(stats.get(key)) in (int, float)
            and math.isfinite(stats[key])
            and 0 <= stats[key] <= 100
            for key in ("headroom_pct", "floor_pct")
        ) or stats["floor_pct"] == 0:
            raise ValueError("measured shim gate verdict has invalid headroom stats")
        if type(stats.get("slack_to_floor_insns")) is not int:
            raise ValueError("measured shim gate verdict has invalid slack stats")
        if label == "PASS" and stats["headroom_pct"] < stats["floor_pct"]:
            raise ValueError("passing shim gate verdict is below its recorded floor")
        if override and stats["headroom_pct"] >= stats["floor_pct"]:
            raise ValueError("shim gate override was recorded although measured headroom met the floor")
    elif not override:
        raise ValueError("unmeasured shim gate verdict was not explicitly overridden")
    elif any(stats.get(key) != 0 for key in ("processed_insns", "insn_limit", "headroom_pct", "slack_to_floor_insns")):
        raise ValueError("unmeasured shim gate verdict has nonzero measured stats")
    return verdict_path


def upload_verdict(
    repo_root: Path,
    tag: str,
    run: Callable[..., object] = subprocess.run,
    *,
    expected_kernel: str | None = None,
) -> None:
    verdict_path = validate_verdict(repo_root, expected_kernel=expected_kernel)
    run(["gh", "release", "upload", tag, str(verdict_path), "--clobber"], check=True)


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    expected_kernel: str | None = None
    positional: list[str] = []
    i = 0
    while i < len(args):
        tok = args[i]
        if tok == "--match-running-kernel":
            try:
                expected_kernel = os.uname().release
            except (AttributeError, OSError) as exc:
                print(f"retain-shim-verdict: cannot determine running kernel release: {exc}", file=sys.stderr)
                return 1
            i += 1
        elif tok == "--expected-kernel" and i + 1 < len(args):
            expected_kernel = args[i + 1]
            i += 2
        elif tok.startswith("--"):
            print(
                "usage: retain_shim_verdict.py [--match-running-kernel | --expected-kernel REL] <release-tag>",
                file=sys.stderr,
            )
            return 2
        else:
            positional.append(tok)
            i += 1
    if len(positional) != 1 or not positional[0]:
        print(
            "usage: retain_shim_verdict.py [--match-running-kernel | --expected-kernel REL] <release-tag>",
            file=sys.stderr,
        )
        return 2
    try:
        upload_verdict(Path.cwd(), positional[0], expected_kernel=expected_kernel)
    except (OSError, ValueError, subprocess.CalledProcessError) as exc:
        print(f"retain-shim-verdict: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
