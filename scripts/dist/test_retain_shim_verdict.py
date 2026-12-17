#!/usr/bin/env python3
"""Unit tests for #10909's per-release shim verdict retention gate."""

from __future__ import annotations

import hashlib
import json
import os
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "lib"))
from load_subject import load_subject  # noqa: E402

_DIST = Path(__file__).resolve().parent
retain_shim_verdict = load_subject("retain_shim_verdict", _DIST / "retain_shim_verdict.py")


class RetainShimVerdictTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.object_path = self.root / retain_shim_verdict._OBJECT
        self.verdict_path = self.root / retain_shim_verdict._VERDICT
        self.object_path.parent.mkdir(parents=True)
        self.verdict_path.parent.mkdir(parents=True, exist_ok=True)
        self.object_path.write_bytes(b"release shim object")
        header_path = self.root / retain_shim_verdict._HEADER
        header_path.parent.mkdir(parents=True, exist_ok=True)
        header_path.write_text("#define MAX_INTERFACES 65536\n", encoding="utf-8")
        toolchain_path = self.root / retain_shim_verdict._TOOLCHAIN_TOML
        toolchain_path.parent.mkdir(parents=True, exist_ok=True)
        toolchain_path.write_text('[toolchain]\nchannel = "nightly-2026-05-23"\n', encoding="utf-8")

    def tearDown(self):
        self.temp.cleanup()

    def verdict(self, *, measured=True, override=False):
        if not measured:
            processed, limit, headroom, slack = 0, 0, 0.0, 0
        elif override:
            processed, limit, headroom, slack = 990796, 1000000, 0.92, -140796
        else:
            processed, limit, headroom, slack = 800000, 1000000, 20.0, 50000
        return {
            "schema_version": 3,
            "verified_at": datetime.now(timezone.utc).isoformat(),
            "object_sha256": hashlib.sha256(self.object_path.read_bytes()).hexdigest(),
            "verdict": "OVERRIDDEN" if override else "PASS",
            "override_consumed": override,
            "reason": "headroom was explicitly overridden" if override else "measured headroom meets the floor",
            "stats": {
                "measured": measured,
                "processed_insns": processed,
                "insn_limit": limit,
                "headroom_pct": headroom,
                "floor_pct": 15.0,
                "slack_to_floor_insns": slack,
            },
            "provenance": {
                "toolchain": "nightly-2026-05-23",
                "pinned": True,
                "bpf_linker": "0.10.2",
                "codegen_env_digest": retain_shim_verdict._well_known_digest(self.root),
                "kernel_release": os.uname().release,
            },
        }

    def write_verdict(self, verdict):
        self.verdict_path.write_text(json.dumps(verdict), encoding="utf-8")

    def test_checked_in_verdict_matches_tracked_shim_object(self):
        # #20208: checked-in Debian-measured verdict MUST validate without
        # patching os.uname, and on an ubuntu-latest release runner whose
        # kernel differs from provenance.kernel_release.
        repo_root = _DIST.parents[1]
        verdict_path = repo_root / retain_shim_verdict._VERDICT
        self.assertEqual(retain_shim_verdict.validate_verdict(repo_root), verdict_path)
        with patch.object(
            retain_shim_verdict.os, "uname",
            return_value=SimpleNamespace(release="6.8.0-1017-azure"),
        ):
            self.assertEqual(retain_shim_verdict.validate_verdict(repo_root), verdict_path)

    def test_valid_pass_is_uploaded_as_release_asset(self):
        self.write_verdict(self.verdict())
        calls = []

        def run(argv, *, check):
            calls.append((argv, check))

        retain_shim_verdict.upload_verdict(self.root, "v1.2.3", run=run)
        self.assertEqual(
            calls,
            [(["gh", "release", "upload", "v1.2.3", str(self.verdict_path), "--clobber"], True)],
        )

    def test_explicit_unmeasured_override_is_retained(self):
        self.write_verdict(self.verdict(measured=False, override=True))
        self.assertEqual(retain_shim_verdict.validate_verdict(self.root), self.verdict_path)

    def test_mismatched_object_hash_fails_before_upload(self):
        verdict = self.verdict()
        verdict["object_sha256"] = "0" * 64
        self.write_verdict(verdict)
        calls = []
        with self.assertRaisesRegex(ValueError, "does not match"):
            retain_shim_verdict.upload_verdict(self.root, "v1.2.3", run=lambda *a, **kw: calls.append(a))
        self.assertEqual(calls, [])

    def test_unmeasured_verdict_without_override_is_rejected(self):
        self.write_verdict(self.verdict(measured=False, override=False))
        with self.assertRaisesRegex(ValueError, "not explicitly overridden"):
            retain_shim_verdict.validate_verdict(self.root)

    # #15218: provenance legs. Each defective-provenance verdict must
    # be rejected before upload; the clean control is
    # test_valid_pass_is_uploaded_as_release_asset above.
    def test_missing_provenance_is_rejected_15218(self):
        verdict = self.verdict()
        del verdict["provenance"]
        self.write_verdict(verdict)
        with self.assertRaisesRegex(ValueError, "no build provenance"):
            retain_shim_verdict.validate_verdict(self.root)

    def test_unpinned_provenance_is_rejected_15218(self):
        verdict = self.verdict()
        verdict["provenance"]["pinned"] = False
        verdict["provenance"]["toolchain"] = "nightly-2026-05-27"
        self.write_verdict(verdict)
        with self.assertRaisesRegex(ValueError, "unpinned toolchain"):
            retain_shim_verdict.validate_verdict(self.root)

    def test_unscrubbed_codegen_env_is_rejected_15218(self):
        verdict = self.verdict()
        verdict["provenance"]["codegen_env_digest"] = "0" * 64
        self.write_verdict(verdict)
        with self.assertRaisesRegex(ValueError, "unscrubbed codegen"):
            retain_shim_verdict.validate_verdict(self.root)

    def test_wrong_bpf_linker_is_rejected_15218(self):
        verdict = self.verdict()
        verdict["provenance"]["bpf_linker"] = "0.9.0"
        self.write_verdict(verdict)
        with self.assertRaisesRegex(ValueError, "bpf-linker does not match"):
            retain_shim_verdict.validate_verdict(self.root)

    def test_missing_kernel_release_is_rejected_16701(self):
        verdict = self.verdict()
        del verdict["provenance"]["kernel_release"]
        self.write_verdict(verdict)
        with self.assertRaisesRegex(ValueError, "no kernel release"):
            retain_shim_verdict.validate_verdict(self.root)

    def test_foreign_runner_kernel_is_accepted_by_default_20208(self):
        """Regression for #20208: ubuntu-latest runner retains Debian-measured verdict."""
        verdict = self.verdict()
        verdict["provenance"]["kernel_release"] = "7.2.15+deb14-amd64"
        self.write_verdict(verdict)
        with patch.object(
            retain_shim_verdict.os, "uname",
            return_value=SimpleNamespace(release="6.8.0-1017-azure"),
        ):
            self.assertEqual(retain_shim_verdict.validate_verdict(self.root), self.verdict_path)

    def test_explicit_expected_kernel_still_enforces_exact_match_20208(self):
        verdict = self.verdict()
        verdict["provenance"]["kernel_release"] = "kernel-A"
        self.write_verdict(verdict)
        with self.assertRaisesRegex(ValueError, "does not match expected kernel"):
            retain_shim_verdict.validate_verdict(self.root, expected_kernel="kernel-B")
        self.assertEqual(
            retain_shim_verdict.validate_verdict(self.root, expected_kernel="kernel-A"),
            self.verdict_path,
        )

    def test_manifest_build_digest_mismatch_is_rejected_20208(self):
        verdict = self.verdict()
        verdict["build_digest"] = "a" * 64
        self.write_verdict(verdict)
        manifest_path = self.root / retain_shim_verdict._MANIFEST
        manifest_path.write_text(
            json.dumps({
                "object": {
                    "path": "pkg/dataplane/userspace_xdp_bpfel.o",
                    "sha256": verdict["object_sha256"],
                },
                "build_digest": "a" * 64,
            }),
            encoding="utf-8",
        )
        # Matching build_digest passes.
        self.assertEqual(retain_shim_verdict.validate_verdict(self.root), self.verdict_path)

        # Mismatched build_digest fails closed.
        verdict["build_digest"] = "b" * 64
        self.write_verdict(verdict)
        with self.assertRaisesRegex(ValueError, "build_digest does not match"):
            retain_shim_verdict.validate_verdict(self.root)

    def test_matching_kernel_release_is_retained_17768(self):
        verdict = self.verdict()
        self.write_verdict(verdict)
        self.assertEqual(
            retain_shim_verdict.validate_verdict(self.root, expected_kernel=os.uname().release),
            self.verdict_path,
        )

    def test_max_interfaces_parses_trailing_c_comments_20881(self):
        """Regression for #20881: accept trailing /* ... */ and // ... comments."""
        header_path = self.root / retain_shim_verdict._HEADER
        base_digest = retain_shim_verdict._well_known_digest(self.root)

        for variant in (
            "#define MAX_INTERFACES 65536 /* 128 * 512 */\n",
            "#define MAX_INTERFACES 65536 // max interfaces\n",
            "#define MAX_INTERFACES 65536/* tight comment */\n",
            "#define MAX_INTERFACES 65536 /* comment with // inside */\n",
        ):
            with self.subTest(header=variant.strip()):
                header_path.write_text(variant, encoding="utf-8")
                self.assertEqual(retain_shim_verdict._max_interfaces(self.root), "65536")
                self.assertEqual(retain_shim_verdict._well_known_digest(self.root), base_digest)
                self.write_verdict(self.verdict())
                self.assertEqual(retain_shim_verdict.validate_verdict(self.root), self.verdict_path)

        for bad in (
            "#define OTHER_MACRO 65536\n",
            "#define MAX_INTERFACES not_a_number /* comment */\n",
            "#define MAX_INTERFACES 65536 extra_token\n",
            "// #define MAX_INTERFACES 65536\n",
        ):
            with self.subTest(bad_header=bad.strip()):
                header_path.write_text(bad, encoding="utf-8")
                with self.assertRaisesRegex(ValueError, "MAX_INTERFACES not found"):
                    retain_shim_verdict._max_interfaces(self.root)


if __name__ == "__main__":
    unittest.main()
