#!/usr/bin/env python3
"""Regression tests for scripts/verify-nat64-split-16188.py and nat64/ provenance (#19543).

Covers both:
1. Hermetic end-to-end execution of scripts/verify-nat64-split-16188.py in a
   synthetic git repo fixture (runs everywhere with zero skips, including
   shallow clones): verifies pinned --base/--split reconstruction passes even
   after the working tree has drifted and nat64.rs is deleted, and verifies
   drifted splits, body mutations, deleted base files, and missing refs all
   fail closed.
2. Live-repo check: in a full clone, bare invocation passes on the pinned
   #16188 commit pair (d9ad9bfc10 -> 04cad2a54f) and --split HEAD fails; in a
   shallow clone lacking those commits, bare invocation fails closed cleanly.
3. Provenance header & scripts/README.md guards: ensures stale present-tense
   "PURE CODE MOTION" / "machine-checked" claims do not return in nat64/*.rs.
"""

from __future__ import annotations

import importlib.util
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
VERIFIER = ROOT / "scripts" / "verify-nat64-split-16188.py"
README = ROOT / "scripts" / "README.md"
NAT64_DIR = ROOT / "userspace-dp" / "src" / "nat64"
NAT64_SUBMODULES = ("state", "reserve", "translate", "icmp", "checksum", "frames")
NAT64_FILES = ("mod",) + NAT64_SUBMODULES


def _load_verifier_module():
    spec = importlib.util.spec_from_file_location("verify_nat64_split_16188", VERIFIER)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _normalize(text: str) -> str:
    stripped = [re.sub(r"^\s*(//[!\/]?)\s?", " ", ln) for ln in text.splitlines()]
    return re.sub(r"\s+", " ", " ".join(stripped)).lower()


def _git(cwd: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", *args],
        cwd=cwd,
        capture_output=True,
        text=True,
        check=True,
    )
    return proc.stdout.strip()


def _build_synthetic_fixture(mod, repo: Path) -> dict[str, str]:
    """Create a real git repo with base, split, drifted, and mutated commits."""
    _git(repo, "init", "-q")
    _git(repo, "config", "user.name", "xpf-test")
    _git(repo, "config", "user.email", "xpf-test@example.invalid")
    _git(repo, "config", "commit.gpgsign", "false")

    # Build a 5538-line pre-split nat64.rs matching SEAMS, WIDEN, GAPS,
    # PRE_GAPS, MOVED_USES, and the #[path = "nat64_tests.rs"] tail line.
    total_lines = 5538
    lines = [f"// pre-split line {n}" for n in range(1, total_lines + 1)]

    # Blank gaps and pre-gaps required by the verifier.
    for g in mod.GAPS:
        lines[g - 1] = ""
    for pg in mod.PRE_GAPS:
        lines[pg - 2] = ""

    # Header trailing blank (line 197) + tail test path.
    lines[196] = ""
    lines[5500] = '#[path = "nat64_tests.rs"]'

    # Populate every submodule seam with its pre-split WIDEN declarations.
    seams_by_name = {name: (a, b) for name, a, b in mod.SEAMS}
    for name, entries in mod.WIDEN.items():
        a, b = seams_by_name[name]
        cursor = a + 2
        for old, _new in entries:
            assert cursor <= b - 10, f"fixture seam {name} too small"
            lines[cursor - 1] = f"{old} {{}}"
            cursor += 1

    # Place MOVED_USES + MAX_EMBEDDED_LEN anchor inside the translate seam
    # (blank, use1, use2, blank, doc).
    tr_a, tr_b = seams_by_name["translate"]
    use_pos = tr_b - 20
    lines[use_pos - 1] = ""
    lines[use_pos] = mod.MOVED_USES[0]
    lines[use_pos + 1] = mod.MOVED_USES[1]
    lines[use_pos + 2] = ""
    lines[use_pos + 3] = "/// Maximum embedded (quoted) original-packet bytes (fixture)"

    # Commit 1: pre-split monolithic nat64.rs.
    nat64_flat = repo / "userspace-dp" / "src" / "nat64.rs"
    nat64_flat.parent.mkdir(parents=True, exist_ok=True)
    nat64_flat.write_text("\n".join(lines) + "\n", encoding="utf-8")
    _git(repo, "add", "userspace-dp/src/nat64.rs")
    _git(repo, "commit", "-q", "-m", "base: monolithic nat64.rs")
    base_sha = _git(repo, "rev-parse", "HEAD")

    # Commit 2: motion-only split matching #16188.
    nat64_flat.unlink()
    split_dir = repo / "userspace-dp" / "src" / "nat64"
    split_dir.mkdir(parents=True, exist_ok=True)

    for name, a, b in mod.SEAMS:
        body = list(lines[a - 1:b])
        if name == "translate":
            # Relocate MOVED_USES out of translate.rs (leaving the two blanks).
            body = [l for l in body if l not in mod.MOVED_USES]
        # Apply WIDEN entries once each.
        for old, new in mod.WIDEN[name]:
            hits = [i for i, l in enumerate(body) if l.startswith(old)]
            assert len(hits) == 1, f"fixture {name}: expected 1 {old!r}, got {len(hits)}"
            i = hits[0]
            body[i] = new + body[i][len(old):]
        sub_lines = [
            f"//! fixture {name}",
            "use super::*;",
            "",
            *body,
        ]
        (split_dir / f"{name}.rs").write_text("\n".join(sub_lines) + "\n", encoding="utf-8")

    # Build nat64/mod.rs: pre-split header (1..197) + MOVED_USES + inserted
    # split block + blank separator + tail (5373..end) with respelled #[path].
    header = list(lines[:197])
    # Insert MOVED_USES before the header's trailing blank (line 197).
    header = header[:-1] + list(mod.MOVED_USES) + [""]
    inserted = [
        "// ---------------------------------------------------------------------------",
        "// #16188: nat64.rs split into the nat64/ module (fixture).",
        "mod checksum;",
        "mod frames;",
        "mod icmp;",
        "mod reserve;",
        "mod state;",
        "mod translate;",
        "pub(crate) use checksum::*;",
        "pub(crate) use frames::*;",
        "pub(crate) use icmp::*;",
        "pub(crate) use reserve::*;",
        "pub(crate) use state::*;",
        "pub(crate) use translate::*;",
        "",
    ]
    tail = [
        '#[path = "../nat64_tests.rs"]' if l == '#[path = "nat64_tests.rs"]' else l
        for l in lines[5372:]
    ]
    mod_lines = header + inserted + tail
    (split_dir / "mod.rs").write_text("\n".join(mod_lines) + "\n", encoding="utf-8")

    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "split: nat64.rs -> nat64/")
    split_sha = _git(repo, "rev-parse", "HEAD")

    # Commit 3 (on branch): body mutation in checksum.rs (keeps WIDEN intact).
    checksum_path = split_dir / "checksum.rs"
    orig_checksum = checksum_path.read_text(encoding="utf-8")
    mutated_checksum = orig_checksum.replace(
        "// pre-split line 4800", "// pre-split line 4800 MUTATED", 1
    )
    assert mutated_checksum != orig_checksum
    checksum_path.write_text(mutated_checksum, encoding="utf-8")
    _git(repo, "add", "userspace-dp/src/nat64/checksum.rs")
    _git(repo, "commit", "-q", "-m", "mutated: alter checksum body")
    mutated_sha = _git(repo, "rev-parse", "HEAD")

    # Commit 4 (from split): post-split drift (#16481/#17059 shape) left in HEAD/working tree.
    _git(repo, "checkout", "-q", "-B", "drifted", split_sha)
    state_path = split_dir / "state.rs"
    drifted_state = state_path.read_text(encoding="utf-8")
    drifted_state = drifted_state.replace(
        "pub(super) fn nat64_rule_identity", "pub(super) fn parse_nat64_rule", 1
    )
    drifted_state = "\n".join(
        l for l in drifted_state.splitlines()
        if not l.startswith("pub(super) fn prev_prefix_is_deterministic")
    ) + "\n"
    state_path.write_text(drifted_state, encoding="utf-8")
    _git(repo, "add", "userspace-dp/src/nat64/state.rs")
    _git(repo, "commit", "-q", "-m", "drift: rename/remove fns like #16481/#17059")
    drifted_sha = _git(repo, "rev-parse", "HEAD")

    return {
        "base": base_sha,
        "split": split_sha,
        "mutated": mutated_sha,
        "drifted": drifted_sha,
    }


class VerifyNat64Split16188CliTests(unittest.TestCase):
    def test_pinned_defaults_and_arg_parsing(self):
        mod = _load_verifier_module()
        self.assertEqual(mod.DEFAULT_BASE_REF, "d9ad9bfc107101edee549554bdb9aeaa74172d93")
        self.assertEqual(mod.DEFAULT_SPLIT_REF, "04cad2a54f2ca75e8f4abf61f9a9341b4307aa7b")
        self.assertEqual(
            mod.parse_refs([]),
            (mod.DEFAULT_BASE_REF, mod.DEFAULT_SPLIT_REF),
        )
        self.assertEqual(
            mod.parse_refs(["--base", "abc123", "--split", "def456"]),
            ("abc123", "def456"),
        )
        self.assertEqual(
            mod.parse_refs(["ba55ef764a"]),
            ("ba55ef764a", mod.DEFAULT_SPLIT_REF),
        )

    def test_script_reads_git_refs_not_working_tree_or_origin_master(self):
        src = VERIFIER.read_text(encoding="utf-8")
        self.assertNotIn("origin/master:userspace-dp/src/nat64.rs", src)
        self.assertNotIn('open("userspace-dp/src/nat64/', src)
        self.assertNotIn('open(f"userspace-dp/src/nat64/', src)
        # No bare assert statements that `python3 -O` would strip.
        self.assertIsNone(re.search(r"^\s*assert\b", src, re.M))


class VerifyNat64Split16188FixtureTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(prefix="verify-nat64-19543-")
        self.repo = Path(self._tmp.name)
        self.mod = _load_verifier_module()
        self.shas = _build_synthetic_fixture(self.mod, self.repo)

    def tearDown(self):
        self._tmp.cleanup()

    def _run_verifier(self, *args: str, optimize: bool = False) -> subprocess.CompletedProcess[str]:
        py_flags = ["-O", "-I"] if optimize else ["-I"]
        return subprocess.run(
            [sys.executable, *py_flags, str(VERIFIER), *args],
            cwd=self.repo,
            capture_output=True,
            text=True,
            timeout=30,
        )

    def test_pinned_refs_pass_even_when_working_tree_has_drifted(self):
        # Working tree is at `drifted` (nat64.rs deleted, state.rs renamed/removed fns).
        self.assertFalse((self.repo / "userspace-dp/src/nat64.rs").exists())
        res = self._run_verifier("--base", self.shas["base"], "--split", self.shas["split"])
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertIn(f"PASS: the split at {self.shas['split'][:12]} reconstructs nat64.rs EXACTLY", res.stdout)
        self.assertIn("75 visibility widenings", res.stdout)

    def test_drifted_split_ref_fails_cleanly_without_traceback(self):
        for optimize in (False, True):
            with self.subTest(optimize=optimize):
                res = self._run_verifier(
                    "--base", self.shas["base"], "--split", self.shas["drifted"],
                    optimize=optimize,
                )
                self.assertNotEqual(res.returncode, 0, "drifted split tree must fail")
                self.assertIn("FAIL:", res.stderr)
                self.assertIn("nat64_rule_identity", res.stderr)
                self.assertNotIn("Traceback", res.stderr)

    def test_body_mutation_fails_with_diff(self):
        res = self._run_verifier("--base", self.shas["base"], "--split", self.shas["mutated"])
        self.assertNotEqual(res.returncode, 0, "mutated split body must fail")
        self.assertIn("FAIL: reconstruction differs", res.stdout)
        self.assertIn("MUTATED", res.stdout)
        self.assertNotIn("Traceback", res.stderr)

    def test_deleted_base_file_fails_closed(self):
        res = self._run_verifier("--base", self.shas["split"], "--split", self.shas["split"])
        self.assertNotEqual(res.returncode, 0, "missing pre-split nat64.rs must fail closed")
        self.assertIn("FAIL: cannot read", res.stderr)
        self.assertNotIn("Traceback", res.stderr)

    def test_missing_commit_ref_fails_closed(self):
        res = self._run_verifier(
            "--base", "0000000000000000000000000000000000000000",
            "--split", self.shas["split"],
        )
        self.assertNotEqual(res.returncode, 0, "missing/shallow commit ref must fail closed")
        self.assertIn("FAIL: cannot resolve", res.stderr)
        self.assertNotIn("Traceback", res.stderr)

    def test_empty_and_conflicting_ref_args_fail_closed(self):
        bad_invocations = [
            ("--base", "", "--split", self.shas["split"]),
            ("--base", "   ", "--split", self.shas["split"]),
            ("--base", self.shas["base"], "--split", ""),
            ("--base", self.shas["base"], "--split", "   "),
            ("--base", self.shas["base"], self.shas["base"]),
            ("",),
        ]
        for argv in bad_invocations:
            with self.subTest(argv=argv):
                res = self._run_verifier(*argv)
                self.assertNotEqual(res.returncode, 0, f"expected failure for argv={argv!r}")
                self.assertNotIn("PASS:", res.stdout)
                self.assertNotIn("Traceback", res.stderr)

    def test_git_option_injection_and_index_stage_refs_fail_closed(self):
        bad_invocations = [
            ("--base=--pretty=format:hi", "--split", self.shas["split"]),
            ("--base=--output=/dev/null", "--split", self.shas["split"]),
            ("--", "--pretty=format:hi"),
            ("--base", self.shas["base"], "--split", ":0"),
            ("--base", ":0", "--split", self.shas["split"]),
        ]
        for argv in bad_invocations:
            with self.subTest(argv=argv):
                res = self._run_verifier(*argv)
                self.assertNotEqual(res.returncode, 0, f"expected failure for argv={argv!r}")
                self.assertNotIn("PASS:", res.stdout)
                self.assertNotIn("Traceback", res.stderr)


class VerifyNat64Split16188LiveRepoTests(unittest.TestCase):
    def _has_commit(self, sha: str) -> bool:
        proc = subprocess.run(
            ["git", "cat-file", "-e", f"{sha}^{{commit}}"],
            cwd=ROOT,
            capture_output=True,
            text=True,
        )
        return proc.returncode == 0

    def test_live_repo_bare_invocation_passes_when_full_or_fails_closed_when_shallow(self):
        mod = _load_verifier_module()
        have_history = (
            self._has_commit(mod.DEFAULT_BASE_REF)
            and self._has_commit(mod.DEFAULT_SPLIT_REF)
        )
        res = subprocess.run(
            [sys.executable, "-I", str(VERIFIER)],
            cwd=ROOT,
            capture_output=True,
            text=True,
            timeout=30,
        )
        if have_history:
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            self.assertIn("PASS: the split at 04cad2a54f2c reconstructs nat64.rs EXACTLY (5539 lines).", res.stdout)
            self.assertIn("75 visibility widenings", res.stdout)
            # Negative control on live repo: --split HEAD must fail cleanly (even under -O).
            for py_flags in (["-I"], ["-O", "-I"]):
                neg = subprocess.run(
                    [sys.executable, *py_flags, str(VERIFIER), "--split", "HEAD"],
                    cwd=ROOT,
                    capture_output=True,
                    text=True,
                    timeout=30,
                )
                self.assertNotEqual(neg.returncode, 0, "--split HEAD must fail on drifted live tree")
                self.assertIn("FAIL:", neg.stderr)
                self.assertNotIn("Traceback", neg.stderr)
        else:
            # Shallow clone (e.g. CI fetch-depth=1 or VM --with-git): must fail closed cleanly.
            self.assertNotEqual(res.returncode, 0, "shallow clone without pinned refs must fail closed")
            self.assertIn("FAIL: cannot resolve", res.stderr)
            self.assertNotIn("Traceback", res.stderr)


class Nat64ProvenanceHeaderTests(unittest.TestCase):
    def test_no_present_tense_pure_code_motion_claims_remain(self):
        for name in NAT64_FILES:
            path = NAT64_DIR / f"{name}.rs"
            text = path.read_text(encoding="utf-8")
            self.assertNotIn("PURE CODE MOTION", text, f"{path} still claims PURE CODE MOTION")
            norm = _normalize(text)
            self.assertNotIn(
                "machine-checked by scripts/verify-nat64-split-16188.py",
                norm,
                f"{path} still claims present-tense machine-checked split",
            )
            self.assertNotIn(
                "no behaviour, signature, or invariant changed",
                norm,
                f"{path} still claims present-tense behaviour-free split",
            )
            self.assertIn("04cad2a54f", text, f"{path} must cite pinned split commit 04cad2a54f")
            self.assertIn("verify-nat64-split-16188.py", text, f"{path} must cite verifier")
            self.assertIn(
                "not the current tree",
                norm,
                f"{path} must clarify verifier checks the split commit, not the current tree",
            )
        mod_norm = _normalize((NAT64_DIR / "mod.rs").read_text(encoding="utf-8"))
        self.assertNotIn("rfc1191_plateau_mtu, next_frag_id", mod_norm)
        self.assertIn("(next_frag_id, map_frag_id removed by #17266)", mod_norm)

    def test_scripts_readme_describes_pinned_historical_verifier(self):
        text = README.read_text(encoding="utf-8")
        self.assertIn("verify-nat64-split-16188.py", text)
        self.assertIn("test_verify_nat64_split_16188.py", text)
        norm = _normalize(text)
        self.assertIn("pinned `--base`/`--split` historical code-motion verifiers", norm)


if __name__ == "__main__":
    unittest.main()
