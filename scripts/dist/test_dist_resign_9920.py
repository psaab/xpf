#!/usr/bin/env python3
"""Unit tests for #9920 (cohort: dist re-sign laundering + loop status + helper pin).

F-063: `make dist-sign` derived its file list from the LIVE manifest and
re-signed whatever it found, laundering a reduced set into a validly-signed
state with no validated/base_image_pinned/guest_kernel assertion. The
sign-manifest CLI is now fail-CLOSED for xpf-*.SHA256SUMS manifests
(sign.assert_bake_set, before any write); the library functions stay
permissive (bake.py and the publish-negative fixtures call them directly).
And publish.gate_images enforces the four-file set at the trust boundary, so
direct-sign, library, and rename bypasses of the basename-scoped CLI gate all
refuse downstream (parent review: publish previously verified listed-only).

F-064: the recipe's status was the LAST iteration's (a failed rotation
reported success, half-signed tree), and sign.py let OSError escape as an
unhandled traceback. The recipe now accumulates failures and names each
(covered behaviorally by selftest.sh section 8l); _main maps OSError to
`ERROR:` + exit 1 (covered here).

F-148 / #17300: userspace-dp built with whatever cargo resolved to while
debian/rules claimed "pinned cargo". The pin is userspace-dp/rust-toolchain.toml,
enforced explicitly by the Makefile via the single wrapper
userspace-dp/build_support/dp-cargo.sh (which resolves the pin via
dp-toolchain.sh and exports XPF_LINKED_LIBS_STAMP via linked-libs-stamp.sh).

Red-green: every cell below FAILS on base a17a9c67f (same APIs — strictness
absent, traceback escaping, pin files missing) and PASSES post-fix. minisign
gates ONLY the cells that sign/verify (refusals raise before minisign runs,
so they execute on a minimal host too). Each behavioral cell carries its
killing mutation as a `# kill:` comment.
"""

from __future__ import annotations

import contextlib
import io
import os
import re
import shutil
import subprocess
import sys
import tempfile
import tomllib
import unittest
from unittest import mock
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "lib"))
from load_subject import load_subject  # noqa: E402

_HERE = Path(__file__).resolve().parent
_ROOT = _HERE.parent.parent
sys.path.insert(0, str(_HERE))
sys.path.insert(0, str(_ROOT / "scripts" / "image"))
import sign  # noqa: E402
bake = load_subject("xpf_bake", _ROOT / "scripts" / "image" / "bake.py")
publish = load_subject("xpf_publish_9920", _HERE / "publish.py")

_HAVE_MINISIGN = shutil.which("minisign") is not None
VER = "9.9.20"
KVER = "7.0.0-15-generic"


def _write_set(d, ver=VER, validated=True, base_pinned=True,
               guest_kernel=KVER, omit=(), extra=()):
    """Write an (almost) honest 4-file bake set in `d`; return (files, sums).

    Every default is valid, so each refusal cell varies ONE input (a negative
    satisfiable by the wrong cause stops testing what it names). `omit` drops
    members by basename suffix; `extra` adds bare files by basename.
    """
    paths = {
        ".qcow2": os.path.join(d, f"xpf-{ver}.qcow2"),
        ".meta": os.path.join(d, f"xpf-{ver}.incus-metadata.tar.gz"),
        ".manifest": os.path.join(d, f"xpf-{ver}.manifest"),
        ".pkgs": os.path.join(d, f"xpf-{ver}.pkgs"),
    }
    Path(paths[".qcow2"]).write_text(f"qcow-{ver}\n")
    Path(paths[".meta"]).write_text(f"meta-{ver}\n")
    sidecar = (f"version: {ver}\n"
               f"base_image_pinned: {'true' if base_pinned else 'false'}\n"
               f"validated: {'true' if validated else 'false'}\n")
    if guest_kernel is not None:
        sidecar += f"guest_kernel: {guest_kernel}\n"
    Path(paths[".manifest"]).write_text(sidecar)
    pkgs = ["# xpf appliance image inventory",
            f"guest_kernel: {guest_kernel or KVER}", "packages:"]
    pkgs += [f"pkg{i}=1.0-{i}" for i in range(60)]
    Path(paths[".pkgs"]).write_text("\n".join(pkgs) + "\n")
    files = [p for k, p in paths.items()
             if not any(p.endswith(s) for s in omit)]
    for name in extra:
        p = os.path.join(d, name)
        Path(p).write_text("extra\n")
        files.append(p)
    return files, os.path.join(d, f"xpf-{ver}.SHA256SUMS")


def _run_main(argv):
    """Run sign._main capturing stderr; return (rc, stderr)."""
    buf = io.StringIO()
    with contextlib.redirect_stderr(buf):
        rc = sign._main(argv)
    return rc, buf.getvalue()


def _freeze(path, content=b"old-bytes\n"):
    """Write `content` + pin mtime; return (content, mtime) for later compare."""
    Path(path).write_bytes(content)
    os.utime(path, (1000000000, 1000000000))
    return content, 1000000000


class StrictSignManifestTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="xpf-9920-")
        self.addCleanup(shutil.rmtree, self.dir, ignore_errors=True)

    @unittest.skipUnless(_HAVE_MINISIGN, "minisign not installed")
    def test_honest_set_signs_and_verifies(self):
        # kill: any refusal leg that fires on a conforming set.
        sec = os.path.join(self.dir, "img.sec")
        pub = os.path.join(self.dir, "img.pub")
        subprocess.run(["minisign", "-G", "-W", "-p", pub, "-s", sec],
                       check=True, capture_output=True)
        files, sums = _write_set(self.dir)
        rc, err = _run_main(["sign-manifest", "--manifest", sums,
                             "--seckey", sec] + files)
        self.assertEqual(rc, 0, err)
        r = subprocess.run(["minisign", "-V", "-p", pub, "-m", sums,
                            "-x", sums + ".minisig"], capture_output=True)
        self.assertEqual(r.returncode, 0, r.stderr.decode())

    def test_ssot_members_are_the_bake_four(self):
        # kill: rename/add/drop a template without updating bake.
        self.assertEqual(sign.BAKE_SET_TEMPLATES, (
            "xpf-{ver}.qcow2",
            "xpf-{ver}.incus-metadata.tar.gz",
            "xpf-{ver}.manifest",
            "xpf-{ver}.pkgs",
        ))
        self.assertEqual(sign.bake_set_basenames("1.2.3"), [
            "xpf-1.2.3.qcow2", "xpf-1.2.3.incus-metadata.tar.gz",
            "xpf-1.2.3.manifest", "xpf-1.2.3.pkgs"])

    def test_reduced_set_refused_library_leaves_bytes_identical(self):
        # kill: drop the set-equality check in assert_bake_set.
        files, sums = _write_set(self.dir, omit=(".pkgs",))
        old_sums, sums_mtime = _freeze(sums, b"live-manifest-bytes\n")
        old_sig, sig_mtime = _freeze(sums + ".minisig", b"old-sig-bytes\n")
        with self.assertRaises(sign.SignError) as ctx:
            sign.assert_bake_set(sums, files)
        self.assertIn("four-file set", str(ctx.exception))
        self.assertEqual(Path(sums).read_bytes(), old_sums)
        self.assertEqual(os.stat(sums).st_mtime, sums_mtime)
        self.assertEqual(Path(sums + ".minisig").read_bytes(), old_sig)
        self.assertEqual(os.stat(sums + ".minisig").st_mtime, sig_mtime)

    def test_reduced_set_refused_cli(self):
        # kill: drop the is_bake_manifest gate call in _main.
        files, sums = _write_set(self.dir, omit=(".pkgs",))
        old_sums, _ = _freeze(sums, b"live-manifest-bytes\n")
        rc, err = _run_main(["sign-manifest", "--manifest", sums,
                             "--seckey", "/nonexistent.sec"] + files)
        self.assertEqual(rc, 1)
        self.assertTrue(err.startswith("ERROR:"), err)
        self.assertIn("four-file set", err)
        self.assertNotIn("Traceback", err)
        self.assertEqual(Path(sums).read_bytes(), old_sums)
        self.assertFalse(os.path.exists(sums + ".minisig"))

    def test_sign_failure_leaves_live_files_identical(self):
        # kill: write-then-sign in place instead of temp+rename (#10119).
        # The gate PASSES (honest set); minisign then fails on the bogus key —
        # and neither the live manifest nor the live .minisig may change.
        files, sums = _write_set(self.dir)
        sign.write_manifest(sums, files)
        old_sums, sums_mtime = _freeze(sums, Path(sums).read_bytes())
        old_sig, sig_mtime = _freeze(sums + ".minisig", b"stale-sig-bytes\n")
        rc, err = _run_main(["sign-manifest", "--manifest", sums,
                             "--seckey", "/nonexistent.sec"] + files)
        self.assertEqual(rc, 1)
        self.assertTrue(err.startswith("ERROR:"), err)
        self.assertIn(
            "minisign sign failed" if _HAVE_MINISIGN else "minisign not found",
            err,
        )
        self.assertNotIn("Traceback", err)
        self.assertEqual(Path(sums).read_bytes(), old_sums)
        self.assertEqual(os.stat(sums).st_mtime, sums_mtime)
        self.assertEqual(Path(sums + ".minisig").read_bytes(), old_sig)
        self.assertEqual(os.stat(sums + ".minisig").st_mtime, sig_mtime)

    def test_extra_file_refused(self):
        # kill: compare with subset instead of equality.
        files, sums = _write_set(self.dir, extra=("xpf-9.9.20.extra",))
        with self.assertRaises(sign.SignError) as ctx:
            sign.assert_bake_set(sums, files)
        self.assertIn("four-file set", str(ctx.exception))

    def test_validated_false_refused(self):
        # kill: drop the validated leg.
        files, sums = _write_set(self.dir, validated=False)
        with self.assertRaises(sign.SignError) as ctx:
            sign.assert_bake_set(sums, files)
        self.assertIn("validated=", str(ctx.exception))

    def test_base_pinned_false_refused(self):
        # kill: drop the base_image_pinned leg.
        files, sums = _write_set(self.dir, base_pinned=False)
        with self.assertRaises(sign.SignError) as ctx:
            sign.assert_bake_set(sums, files)
        self.assertIn("base_image_pinned=", str(ctx.exception))

    def test_missing_guest_kernel_refused(self):
        # kill: drop the guest_kernel leg.
        files, sums = _write_set(self.dir, guest_kernel=None)
        with self.assertRaises(sign.SignError) as ctx:
            sign.assert_bake_set(sums, files)
        self.assertIn("guest_kernel", str(ctx.exception))

    def test_scattered_set_refused(self):
        # kill: drop the sibling-directory check.
        files, sums = _write_set(self.dir, omit=(".pkgs",))
        other = os.path.join(self.dir, "elsewhere")
        os.mkdir(other)
        stray = os.path.join(other, f"xpf-{VER}.pkgs")
        shutil.copy(os.path.join(self.dir, f"xpf-{VER}.pkgs"), stray)
        files.append(stray)
        with self.assertRaises(sign.SignError) as ctx:
            sign.assert_bake_set(sums, files)
        self.assertIn("not beside the manifest", str(ctx.exception))

    def test_dotdot_version_refused(self):
        # kill: skip validate_version on the derived ver.
        sums = os.path.join(self.dir, "xpf-...SHA256SUMS")
        with self.assertRaises(sign.SignError) as ctx:
            sign.assert_bake_set(sums, [])
        self.assertIn("safe version", str(ctx.exception))

    def test_leading_dash_version_refused(self):
        # kill: skip validate_version on the derived ver.
        sums = os.path.join(self.dir, "xpf--1.2.3.SHA256SUMS")
        with self.assertRaises(sign.SignError) as ctx:
            sign.assert_bake_set(sums, [])
        self.assertIn("must not start with", str(ctx.exception))

    def test_is_bake_manifest_scoping(self):
        # kill: broaden/narrow the gate predicate.
        self.assertTrue(sign.is_bake_manifest("dist/xpf-1.2.3.SHA256SUMS"))
        self.assertTrue(sign.is_bake_manifest("xpf-0.0.0-selftest.SHA256SUMS"))
        for other in ("scratch.SHA256SUMS", "xpf-1.2.3.qcow2", "SHA256SUMS",
                      "xpf-1.2.3.SHA256SUMS.minisig", "xpf-.txt"):
            self.assertFalse(sign.is_bake_manifest(other), other)

    @unittest.skipUnless(_HAVE_MINISIGN, "minisign not installed")
    def test_non_bake_basename_stays_permissive(self):
        # kill: apply the gate to every manifest name. Pins the adjudicated
        # scoping: only publish-discovered names are gated.
        sec = os.path.join(self.dir, "img.sec")
        pub = os.path.join(self.dir, "img.pub")
        subprocess.run(["minisign", "-G", "-W", "-p", pub, "-s", sec],
                       check=True, capture_output=True)
        lone = os.path.join(self.dir, "lone.bin")
        Path(lone).write_text("lone\n")
        sums = os.path.join(self.dir, "scratch.SHA256SUMS")
        rc, err = _run_main(["sign-manifest", "--manifest", sums,
                             "--seckey", sec, lone])
        self.assertEqual(rc, 0, err)

    def test_version_parity_with_bake(self):
        # kill: widen/narrow sign's charset, or re-add a divergent bake copy
        # (#5992; unified in sign.py #16190 — bake is a die()-adapter, and
        # the per-sink Go fixture lives in test_version_fixture_16190.py).
        bad = ["../../../../etc/cron.d/x", "1.0/../x", "..", ".", "a/b",
               "a\\b", "/abs/1.2.3", "-rf", ".hidden", "1.0%n", "1.0 2.0",
               "a;rm -rf /", "a$(whoami)", "1:2.3.4", ""]
        good = ["1.2.3", "1.2.3-5-gabcdef", "1.2.3-dirty", "1.0.0+build.7",
                "1.0.0~rc1", "v1.2.3", "dev", "0.9.0+deb1", "9.9.20",
                "8l-broken"]
        for v in bad + good:
            try:
                bake.validate_version(v, "--version")
                bake_ok = True
            except SystemExit:
                bake_ok = False
            try:
                sign.validate_version(v, "--version")
                sign_ok = True
            except sign.SignError:
                sign_ok = False
            self.assertEqual(sign_ok, bake_ok,
                             f"sign vs bake disagree on {v!r}")


@unittest.skipUnless(_HAVE_MINISIGN, "minisign not installed")
class ResignContentIntegrityTests(unittest.TestCase):
    """#10120: a re-sign must bind to the previously recorded file bytes."""

    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="xpf-10120-")
        self.addCleanup(shutil.rmtree, self.dir, ignore_errors=True)

    def _signed_set(self):
        sec = os.path.join(self.dir, "img.sec")
        pub = os.path.join(self.dir, "img.pub")
        subprocess.run(["minisign", "-G", "-W", "-p", pub, "-s", sec],
                       check=True, capture_output=True)
        files, sums = _write_set(self.dir)
        rc, err = _run_main(["sign-manifest", "--manifest", sums,
                             "--seckey", sec] + files)
        self.assertEqual(rc, 0, err)
        return sec, pub, files, sums

    def _resign(self, sec, files, sums):
        return _run_main(["sign-manifest", "--manifest", sums,
                          "--seckey", sec] + files)

    @staticmethod
    def _flip_first_byte(path):
        data = bytearray(path.read_bytes())
        data[0] ^= 0xFF
        path.write_bytes(data)

    def _assert_tampered_refused(self, suffix, mutate):
        sec, _pub, files, sums = self._signed_set()
        target = next(path for path in files if path.endswith(suffix))
        old_sums = Path(sums).read_bytes()
        old_sig = Path(sums + ".minisig").read_bytes()
        mutate(Path(target))
        rc, err = self._resign(sec, files, sums)
        self.assertEqual(rc, 1, err)
        self.assertIn(os.path.basename(target), err)
        self.assertIn("recorded hash", err)
        self.assertEqual(Path(sums).read_bytes(), old_sums)
        self.assertEqual(Path(sums + ".minisig").read_bytes(), old_sig)

    def test_qcow2_byte_tamper_refused(self):
        # kill: remove the recorded-hash comparison from the re-sign gate.
        self._assert_tampered_refused(
            ".qcow2", self._flip_first_byte)

    def test_metadata_byte_tamper_refused(self):
        # kill: remove the recorded-hash comparison from the re-sign gate.
        self._assert_tampered_refused(
            ".incus-metadata.tar.gz", self._flip_first_byte)

    def test_pkgs_byte_tamper_refused(self):
        # kill: skip the pkgs member in the recorded-hash comparison loop.
        self._assert_tampered_refused(
            ".pkgs", self._flip_first_byte)

    def test_sidecar_byte_tamper_preserving_flags_refused(self):
        # kill: only compare sidecar flags, not all recorded sidecar bytes.
        self._assert_tampered_refused(
            ".manifest",
            lambda path: path.write_bytes(
                path.read_bytes() + b"# non-flag byte tamper\n"))

    def test_untampered_resign_succeeds(self):
        # kill: reject every existing manifest, including an honest recovery.
        sec, pub, files, sums = self._signed_set()
        rc, err = self._resign(sec, files, sums)
        self.assertEqual(rc, 0, err)
        verified = subprocess.run(
            ["minisign", "-V", "-p", pub, "-m", sums,
             "-x", sums + ".minisig"],
            capture_output=True)
        self.assertEqual(verified.returncode, 0,
                         verified.stderr.decode())

    def test_resign_uses_each_checked_hash_once(self):
        # kill: re-hash live bytes again while rendering the signed manifest.
        sec, _pub, files, sums = self._signed_set()
        with mock.patch.object(sign, "sha256_file",
                               wraps=sign.sha256_file) as hashed:
            rc, err = self._resign(sec, files, sums)
        self.assertEqual(rc, 0, err)
        self.assertEqual(hashed.call_count, len(files))


class OSErrorHandlingTests(unittest.TestCase):
    """F-064: missing/unreadable inputs fail as ERROR, not traceback."""

    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="xpf-9920-")
        self.addCleanup(shutil.rmtree, self.dir, ignore_errors=True)

    def _assert_error_not_traceback(self, argv):
        # FAIL-form: on base _main RAISES (traceback to the caller), so a bare
        # _run_main call would ERROR instead of FAIL. try/except + fail keeps
        # the cell FAIL-on-base.
        buf = io.StringIO()
        try:
            with contextlib.redirect_stderr(buf):
                rc = sign._main(argv)
        except Exception as e:  # noqa: BLE001 — the assertion IS no-raise
            self.fail(f"_main raised {type(e).__name__}: {e}")
        err = buf.getvalue()
        self.assertEqual(rc, 1)
        self.assertTrue(err.startswith("ERROR:"), err)
        self.assertNotIn("Traceback", err)
        return err

    def test_missing_file_is_error_not_traceback(self):
        # kill: drop the OSError handler in _main.
        sums = os.path.join(self.dir, "scratch.SHA256SUMS")
        err = self._assert_error_not_traceback(
            ["sign-manifest", "--manifest", sums,
             "--seckey", "/nonexistent.sec", "/nonexistent-file-xyz"])
        self.assertIn("nonexistent-file-xyz", err)

    def test_missing_artifact_in_bake_set_is_error(self):
        # kill: drop the OSError handler in _main. Strict checks pass (the set
        # is NAMED right); the hash read then fails on the deleted file.
        files, sums = _write_set(self.dir)
        os.remove(os.path.join(self.dir, f"xpf-{VER}.qcow2"))
        err = self._assert_error_not_traceback(
            ["sign-manifest", "--manifest", sums,
             "--seckey", "/nonexistent.sec"] + files)
        self.assertIn(f"xpf-{VER}.qcow2", err)


@unittest.skipUnless(_HAVE_MINISIGN, "minisign not installed")
class PublishCompletenessTests(unittest.TestCase):
    """Parent review: gate_images enforces the four-file set, closing the
    direct-sign, library, and rename bypasses of the basename-scoped CLI gate
    (publish previously verified listed files only, and the orphan sweep only
    fires for files PRESENT but uncovered — a manifest that OMITS qcow2 or the
    metadata tarball published a partial set)."""

    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="xpf-9920-pub-")
        self.addCleanup(shutil.rmtree, self.dir, ignore_errors=True)
        # Keys live OUTSIDE dist: the default-deny sweep refuses stray files.
        self.keys = tempfile.mkdtemp(prefix="xpf-9920-keys-")
        self.addCleanup(shutil.rmtree, self.keys, ignore_errors=True)
        self.pub = os.path.join(self.keys, "img.pub")
        self.sec = os.path.join(self.keys, "img.sec")
        subprocess.run(["minisign", "-G", "-W", "-p", self.pub,
                        "-s", self.sec],
                       check=True, capture_output=True)
        self._old_env = os.environ.get("XPF_IMAGE_PUBKEY")
        os.environ["XPF_IMAGE_PUBKEY"] = self.pub
        self.addCleanup(self._restore_env)

    def _restore_env(self):
        if self._old_env is None:
            os.environ.pop("XPF_IMAGE_PUBKEY", None)
        else:
            os.environ["XPF_IMAGE_PUBKEY"] = self._old_env

    def _signed_dist(self, omit=()):
        """Genuinely-signed dist: 4-file set minus `omit` (disk AND manifest).

        Signed via the LOW-LEVEL library — the bypass spelling the CLI gate
        cannot see — proving the publish boundary holds regardless of how the
        signature was produced."""
        files, sums = _write_set(self.dir, omit=omit)
        sign.write_manifest(sums, files)
        sign.sign_manifest(sums, self.sec, comment="9920-pubtest")
        return sums

    def _refused(self, needle, needle2=None):
        with self.assertRaises(SystemExit) as ctx:
            publish.gate_images(self.dir, require_installer=False)
        self.assertNotEqual(ctx.exception.code, 0)
        self.assertIn(needle, str(ctx.exception.code))
        if needle2:
            self.assertIn(needle2, str(ctx.exception.code))

    def test_missing_qcow2_refused(self):
        # kill: drop the set(checks)==SSOT check in gate_images.
        self._signed_dist(omit=(".qcow2",))
        self._refused("four-file set", f"xpf-{VER}.qcow2")

    def test_missing_metadata_refused(self):
        # kill: drop the set(checks)==SSOT check in gate_images.
        self._signed_dist(omit=("incus-metadata.tar.gz",))
        self._refused("four-file set", "incus-metadata")

    def test_complete_set_passes_images_gate(self):
        # kill: any over-strict membership comparison (e.g. order-sensitive).
        self._signed_dist()
        versions, _pub = publish.gate_images(self.dir,
                                             require_installer=False)
        self.assertIn(VER, versions)


class HelperPinTests(unittest.TestCase):
    """F-148: the helper toolchain pin exists, parses strictly, and is enforced."""

    def test_toolchain_toml_pins_exact_version(self):
        # kill: delete the pin file or float the channel.
        toml_path = _ROOT / "userspace-dp" / "rust-toolchain.toml"
        self.assertTrue(toml_path.is_file(),
                        "userspace-dp/rust-toolchain.toml is missing")
        with open(toml_path, "rb") as f:
            data = tomllib.load(f)
        channel = data["toolchain"]["channel"]
        self.assertRegex(channel, r"\A\d+\.\d+\.\d+\Z")

    def _script(self, toml_text=None, cargo=None):
        script = (_ROOT / "userspace-dp" / "build_support"
                  / "dp-toolchain.sh")
        if toml_text is None:
            toml = str(_ROOT / "userspace-dp" / "rust-toolchain.toml")
        else:
            d = tempfile.mkdtemp(prefix="xpf-9920-toml-")
            self.addCleanup(shutil.rmtree, d, ignore_errors=True)
            toml = os.path.join(d, "rust-toolchain.toml")
            Path(toml).write_text(toml_text)
        argv = ["sh", str(script), toml] + ([cargo] if cargo else [])
        return subprocess.run(argv, capture_output=True, text=True)

    def test_pin_script_prints_pin_for_good_toml(self):
        # kill: break the happy path (wrong table scope, bad print).
        r = self._script()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertRegex(r.stdout.strip(), r"\A\d+\.\d+\.\d+\Z")

    def test_pin_script_tolerates_trailing_comments(self):
        # kill: anchor the section match at line end (valid TOML refused).
        r = self._script('[toolchain] # trailing comment\n'
                         'channel = "1.2.3" # pinned\n')
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout.strip(), "1.2.3")

    def test_pin_script_rejects_interior_whitespace(self):
        # kill: strip-all-whitespace normalization ("1.98 .1" -> 1.98.1).
        r = self._script('[toolchain]\nchannel = "1.98 .1"\n')
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("X.Y.Z", r.stderr)

    def test_pin_script_rejects_unquoted_channel(self):
        # kill: accept bare values (invalid TOML — strings must be quoted).
        r = self._script('[toolchain]\nchannel = 1.2.3\n')
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("X.Y.Z", r.stderr)

    def test_pin_script_rejects_unpinned_channel(self):
        # kill: accept any channel string (e.g. "stable" floats).
        r = self._script('[toolchain]\nchannel = "stable"\n')
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("X.Y.Z", r.stderr)

    def test_pin_script_rejects_wrong_table_channel(self):
        # kill: match channel outside [toolchain].
        r = self._script('[other]\nchannel = "1.2.3"\n')
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("exactly one", r.stderr)

    def test_pin_script_rejects_duplicate_channel(self):
        # kill: silently take the first of two channels.
        r = self._script('[toolchain]\nchannel = "1.2.3"\n'
                         'channel = "1.2.4"\n')
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("exactly one", r.stderr)

    def test_pin_script_rejects_missing_file(self):
        # kill: default to unpinned when the SSOT is absent.
        script = (_ROOT / "userspace-dp" / "build_support"
                  / "dp-toolchain.sh")
        r = subprocess.run(["sh", str(script), "/nonexistent.toml"],
                           capture_output=True, text=True)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("missing", r.stderr)

    def test_pin_script_verifies_cargo_toolchain(self):
        # kill: skip the cargo usability check (non-rustup cargo then fails
        # cryptically mid-build instead of loudly here).
        d = tempfile.mkdtemp(prefix="xpf-9920-cargo-")
        self.addCleanup(shutil.rmtree, d, ignore_errors=True)
        good = os.path.join(d, "cargo-good")
        Path(good).write_text("#!/bin/sh\nexit 0\n")
        os.chmod(good, 0o755)
        r = self._script(cargo=good)
        self.assertEqual(r.returncode, 0, r.stderr)
        bad = os.path.join(d, "cargo-bad")
        Path(bad).write_text("#!/bin/sh\nexit 1\n")
        os.chmod(bad, 0o755)
        r = self._script(cargo=bad)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("not usable", r.stderr)

    @staticmethod
    def _logical_recipe_lines(makefile_text: str):
        """Yield (target, start_lineno, joined_cmd) for every recipe command."""
        target = "<none>"
        lines = makefile_text.splitlines()
        i = 0
        while i < len(lines):
            line = lines[i]
            m = re.match(r"^([A-Za-z0-9_.-]+)\s*:(?!=)", line)
            if m and not line.startswith("."):
                target = m.group(1)
                i += 1
                continue
            if line.startswith("\t"):
                start = i + 1
                parts = [line]
                while parts[-1].endswith("\\") and i + 1 < len(lines):
                    parts[-1] = parts[-1][:-1]
                    i += 1
                    parts.append(lines[i])
                joined = " ".join(p.strip() for p in parts)
                if not joined.startswith("#"):
                    yield target, start, joined
            i += 1

    @staticmethod
    def _strip_echo_literals(cmd: str) -> str:
        """Drop quoted arguments to echo so prose diagnostics do not look like cargo calls."""
        return re.sub(
            r"""\becho\s+(?:"[^"]*"|'[^']*')""",
            "echo ",
            cmd,
        )

    @classmethod
    def _has_direct_cargo_invocation(cls, cmd: str) -> bool:
        """True iff `cmd` invokes cargo / $(CARGO) / $CARGO directly (not via dp-cargo.sh).

        CARGO="$(CARGO)" / CARGO=$(CARGO) env assignments and CARGO_TARGET_DIR
        references are NOT direct cargo invocations. Catches path-qualified
        `/path/to/cargo`, leading flags (`cargo --locked build`, `cargo -q test`),
        and shell-variable `"$CARGO"` / `$$CARGO` invocations inside `sh -c`.
        """
        scrubbed = cls._strip_echo_literals(cmd)
        # Strip valid env assignments of the form `CARGO="$(CARGO)"` or `CARGO=$(CARGO)`
        scrubbed = re.sub(
            r"""\bCARGO=(?:"\$\(CARGO\)"|'\$\(CARGO\)'|\$\(CARGO\)|"\$\{CARGO\}"|\$\{CARGO\})""",
            "",
            scrubbed,
        )
        # Any remaining $(CARGO) or ${CARGO} is a direct invocation (e.g. `$(CARGO) build`).
        if re.search(r"""\$\(CARGO\)|\$\{CARGO\}""", scrubbed):
            return True
        # Shell-variable $CARGO / $$CARGO / ${CARGO} / $${CARGO} (e.g. inside `sh -c`),
        # excluding CARGO_* variables such as CARGO_TARGET_DIR.
        if re.search(r"""\$\$?(?:CARGO(?![A-Za-z0-9_])|\{CARGO\})""", scrubbed):
            return True
        # Word-bounded or path-qualified `cargo` (e.g. `cargo`, `/usr/bin/cargo`,
        # `$(HOME)/.cargo/bin/cargo`) with optional leading flags (`--locked`, `-q`,
        # `--offline`, etc.) before `+<toolchain>` or a cargo subcommand.
        # Drop `/` from the negative lookbehind so `/path/to/cargo` matches while
        # `dp-cargo.sh` / `clean-shared-cargo-selftest.sh` stay ignored.
        if re.search(
            r"""(?<![A-Za-z0-9_-])cargo\b["']?\s+(?:(?:-[A-Za-z0-9_-]+(?:=\S+)?|\+\S+)\s+)*(?:\+\S+|build|test|check|clippy|rustc|bench|run|metadata|doc|fetch|update|clean|install|nextest)\b""",
            scrubbed,
        ):
            return True
        return False

    @classmethod
    def _unwrapped_helper_runners(cls, cmd: str) -> list[str]:
        """Return helper runner names in `cmd` not directly wrapped by `dp-cargo.sh --exec`."""
        scrubbed = cls._strip_echo_literals(cmd)
        unwrapped: list[str] = []
        for runner in ("scripts/debug-leg-census.py", "scripts/rust-lint-baseline.py"):
            total = len(re.findall(re.escape(runner), scrubbed))
            if not total:
                continue
            wrapped = len(
                re.findall(
                    r"""userspace-dp/build_support/dp-cargo\.sh\s+--exec\s+(?:\S+/)?python3\s+"""
                    + re.escape(runner),
                    scrubbed,
                )
            )
            if wrapped != total:
                unwrapped.append(runner)
        return unwrapped

    @classmethod
    def _audit_cargo_pin_contract(
        cls,
        makefile_text: str,
        wrapper_text: str,
        helper_text: str | None = None,
    ) -> list[str]:
        """Audit Makefile + dp-cargo.sh + build-helper.sh against #9920/#9726/#17300/#19427."""
        violations: list[str] = []
        wrapped_targets: set[str] = set()
        dp_wrapper = "userspace-dp/build_support/dp-cargo.sh"
        dp_helper = "userspace-dp/build_support/build-helper.sh"

        for target, lineno, cmd in cls._logical_recipe_lines(makefile_text):
            if "dp-toolchain.sh" in cmd:
                violations.append(
                    f"{target}:{lineno}: direct dp-toolchain.sh prelude remains; use {dp_wrapper}"
                )
            mentions_dp_manifest = "userspace-dp/Cargo.toml" in cmd
            mentions_dp_helper = dp_helper in cmd
            mentions_dp_runner = (
                "scripts/rust-lint-baseline.py" in cmd
                or "scripts/debug-leg-census.py" in cmd
            )
            mentions_other_manifest = bool(
                re.search(r"--manifest-path\s+test/incus/[^\s]+/Cargo\.toml", cmd)
            )
            direct_cargo = cls._has_direct_cargo_invocation(cmd)
            unwrapped_runners = cls._unwrapped_helper_runners(cmd)

            needs_wrapper = (
                mentions_dp_manifest
                or mentions_dp_helper
                or mentions_dp_runner
                or (direct_cargo and not mentions_other_manifest)
            )
            if not needs_wrapper:
                continue
            uses_authorized_helper = (
                target == "build-userspace-dp"
                and mentions_dp_helper
                and not direct_cargo
                and not unwrapped_runners
            )
            if dp_wrapper not in cmd and not uses_authorized_helper:
                violations.append(
                    f"{target}:{lineno}: missing {dp_wrapper} wrapper on cargo recipe: {cmd}"
                )
            if direct_cargo:
                violations.append(
                    f"{target}:{lineno}: direct unpinned cargo invocation present: {cmd}"
                )
            if unwrapped_runners:
                violations.append(
                    f"{target}:{lineno}: helper runner(s) {unwrapped_runners} not wrapped with `{dp_wrapper} --exec`: {cmd}"
                )
            if (dp_wrapper in cmd or uses_authorized_helper) and not direct_cargo and not unwrapped_runners:
                wrapped_targets.add(target)

        required_targets = {
            "build-userspace-dp",
            "build-userspace-dp-debug-log",
            "test-rust",
            "test-xfrm-lifecycle",
            "check-userspace-dt-needed",
        }
        missing_targets = sorted(required_targets - wrapped_targets)
        if missing_targets:
            violations.append(
                f"expected wrapped cargo recipes missing from Makefile: {missing_targets}"
            )

        wrapper_code = "\n".join(
            line for line in wrapper_text.splitlines()
            if not line.lstrip().startswith("#")
        )
        if "dp-toolchain.sh" not in wrapper_code or "rust-toolchain.toml" not in wrapper_code:
            violations.append(
                "dp-cargo.sh must resolve userspace-dp/rust-toolchain.toml via dp-toolchain.sh (#9920)"
            )
        if "linked-libs-stamp.sh" not in wrapper_code or "export XPF_LINKED_LIBS_STAMP=" not in wrapper_code:
            violations.append(
                "dp-cargo.sh must compute and export XPF_LINKED_LIBS_STAMP via linked-libs-stamp.sh (#9726)"
            )
        if "dp-source-stamp.sh" not in wrapper_code or "export XPF_DP_SOURCE_STAMP=" not in wrapper_code:
            violations.append(
                "dp-cargo.sh must compute and export XPF_DP_SOURCE_STAMP via dp-source-stamp.sh (#19427)"
            )
        if not re.search(r'exec\s+"\$\{?CARGO_BIN\}?"\s+"\+\$\{?pin\}?"\s+"\$@"', wrapper_code):
            violations.append(
                'dp-cargo.sh must exec "$CARGO_BIN" "+$pin" "$@" (#9920)'
            )

        if helper_text is None:
            helper_text = (
                _ROOT / "userspace-dp" / "build_support" / "build-helper.sh"
            ).read_text()
        helper_code = "\n".join(
            line for line in helper_text.splitlines()
            if not line.lstrip().startswith("#")
        )
        # Collapse line continuations for helper-script auditing.
        helper_joined = re.sub(r"\\\n\s*", " ", helper_code)
        if not re.search(r'sh\s+"\$SCRIPT_DIR/dp-cargo\.sh"\s+clean\b', helper_joined):
            violations.append(
                "build-helper.sh must route `clean` through dp-cargo.sh (#19427)"
            )
        if not re.search(r'sh\s+"\$SCRIPT_DIR/dp-cargo\.sh"\s+build\b', helper_joined):
            violations.append(
                "build-helper.sh must route `build` through dp-cargo.sh (#19427)"
            )
        for line in helper_joined.splitlines():
            scrubbed = cls._strip_echo_literals(line)
            scrubbed = re.sub(r'\bCARGO_BIN=\$\{CARGO:-cargo\}', "", scrubbed)
            scrubbed = re.sub(r'\bCARGO="\$CARGO_BIN"', "", scrubbed)
            if cls._has_direct_cargo_invocation(scrubbed) or re.search(
                r'(?<!=)"\$\{?CARGO_BIN\}?"\s+', scrubbed
            ):
                violations.append(
                    f"build-helper.sh invokes unpinned cargo directly: {line.strip()}"
                )
        return violations

    def test_all_cargo_recipes_use_pinned_toolchain(self):
        # kill: drop dp-cargo.sh / build-helper.sh from any userspace-dp cargo
        # recipe, add an unpinned cargo run anywhere in Makefile or
        # build-helper.sh, or drop the #9726/#19427 stamps from dp-cargo.sh.
        makefile_text = (_ROOT / "Makefile").read_text()
        wrapper_path = _ROOT / "userspace-dp" / "build_support" / "dp-cargo.sh"
        helper_path = _ROOT / "userspace-dp" / "build_support" / "build-helper.sh"
        self.assertTrue(wrapper_path.is_file(), "dp-cargo.sh is missing")
        self.assertTrue(os.access(wrapper_path, os.X_OK), "dp-cargo.sh must be executable")
        self.assertTrue(helper_path.is_file(), "build-helper.sh is missing")
        self.assertTrue(os.access(helper_path, os.X_OK), "build-helper.sh must be executable")
        wrapper_text = wrapper_path.read_text()
        helper_text = helper_path.read_text()
        violations = self._audit_cargo_pin_contract(
            makefile_text, wrapper_text, helper_text
        )
        self.assertEqual(violations, [], "\n".join(violations))

    def test_pin_guard_mutation_matrix_17300(self):
        # Verify the 3 original positive controls AND all #17300/#19427 mutations
        # (M1 test-xfrm-lifecycle, M2 check-userspace-dt-needed, M3 new recipe,
        # M4 dropped #9726 stamp, M5 dropped dp-cargo.sh in build-helper.sh,
        # M6 dropped #19427 stamp) all red the guard.
        makefile_text = (_ROOT / "Makefile").read_text()
        wrapper_text = (
            _ROOT / "userspace-dp" / "build_support" / "dp-cargo.sh"
        ).read_text()
        helper_text = (
            _ROOT / "userspace-dp" / "build_support" / "build-helper.sh"
        ).read_text()

        # Positive control 1: unpinned cargo in build-userspace-dp.
        m_pc1 = makefile_text.replace(
            'CARGO="$(CARGO)" sh userspace-dp/build_support/build-helper.sh "$(CARGO_TARGET_DIR)" ./xpf-userspace-dp',
            '$(CARGO) build --manifest-path userspace-dp/Cargo.toml --release',
            1,
        )
        self.assertNotEqual(m_pc1, makefile_text)
        self.assertTrue(self._audit_cargo_pin_contract(m_pc1, wrapper_text, helper_text))

        # Positive control 2: unpinned cargo in build-userspace-dp-debug-log.
        m_pc2 = makefile_text.replace(
            'CARGO="$(CARGO)" userspace-dp/build_support/dp-cargo.sh build --manifest-path userspace-dp/Cargo.toml --release --features debug-log',
            '$(CARGO) build --manifest-path userspace-dp/Cargo.toml --release --features debug-log',
            1,
        )
        self.assertNotEqual(m_pc2, makefile_text)
        self.assertTrue(self._audit_cargo_pin_contract(m_pc2, wrapper_text))

        # Positive control 3: unpinned cargo in test-rust (Leg 0).
        m_pc3 = makefile_text.replace(
            'CARGO="$(CARGO)" userspace-dp/build_support/dp-cargo.sh check --manifest-path userspace-dp/Cargo.toml --benches',
            '$(CARGO) check --manifest-path userspace-dp/Cargo.toml --benches',
            1,
        )
        self.assertNotEqual(m_pc3, makefile_text)
        self.assertTrue(self._audit_cargo_pin_contract(m_pc3, wrapper_text))

        # M1: unpinned cargo in test-xfrm-lifecycle.
        m1 = makefile_text.replace(
            'XPF_REQUIRE_XFRM_LIFECYCLE=1 CARGO="$(CARGO)" userspace-dp/build_support/dp-cargo.sh test --manifest-path userspace-dp/Cargo.toml --release',
            'XPF_REQUIRE_XFRM_LIFECYCLE=1 $(CARGO) test --manifest-path userspace-dp/Cargo.toml --release',
            1,
        )
        self.assertNotEqual(m1, makefile_text)
        self.assertTrue(self._audit_cargo_pin_contract(m1, wrapper_text))

        # M2: unpinned cargo in check-userspace-dt-needed.
        m2 = makefile_text.replace(
            'CARGO="$(CARGO)" userspace-dp/build_support/dp-cargo.sh rustc --manifest-path userspace-dp/Cargo.toml --release --bin xpf-userspace-dp',
            '"$(CARGO)" rustc --manifest-path userspace-dp/Cargo.toml --release --bin xpf-userspace-dp',
            1,
        )
        self.assertNotEqual(m2, makefile_text)
        self.assertTrue(self._audit_cargo_pin_contract(m2, wrapper_text))

        # M3: new recipe invoking cargo without dp-cargo.sh (both manifest and bare forms).
        m3a = makefile_text + "\nnew-unpinned-recipe:\n\t$(CARGO) test --manifest-path userspace-dp/Cargo.toml\n"
        self.assertTrue(self._audit_cargo_pin_contract(m3a, wrapper_text))
        m3b = makefile_text + "\nnew-bare-cargo:\n\tcargo test\n"
        self.assertTrue(self._audit_cargo_pin_contract(m3b, wrapper_text))

        # M4: dropped #9726 stamp in dp-cargo.sh.
        m4 = wrapper_text.replace('export XPF_LINKED_LIBS_STAMP="$stamp"', "")
        self.assertNotEqual(m4, wrapper_text)
        self.assertTrue(self._audit_cargo_pin_contract(makefile_text, m4, helper_text))

        # M5: dropped dp-cargo.sh in build-helper.sh (direct unpinned cargo call).
        m5a = helper_text.replace(
            'sh "$SCRIPT_DIR/dp-cargo.sh" build',
            '"$CARGO_BIN" build',
            1,
        )
        self.assertNotEqual(m5a, helper_text)
        self.assertTrue(self._audit_cargo_pin_contract(makefile_text, wrapper_text, m5a))
        m5b = helper_text.replace(
            'sh "$SCRIPT_DIR/dp-cargo.sh" clean',
            '"$CARGO_BIN" clean',
            1,
        )
        self.assertNotEqual(m5b, helper_text)
        self.assertTrue(self._audit_cargo_pin_contract(makefile_text, wrapper_text, m5b))

        # M6: dropped #19427 source stamp in dp-cargo.sh.
        m6 = wrapper_text.replace('export XPF_DP_SOURCE_STAMP="$source_stamp"', "")
        self.assertNotEqual(m6, wrapper_text)
        self.assertTrue(self._audit_cargo_pin_contract(makefile_text, m6, helper_text))

        # Round-1 review P1 bypass shapes (all must red the guard):
        # (a) path-qualified cargo invocations.
        for label, line in (
            ("abs-path-cargo", "\t/usr/bin/cargo build --manifest-path userspace-dp/Cargo.toml\n"),
            ("home-path-cargo", "\t$(HOME)/.cargo/bin/cargo test --manifest-path userspace-dp/Cargo.toml\n"),
            ("abs-path-no-manifest", "\t/usr/bin/cargo test\n"),
        ):
            mut = makefile_text + f"\n{label}:\n{line}"
            self.assertTrue(
                self._audit_cargo_pin_contract(mut, wrapper_text),
                f"path-qualified bypass {label} was not caught",
            )

        # (b) leading flags before subcommand + shell-var $CARGO / $$CARGO inside sh -c.
        for label, line in (
            ("leading-locked", "\tcargo --locked build --release\n"),
            ("leading-short-flag", "\tcargo -q test\n"),
            ("leading-offline", "\tcargo --offline check\n"),
            ("shell-var-double-dollar", '\tCARGO="$(CARGO)" userspace-dp/build_support/dp-cargo.sh check --manifest-path userspace-dp/Cargo.toml && sh -c \'"$$CARGO" test --manifest-path userspace-dp/Cargo.toml\'\n'),
            ("shell-var-single-dollar", "\tsh -c '\"$CARGO\" build'\n"),
        ):
            mut = makefile_text + f"\n{label}:\n{line}"
            self.assertTrue(
                self._audit_cargo_pin_contract(mut, wrapper_text),
                f"flag/shell-var bypass {label} was not caught",
            )

        # (c) multi-command helper runner left unwrapped after an unrelated dp-cargo.sh call.
        for label, line in (
            (
                "unwrapped-lint-runner",
                '\tCARGO="$(CARGO)" userspace-dp/build_support/dp-cargo.sh check --manifest-path userspace-dp/Cargo.toml && python3 scripts/rust-lint-baseline.py\n',
            ),
            (
                "unwrapped-census-runner",
                '\tCARGO="$(CARGO)" userspace-dp/build_support/dp-cargo.sh check --manifest-path userspace-dp/Cargo.toml && python3 scripts/debug-leg-census.py --manifest userspace-dp/Cargo.toml\n',
            ),
        ):
            mut = makefile_text + f"\n{label}:\n{line}"
            self.assertTrue(
                self._audit_cargo_pin_contract(mut, wrapper_text),
                f"multi-command runner bypass {label} was not caught",
            )

    def test_dp_cargo_wrapper_behavior_17300(self):
        # Behavioral check: real dp-cargo.sh resolves the pinned toolchain,
        # exports a 32-hex XPF_LINKED_LIBS_STAMP, forwards args to `+<pin>`,
        # supports `--exec`, and fails closed when stamp resolution fails.
        wrapper = _ROOT / "userspace-dp" / "build_support" / "dp-cargo.sh"
        with open(_ROOT / "userspace-dp" / "rust-toolchain.toml", "rb") as f:
            expected_pin = tomllib.load(f)["toolchain"]["channel"]
        d = tempfile.mkdtemp(prefix="xpf-17300-wrapper-")
        self.addCleanup(shutil.rmtree, d, ignore_errors=True)
        for name, body in (
            ("libxdp.a", "stub-libxdp-archive\n"),
            ("libxdp.pc", "Name: libxdp\nVersion: 1.5.5\n"),
            ("libbpf.pc", "Name: libbpf\nVersion: 1.5.0\n"),
        ):
            Path(os.path.join(d, name)).write_text(body)
        stub_pc = os.path.join(d, "pkg-config")
        Path(stub_pc).write_text(
            "#!/bin/sh\n"
            'case "$*" in\n'
            '  "--modversion libxdp") echo "1.5.5" ;;\n'
            f'  "--variable=libdir libxdp") echo "{d}" ;;\n'
            f'  "--variable=pcfiledir libxdp") echo "{d}" ;;\n'
            f'  "--variable=pcfiledir libbpf") echo "{d}" ;;\n'
            '  *) exit 1 ;;\n'
            'esac\n'
        )
        os.chmod(stub_pc, 0o755)
        stub_cargo = os.path.join(d, "cargo-stub")
        Path(stub_cargo).write_text(
            "#!/bin/sh\n"
            'if [ "$2" = "--version" ]; then echo "cargo 0.0.0 (stub)"; exit 0; fi\n'
            'printf "STAMP=%s\\nARGS=%s\\n" "${XPF_LINKED_LIBS_STAMP:-}" "$*"\n'
        )
        os.chmod(stub_cargo, 0o755)
        env = dict(os.environ, CARGO=stub_cargo, PKG_CONFIG=stub_pc)

        # Default mode: execs "$CARGO" "+$pin" "$@" with XPF_LINKED_LIBS_STAMP set.
        r = subprocess.run(
            [str(wrapper), "build", "--manifest-path", "userspace-dp/Cargo.toml", "--release"],
            capture_output=True, text=True, env=env,
        )
        self.assertEqual(r.returncode, 0, r.stderr)
        out_lines = dict(line.split("=", 1) for line in r.stdout.strip().splitlines())
        self.assertRegex(out_lines["STAMP"], r"\A[0-9a-f]{32}\Z")
        self.assertEqual(
            out_lines["ARGS"],
            f"+{expected_pin} build --manifest-path userspace-dp/Cargo.toml --release",
        )

        # --exec mode: exports CARGO, RUSTUP_TOOLCHAIN, XPF_RUST_TOOLCHAIN, XPF_LINKED_LIBS_STAMP.
        r_exec = subprocess.run(
            [
                str(wrapper), "--exec", "sh", "-c",
                'printf "CARGO=%s\\nRT=%s\\nXRT=%s\\nSTAMP=%s\\n" "$CARGO" "$RUSTUP_TOOLCHAIN" "$XPF_RUST_TOOLCHAIN" "$XPF_LINKED_LIBS_STAMP"',
            ],
            capture_output=True, text=True, env=env,
        )
        self.assertEqual(r_exec.returncode, 0, r_exec.stderr)
        exec_lines = dict(line.split("=", 1) for line in r_exec.stdout.strip().splitlines())
        self.assertEqual(exec_lines["CARGO"], stub_cargo)
        self.assertEqual(exec_lines["RT"], expected_pin)
        self.assertEqual(exec_lines["XRT"], expected_pin)
        self.assertEqual(exec_lines["STAMP"], out_lines["STAMP"])

        # Failing PKG_CONFIG must fail closed before execing cargo.
        bad_pc = os.path.join(d, "pkg-config-fail")
        Path(bad_pc).write_text("#!/bin/sh\nexit 1\n")
        os.chmod(bad_pc, 0o755)
        r_bad = subprocess.run(
            [str(wrapper), "build"],
            capture_output=True, text=True,
            env=dict(os.environ, CARGO=stub_cargo, PKG_CONFIG=bad_pc),
        )
        self.assertNotEqual(r_bad.returncode, 0)
        self.assertNotIn("ARGS=", r_bad.stdout)

        # `--exec` with no command must fail fast on usage before running toolchain/stamp probes.
        r_no_cmd = subprocess.run(
            [str(wrapper), "--exec"],
            capture_output=True, text=True,
            env=dict(os.environ, CARGO="/nonexistent/cargo", PKG_CONFIG=bad_pc),
        )
        self.assertNotEqual(r_no_cmd.returncode, 0)
        self.assertIn("--exec requires a command", r_no_cmd.stderr)

    def test_debian_rules_names_pin_file(self):
        # Tripwire only (comment text, weakest cell by design): the claim must
        # name its mechanism so a reader can verify it.
        text = (_ROOT / "debian" / "rules").read_text()
        self.assertIn("userspace-dp/rust-toolchain.toml", text)


if __name__ == "__main__":
    unittest.main()
