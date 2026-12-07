#!/usr/bin/env python3
"""Unit tests for psaab/xpf#9921 F-068 (bake.py half) — freeze gate inputs,
hash the staged bytes, re-assert live-vs-snapshot, sign from memory.

bake.py hashes its checksum manifest pre-gate and signs it post-gate while
the gate boots the live files for minutes. The fix stages the gate-consumed
artifacts (stage_artifacts_for_gate), snapshots {basename: digest} IN MEMORY
at hash time (snapshot_manifest_inputs), re-asserts inside sign_step
(assert_live_matches_manifest, fail-fast), and signs bytes rendered from
that snapshot via a private manifest (sign_manifest_step_from_snapshot) that
is installed over the live pair — the live manifest is never reopened for
signing.

The joint-tamper cell is the key for the assert: rewriting the live sums to
match swapped live artifacts must STILL die, because the snapshot (not the
live sums) is ground truth. The post-parse-swap cell is the key for the
signer: a live-sums replacement landing AFTER the assert's parse (during
the multi-GB rehash) must be refused by the strict bake-set gate before any
signature is created.

RED on revert: no helpers (AttributeError); signing the live pathname fails
the swap cells.
"""

from __future__ import annotations

import errno
import hashlib
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "lib"))
from load_subject import load_subject  # noqa: E402

_HERE = Path(__file__).resolve().parent



bake = load_subject("bake", _HERE / "bake.py")
sign = load_subject("sign", _HERE.parent / "dist" / "sign.py")

_HAVE_MINISIGN = shutil.which("minisign") is not None


class StageTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="xpf-bake9921-")
        self.addCleanup(lambda: __import__("shutil").rmtree(
            self.dir, ignore_errors=True))
        self.work = os.path.join(self.dir, "work")
        os.makedirs(self.work)
        self.out = os.path.join(self.dir, "out")
        os.makedirs(self.out)
        self.qcow = os.path.join(self.out, "xpf-9.qcow2")
        self.meta = os.path.join(self.out, "xpf-9.incus-metadata.tar.gz")
        Path(self.qcow).write_bytes(b"Q" * 1000)
        Path(self.meta).write_bytes(b"M" * 100)
        self.manifest = os.path.join(self.out, "xpf-9.manifest")
        self.pkgs = os.path.join(self.out, "xpf-9.pkgs")
        Path(self.manifest).write_text("validated: true\n")
        Path(self.pkgs).write_text("pkg-a\n")

    def _hash_and_snapshot(self):
        staged = bake.stage_artifacts_for_gate(self.work, self.qcow, self.meta)
        live_inputs = [self.qcow, self.meta, self.manifest, self.pkgs]
        hashing = [staged.get(p, p) for p in live_inputs]
        snap = bake.snapshot_manifest_inputs(hashing)
        sums = os.path.join(self.out, "xpf-9.SHA256SUMS")
        sign.write_manifest(sums, hashing)
        return staged, live_inputs, snap, sums

    def test_stage_copies_bytes_private(self):
        staged = bake.stage_artifacts_for_gate(self.work, self.qcow, self.meta)
        self.assertEqual(set(staged), {self.qcow, self.meta})
        for live, frozen in staged.items():
            self.assertTrue(frozen.startswith(self.work + os.sep))
            self.assertEqual(os.path.basename(frozen), os.path.basename(live))
            self.assertEqual(Path(frozen).read_bytes(), Path(live).read_bytes())
        stage_dir = os.path.dirname(staged[self.qcow])
        self.assertEqual(stat.S_IMODE(os.stat(stage_dir).st_mode), 0o700)

    def test_stage_collision_dies(self):
        other = os.path.join(self.dir, "other")
        os.makedirs(other)
        twin = os.path.join(other, os.path.basename(self.qcow))
        Path(twin).write_bytes(b"twin")
        with self.assertRaises(SystemExit):
            bake.stage_artifacts_for_gate(self.work, self.qcow, twin)

    def test_snapshot_duplicate_basename_dies(self):
        with self.assertRaises(SystemExit):
            bake.snapshot_manifest_inputs([self.qcow, self.qcow])

    def test_assert_passes_when_live_undrifted(self):
        _staged, live_inputs, snap, sums = self._hash_and_snapshot()
        bake.assert_live_matches_manifest(live_inputs, sums, snap)  # no raise

    def test_assert_dies_on_artifact_drift(self):
        _staged, live_inputs, snap, sums = self._hash_and_snapshot()
        Path(self.qcow).write_bytes(b"EVIL-QCOW")
        with self.assertRaises(SystemExit) as ctx:
            bake.assert_live_matches_manifest(live_inputs, sums, snap)
        self.assertIn("drifted", str(ctx.exception))

    def test_assert_dies_on_sidecar_drift(self):
        _staged, live_inputs, snap, sums = self._hash_and_snapshot()
        Path(self.manifest).write_text("validated: false\n")
        with self.assertRaises(SystemExit) as ctx:
            bake.assert_live_matches_manifest(live_inputs, sums, snap)
        self.assertIn("drifted", str(ctx.exception))

    def test_assert_dies_on_joint_sums_plus_artifact_tamper(self):
        # The F-068 forgery: live artifacts swapped AND the live sums file
        # rewritten to match them. A live-vs-live comparison would pass;
        # the in-memory snapshot must still die.
        _staged, live_inputs, snap, sums = self._hash_and_snapshot()
        Path(self.qcow).write_bytes(b"EVIL-QCOW")
        Path(self.meta).write_bytes(b"EVIL-META")
        sign.write_manifest(sums, live_inputs)  # attacker covers their swap
        with self.assertRaises(SystemExit) as ctx:
            bake.assert_live_matches_manifest(live_inputs, sums, snap)
        self.assertIn("drifted", str(ctx.exception))

    def test_assert_dies_on_unparseable_live_sums(self):
        _staged, live_inputs, snap, sums = self._hash_and_snapshot()
        Path(sums).write_text("garbage not a manifest\n")
        with self.assertRaises(SystemExit):
            bake.assert_live_matches_manifest(live_inputs, sums, snap)


class SignFromSnapshotTests(unittest.TestCase):
    """sign_manifest_step_from_snapshot signs memory, never the live file."""

    def setUp(self):
        self._saved_sign_env = {
            name: os.environ.get(name)
            for name in ("XPF_SIGN_SECKEY", "XPF_SIGN_SECKEYS")
        }
        os.environ.pop("XPF_SIGN_SECKEY", None)
        os.environ.pop("XPF_SIGN_SECKEYS", None)
        self.addCleanup(self._restore_sign_env)
        self.dir = tempfile.mkdtemp(prefix="xpf-bakesign9921-")
        self.addCleanup(shutil.rmtree, self.dir, ignore_errors=True)
        self.work = os.path.join(self.dir, "work")
        os.makedirs(self.work)
        self.out = os.path.join(self.dir, "out")
        os.makedirs(self.out)
        self.qcow = os.path.join(self.out, "xpf-9.qcow2")
        self.meta = os.path.join(self.out, "xpf-9.incus-metadata.tar.gz")
        Path(self.qcow).write_bytes(b"Q" * 1000)
        Path(self.meta).write_bytes(b"M" * 100)
        self.manifest = os.path.join(self.out, "xpf-9.manifest")
        self.pkgs = os.path.join(self.out, "xpf-9.pkgs")
        Path(self.manifest).write_text(
            "validated: true\nbase_image_pinned: true\nguest_kernel: 6.18.0\n")
        Path(self.pkgs).write_text("pkg-a\n")

    def _restore_sign_env(self):
        for name, value in self._saved_sign_env.items():
            if value is None:
                os.environ.pop(name, None)
            else:
                os.environ[name] = value

    def _hash_and_snapshot(self):
        staged = bake.stage_artifacts_for_gate(self.work, self.qcow, self.meta)
        live_inputs = [self.qcow, self.meta, self.manifest, self.pkgs]
        hashing = [staged.get(p, p) for p in live_inputs]
        snap = bake.snapshot_manifest_inputs(hashing)
        sums = os.path.join(self.out, "xpf-9.SHA256SUMS")
        sign.write_manifest(sums, hashing)
        return live_inputs, snap, sums

    def _evil_sums_text(self, expected):
        # Attacker manifest: valid format, same basenames, wrong qcow digest.
        # Constructed by replacing the qcow line of the good rendering so the
        # other three lines (and the exact format) stay identical.
        evil_digest = hashlib.sha256(b"EVIL-QCOW-POST-PARSE").hexdigest()
        lines = []
        for line in expected.splitlines():
            digest, base = line.split()
            if base == os.path.basename(self.qcow):
                digest = evil_digest
            lines.append(f"{digest}  {base}\n")
        return "".join(lines)

    def _capture_signer(self, captured):
        def fake_sign_manifest(manifest_path, seckey_path, comment=None,
                               sig_path=None):
            captured["bytes"] = Path(manifest_path).read_bytes()
            captured["path"] = manifest_path
            captured["seckey"] = seckey_path
            sig = sig_path or manifest_path + ".minisig"
            Path(sig).write_bytes(b"DUMMY-SIG")
            return sig
        return fake_sign_manifest

    def _run_sign_step(self, sums, snap, captured):
        with mock.patch.object(bake.sign, "require_minisign",
                               return_value="/usr/bin/minisign"), \
                mock.patch.object(bake.sign, "sign_manifest",
                                  side_effect=self._capture_signer(captured)), \
                mock.patch.dict(os.environ, {
                    "XPF_SIGN_SECKEY": "dummy.sec",
                    "XPF_SIGN_SECKEYS": "",
                }):
            bake.sign_manifest_step_from_snapshot(
                self.out, sums, "9", snap, self.work)

    def test_render_matches_write_manifest_bytes(self):
        _live, snap, sums = self._hash_and_snapshot()
        self.assertEqual(bake.render_snapshot_manifest(snap),
                         Path(sums).read_text())

    def test_sign_refuses_attacker_live_sums(self):
        # Live sums already replaced with attacker bytes BEFORE the sign step;
        # the bake-set gate must refuse instead of signing a stale or altered
        # record.
        _live, snap, sums = self._hash_and_snapshot()
        expected = Path(sums).read_bytes()
        evil = self._evil_sums_text(expected.decode())
        Path(sums).write_text(evil)
        captured = {}
        with self.assertRaises(SystemExit) as ctx:
            self._run_sign_step(sums, snap, captured)
        self.assertIn("bytes differ from recorded hash", str(ctx.exception))
        self.assertEqual(captured, {}, "attacker bytes reached the signer")
        self.assertEqual(Path(sums).read_text(), evil)
        self.assertFalse(os.path.exists(sums + ".minisig"))

    def test_post_parse_live_swap_cannot_reach_signature(self):
        # The parent-review interleaving: the assert parses good live bytes,
        # then a writer swaps the sums file DURING the rehash (multi-GB work
        # takes seconds). The following strict bake-set gate must reject it
        # before the signer sees any bytes.
        live_inputs, snap, sums = self._hash_and_snapshot()
        expected = Path(sums).read_bytes()
        evil = self._evil_sums_text(expected.decode())
        swapped = []
        real_sha = bake.sign.sha256_file

        def swapping_sha(path):
            if path in live_inputs and not swapped:
                # Inside the assert's rehash loop: parse already consumed the
                # good live bytes. Land the replacement now.
                Path(sums).write_text(evil)
                swapped.append(True)
            return real_sha(path)

        with mock.patch.object(bake.sign, "sha256_file",
                               side_effect=swapping_sha):
            bake.assert_live_matches_manifest(live_inputs, sums, snap)
        self.assertTrue(swapped, "swap never fired — test is vacuous")
        self.assertEqual(Path(sums).read_text(), evil,
                         "race setup failed: live sums not replaced")
        captured = {}
        with self.assertRaises(SystemExit) as ctx:
            self._run_sign_step(sums, snap, captured)
        self.assertIn("bytes differ from recorded hash", str(ctx.exception))
        self.assertEqual(captured, {}, "replacement bytes reached the signer")
        self.assertEqual(Path(sums).read_text(), evil)
        self.assertFalse(os.path.exists(sums + ".minisig"))


    def test_sign_without_seckey_warns_and_leaves_live_untouched(self):
        _live, snap, sums = self._hash_and_snapshot()
        expected = Path(sums).read_bytes()
        env = dict(os.environ)
        env.pop("XPF_SIGN_SECKEY", None)
        env.pop("XPF_SIGN_SECKEYS", None)
        with mock.patch.dict(os.environ, env, clear=True):
            bake.sign_manifest_step_from_snapshot(
                self.out, sums, "9", snap, self.work)
        self.assertEqual(Path(sums).read_bytes(), expected)
        self.assertFalse(os.path.exists(sums + ".minisig"))

    def _cross_fs_replace_guard(self, replaced, events=None):
        """Raise EXDEV if os.replace crosses from outside self.out into it."""
        real_replace = os.replace
        out_real = os.path.realpath(self.out)

        def guarded_replace(src, dst):
            src_real = os.path.realpath(src)
            dst_real = os.path.realpath(dst)
            if (os.path.commonpath([dst_real, out_real]) == out_real
                    and os.path.commonpath([src_real, out_real]) != out_real):
                raise OSError(errno.EXDEV, "Invalid cross-device link",
                              src, dst)
            replaced.append((src_real, dst_real))
            if events is not None:
                events.append(("replace", src_real, dst_real))
            return real_replace(src, dst)

        return guarded_replace

    def _recording_fsync(self, events, stage_state=None):
        """Record ('fsync', realpath) events via /proc/self/fd/<fd>."""
        real_fsync = os.fsync
        out_real = os.path.realpath(self.out)

        def counting_fsync(fd):
            fd_path = os.path.realpath(os.readlink(f"/proc/self/fd/{fd}"))
            events.append(("fsync", fd_path))
            if (stage_state is not None and fd_path == out_real
                    and "dir" in stage_state):
                stage_state["existed_at_dir_fsync"] = os.path.exists(
                    stage_state["dir"])
            return real_fsync(fd)

        return counting_fsync

    def test_sign_stages_in_out_dir_surviving_cross_fs_work_exdev_19460(self):
        # #19460: work ($TMPDIR) and out (dist/) frequently live on different
        # filesystems. Staging signing inside a private 0700 mkdtemp in dist/
        # keeps every os.replace() strictly same-filesystem, fsyncs both staged
        # files before replace and the destination dir after cleanup, and leaves
        # no stray temp dir behind.
        # RED on revert: staging under work/signing hits EXDEV here.
        _live, snap, sums = self._hash_and_snapshot()
        expected = Path(sums).read_bytes()
        captured = {}
        replaced = []
        events = []
        stage_state = {}

        def capture_with_mode(manifest_path, seckey_path, comment=None,
                              sig_path=None):
            stage_dir = os.path.dirname(manifest_path)
            stage_state["dir"] = stage_dir
            captured["stage_dir"] = stage_dir
            captured["stage_mode"] = stat.S_IMODE(os.stat(stage_dir).st_mode)
            return self._capture_signer(captured)(
                manifest_path, seckey_path, comment=comment, sig_path=sig_path)

        with mock.patch.object(bake.sign, "require_minisign",
                               return_value="/usr/bin/minisign"), \
                mock.patch.object(bake.sign, "sign_manifest",
                                  side_effect=capture_with_mode), \
                mock.patch.object(bake.os, "replace",
                                  side_effect=self._cross_fs_replace_guard(
                                      replaced, events)), \
                mock.patch.object(bake.os, "fsync",
                                  side_effect=self._recording_fsync(
                                      events, stage_state)), \
                mock.patch.dict(os.environ, {
                    "XPF_SIGN_SECKEY": "dummy.sec",
                    "XPF_SIGN_SECKEYS": "",
                }):
            bake.sign_manifest_step_from_snapshot(
                self.out, sums, "9", snap, self.work)

        out_real = os.path.realpath(self.out)
        stage_dir = captured["stage_dir"]
        priv_real = os.path.realpath(captured["path"])
        sig_real = priv_real + ".minisig"
        sums_real = os.path.realpath(sums)
        self.assertEqual(os.path.dirname(os.path.realpath(stage_dir)), out_real)
        self.assertEqual(captured["stage_mode"], 0o700)
        self.assertEqual(captured["bytes"], expected)
        self.assertFalse(os.path.exists(stage_dir),
                         "private signing dir leaked in dist/")
        self.assertEqual([n for n in os.listdir(self.out) if n.startswith(".")],
                         [])
        self.assertEqual(len(replaced), 2)
        self.assertEqual({dst for _src, dst in replaced},
                         {sums_real, sums_real + ".minisig"})
        # Verify strict fsync -> replace -> stage removal -> dir_fsync order.
        priv_fsync_i = events.index(("fsync", priv_real))
        priv_rep_i = events.index(("replace", priv_real, sums_real))
        sig_fsync_i = events.index(("fsync", sig_real))
        sig_rep_i = events.index(("replace", sig_real, sums_real + ".minisig"))
        dir_fsync_i = events.index(("fsync", out_real))
        self.assertLess(priv_fsync_i, priv_rep_i)
        self.assertLess(sig_fsync_i, sig_rep_i)
        self.assertGreater(dir_fsync_i, max(priv_rep_i, sig_rep_i))
        self.assertFalse(stage_state.get("existed_at_dir_fsync"),
                         "dir_fsync ran before staging dir removal")
        self.assertEqual(Path(sums).read_bytes(), expected)
        self.assertEqual(Path(sums + ".minisig").read_bytes(), b"DUMMY-SIG")

    def test_sign_oserror_dies_cleanly_and_cleans_up_staging_dir_19460(self):
        # #19460: OSError (including EXDEV) during replace must call die()
        # instead of escaping as an uncaught traceback, and must clean up the
        # private staging directory inside dist/.
        # RED on revert: bake only caught sign.SignError so OSError escaped.
        _live, snap, sums = self._hash_and_snapshot()
        captured = {}

        def failing_replace(src, dst):
            raise OSError(errno.EXDEV, "Invalid cross-device link", src, dst)

        with mock.patch.object(bake.os, "replace",
                               side_effect=failing_replace):
            with self.assertRaises(SystemExit) as ctx:
                self._run_sign_step(sums, snap, captured)

        self.assertIn("image signing FAILED", str(ctx.exception))
        stage_dir = os.path.dirname(captured["path"])
        self.assertFalse(os.path.exists(stage_dir),
                         "staging dir leaked after OSError")
        self.assertEqual([n for n in os.listdir(self.out) if n.startswith(".")],
                         [])
        self.assertFalse(os.path.exists(sums + ".minisig"))

    def test_sign_mid_promotion_and_stale_cleanup_oserror_19460(self):
        # OSError on the 2nd os.replace (sig promotion) or during stale-sig
        # cleanup must still call die() and remove the staging dir.
        _live, snap, sums = self._hash_and_snapshot()
        captured = {}
        real_replace = os.replace
        calls = []

        def fail_second_replace(src, dst):
            calls.append((src, dst))
            if len(calls) == 2:
                raise OSError(errno.EIO, "simulated sig replace error",
                              src, dst)
            return real_replace(src, dst)

        with mock.patch.object(bake.os, "replace",
                               side_effect=fail_second_replace):
            with self.assertRaises(SystemExit) as ctx:
                self._run_sign_step(sums, snap, captured)

        self.assertIn("image signing FAILED", str(ctx.exception))
        self.assertEqual(len(calls), 2)
        self.assertFalse(os.path.exists(os.path.dirname(captured["path"])))
        self.assertEqual([n for n in os.listdir(self.out) if n.startswith(".")],
                         [])
        self.assertFalse(os.path.exists(sums + ".minisig"))

        # Now fail inside sign._remove_stale_signatures after both replaces.
        captured2 = {}
        with mock.patch.object(
                bake.sign, "_remove_stale_signatures",
                side_effect=OSError(errno.EIO, "simulated scandir error")):
            with self.assertRaises(SystemExit) as ctx2:
                self._run_sign_step(sums, snap, captured2)

        self.assertIn("image signing FAILED", str(ctx2.exception))
        self.assertFalse(os.path.exists(os.path.dirname(captured2["path"])))
        self.assertEqual([n for n in os.listdir(self.out) if n.startswith(".")],
                         [])

    def test_sign_error_cleans_up_staging_dir_19460(self):
        _live, snap, sums = self._hash_and_snapshot()
        seen = {}

        def failing_sign(manifest_path, seckey_path, comment=None,
                         sig_path=None):
            stage_dir = os.path.dirname(manifest_path)
            seen["stage_dir"] = stage_dir
            seen["existed"] = os.path.isdir(stage_dir)
            raise bake.sign.SignError("boom")

        with mock.patch.object(bake.sign, "require_minisign",
                               return_value="/usr/bin/minisign"), \
                mock.patch.object(bake.sign, "sign_manifest",
                                  side_effect=failing_sign), \
                mock.patch.dict(os.environ, {
                    "XPF_SIGN_SECKEY": "dummy.sec",
                    "XPF_SIGN_SECKEYS": "",
                }):
            with self.assertRaises(SystemExit) as ctx:
                bake.sign_manifest_step_from_snapshot(
                    self.out, sums, "9", snap, self.work)

        self.assertTrue(seen.get("existed"),
                        "staging dir was not created before SignError")
        self.assertIn("image signing FAILED", str(ctx.exception))
        self.assertIn("boom", str(ctx.exception))
        self.assertFalse(os.path.exists(seen["stage_dir"]))
        self.assertEqual([n for n in os.listdir(self.out) if n.startswith(".")],
                         [])
        self.assertFalse(os.path.exists(sums + ".minisig"))

    def test_sign_multi_key_list_return_installs_all_sigs_and_cleans_stale_19460(
            self):
        # #19460: sign.sign_manifest returns a list of paths when signing with
        # multiple keys (XPF_SIGN_SECKEY + XPF_SIGN_SECKEYS). Every signature
        # must be fsynced and replaced into dist/, stale .minisig.<key-id>
        # sidecars must be removed, and no staging dir may remain.
        # RED on revert: os.replace(sig, ...) raised TypeError on list return.
        _live, snap, sums = self._hash_and_snapshot()
        stale = Path(sums + ".minisig.DEADBEEFDEADBEEF")
        stale.write_bytes(b"STALE-SIG")
        captured = {}
        replaced = []
        events = []
        stage_state = {}

        def fake_multi_sign(manifest_path, seckey_path, comment=None,
                            sig_path=None):
            captured["seckey"] = seckey_path
            captured["priv"] = manifest_path
            stage_state["dir"] = os.path.dirname(manifest_path)
            base_sig = sig_path or manifest_path + ".minisig"
            extra_sig = base_sig + ".0123456789ABCDEF"
            Path(base_sig).write_bytes(b"PRIMARY-SIG")
            Path(extra_sig).write_bytes(b"SECONDARY-SIG")
            return [base_sig, extra_sig]

        with mock.patch.object(bake.sign, "require_minisign",
                               return_value="/usr/bin/minisign"), \
                mock.patch.object(bake.sign, "sign_manifest",
                                  side_effect=fake_multi_sign), \
                mock.patch.object(bake.os, "replace",
                                  side_effect=self._cross_fs_replace_guard(
                                      replaced, events)), \
                mock.patch.object(bake.os, "fsync",
                                  side_effect=self._recording_fsync(
                                      events, stage_state)), \
                mock.patch.dict(os.environ, {
                    "XPF_SIGN_SECKEY": "old.sec",
                    "XPF_SIGN_SECKEYS": "new.sec",
                }):
            bake.sign_manifest_step_from_snapshot(
                self.out, sums, "9", snap, self.work)

        out_real = os.path.realpath(self.out)
        priv_real = os.path.realpath(captured["priv"])
        base_sig_real = priv_real + ".minisig"
        extra_sig_real = base_sig_real + ".0123456789ABCDEF"
        sums_real = os.path.realpath(sums)
        self.assertEqual(captured["seckey"], ["old.sec", "new.sec"])
        self.assertEqual({dst for _src, dst in replaced}, {
            sums_real,
            sums_real + ".minisig",
            sums_real + ".minisig.0123456789ABCDEF",
        })
        self.assertLess(
            events.index(("fsync", priv_real)),
            events.index(("replace", priv_real, sums_real)))
        self.assertLess(
            events.index(("fsync", base_sig_real)),
            events.index(("replace", base_sig_real, sums_real + ".minisig")))
        self.assertLess(
            events.index(("fsync", extra_sig_real)),
            events.index((
                "replace", extra_sig_real,
                sums_real + ".minisig.0123456789ABCDEF")))
        last_rep = max(
            i for i, ev in enumerate(events) if ev[0] == "replace")
        self.assertGreater(events.index(("fsync", out_real)), last_rep)
        self.assertFalse(stage_state.get("existed_at_dir_fsync"))
        self.assertEqual(Path(sums + ".minisig").read_bytes(), b"PRIMARY-SIG")
        self.assertEqual(
            Path(sums + ".minisig.0123456789ABCDEF").read_bytes(),
            b"SECONDARY-SIG")
        self.assertFalse(stale.exists(), "stale signature sidecar not pruned")
        self.assertEqual([n for n in os.listdir(self.out) if n.startswith(".")],
                         [])

    def test_sign_relative_sums_and_work_none_19460(self):
        # Bare relative sums path + 4-arg call (work=None) must still resolve
        # sums_dir to self.out and keep every os.replace() same-filesystem.
        _live, snap, sums = self._hash_and_snapshot()
        expected = Path(sums).read_bytes()
        rel_sums = os.path.basename(sums)
        captured = {}
        replaced = []
        old_cwd = os.getcwd()
        os.chdir(self.out)
        self.addCleanup(os.chdir, old_cwd)
        with mock.patch.object(bake.sign, "require_minisign",
                               return_value="/usr/bin/minisign"), \
                mock.patch.object(bake.sign, "sign_manifest",
                                  side_effect=self._capture_signer(captured)), \
                mock.patch.object(bake.os, "replace",
                                  side_effect=self._cross_fs_replace_guard(
                                      replaced)), \
                mock.patch.dict(os.environ, {
                    "XPF_SIGN_SECKEY": "dummy.sec",
                    "XPF_SIGN_SECKEYS": "",
                }):
            bake.sign_manifest_step_from_snapshot(".", rel_sums, "9", snap)

        sums_real = os.path.realpath(sums)
        self.assertEqual({dst for _src, dst in replaced},
                         {sums_real, sums_real + ".minisig"})
        self.assertEqual(Path(sums).read_bytes(), expected)
        self.assertEqual(Path(sums + ".minisig").read_bytes(), b"DUMMY-SIG")
        self.assertEqual([n for n in os.listdir(self.out) if n.startswith(".")],
                         [])

    def test_sign_permissions_default_and_preserved_19460(self):
        # Fresh .minisig must clamp to 0666 & ~umask (0644 under 0022, not
        # 0666 under permissive POSIX default ACLs and not 0600) BEFORE fsync
        # and replace; pre-existing 0640 modes on sums + .minisig must be
        # preserved before fsync + replace.
        _live, snap, sums = self._hash_and_snapshot()
        captured = {}
        mode_at_fresh_fsync = {}
        real_fsync = os.fsync

        def permissive_acl_signer(manifest_path, seckey_path, comment=None,
                                  sig_path=None):
            sig = self._capture_signer(captured)(
                manifest_path, seckey_path, comment=comment, sig_path=sig_path)
            # Simulate a permissive POSIX default ACL directory where open()
            # ignores process umask and creates 0666 files.
            os.chmod(sig, 0o666)
            return sig

        def record_fresh_fsync(fd):
            fd_path = os.path.realpath(os.readlink(f"/proc/self/fd/{fd}"))
            mode_at_fresh_fsync[os.path.basename(fd_path)] = stat.S_IMODE(
                os.fstat(fd).st_mode)
            return real_fsync(fd)

        old_umask = os.umask(0o022)
        try:
            with mock.patch.object(bake.sign, "require_minisign",
                                   return_value="/usr/bin/minisign"), \
                    mock.patch.object(bake.sign, "sign_manifest",
                                      side_effect=permissive_acl_signer), \
                    mock.patch.object(bake.os, "fsync",
                                      side_effect=record_fresh_fsync), \
                    mock.patch.dict(os.environ, {
                        "XPF_SIGN_SECKEY": "dummy.sec",
                        "XPF_SIGN_SECKEYS": "",
                    }):
                bake.sign_manifest_step_from_snapshot(
                    self.out, sums, "9", snap, self.work)
        finally:
            os.umask(old_umask)

        self.assertEqual(
            mode_at_fresh_fsync.get(os.path.basename(sums + ".minisig")),
            0o644)
        self.assertEqual(stat.S_IMODE(os.stat(sums + ".minisig").st_mode),
                         0o644)

        os.chmod(sums, 0o640)
        os.chmod(sums + ".minisig", 0o640)
        mode_at_fsync = {}

        def record_mode_fsync(fd):
            fd_path = os.path.realpath(os.readlink(f"/proc/self/fd/{fd}"))
            mode_at_fsync[os.path.basename(fd_path)] = stat.S_IMODE(
                os.fstat(fd).st_mode)
            return real_fsync(fd)

        captured2 = {}
        with mock.patch.object(bake.os, "fsync",
                               side_effect=record_mode_fsync):
            self._run_sign_step(sums, snap, captured2)

        self.assertEqual(mode_at_fsync.get(os.path.basename(sums)), 0o640)
        self.assertEqual(
            mode_at_fsync.get(os.path.basename(sums + ".minisig")), 0o640)
        self.assertEqual(stat.S_IMODE(os.stat(sums).st_mode), 0o640)
        self.assertEqual(stat.S_IMODE(os.stat(sums + ".minisig").st_mode),
                         0o640)

    def test_sign_rejects_malformed_duplicate_or_missing_canonical_sig_19460(
            self):
        _live, snap, sums = self._hash_and_snapshot()
        cases = [
            ("bad suffix", lambda p: [p + ".minisig", p + ".minisig.bad"]),
            ("path traversal", lambda p: [p + ".minisig", p + ".minisig/../x"]),
            ("duplicate target", lambda p: [p + ".minisig", p + ".minisig"]),
            ("missing canonical",
             lambda p: [p + ".minisig.0123456789ABCDEF"]),
        ]
        for label, build_paths in cases:
            with self.subTest(case=label):
                def bad_sign(manifest_path, seckey_path, comment=None,
                             sig_path=None):
                    paths = build_paths(manifest_path)
                    for path in paths:
                        if os.path.dirname(path) == os.path.dirname(
                                manifest_path):
                            Path(path).write_bytes(b"SIG")
                    return paths

                with mock.patch.object(bake.sign, "require_minisign",
                                       return_value="/usr/bin/minisign"), \
                        mock.patch.object(bake.sign, "sign_manifest",
                                          side_effect=bad_sign), \
                        mock.patch.object(bake.os, "replace") as rep, \
                        mock.patch.dict(os.environ, {
                            "XPF_SIGN_SECKEY": "dummy.sec",
                            "XPF_SIGN_SECKEYS": "",
                        }):
                    with self.assertRaises(SystemExit) as ctx:
                        bake.sign_manifest_step_from_snapshot(
                            self.out, sums, "9", snap, self.work)
                self.assertIn("image signing FAILED", str(ctx.exception))
                rep.assert_not_called()
                self.assertEqual(
                    [n for n in os.listdir(self.out) if n.startswith(".")], [])

    def test_sign_seckeys_only_env_honored_19460(self):
        # XPF_SIGN_SECKEYS alone (with XPF_SIGN_SECKEY unset) must still sign,
        # matching publish.py and Makefile.
        _live, snap, sums = self._hash_and_snapshot()
        captured = {}
        with mock.patch.object(bake.sign, "require_minisign",
                               return_value="/usr/bin/minisign"), \
                mock.patch.object(bake.sign, "sign_manifest",
                                  side_effect=self._capture_signer(captured)), \
                mock.patch.dict(os.environ, {
                    "XPF_SIGN_SECKEY": "",
                    "XPF_SIGN_SECKEYS": "only.sec",
                }):
            bake.sign_manifest_step_from_snapshot(
                self.out, sums, "9", snap, self.work)
        self.assertEqual(captured["seckey"], "only.sec")
        self.assertEqual(Path(sums + ".minisig").read_bytes(), b"DUMMY-SIG")

    @unittest.skipUnless(_HAVE_MINISIGN, "minisign not installed")
    def test_sign_e2e_installed_pair_verifies_snapshot_bytes(self):
        # Real minisign end-to-end: the installed signature verifies the
        # snapshot rendered into the private manifest, even when work/ and
        # out/ are guarded as distinct filesystems.
        _live, snap, sums = self._hash_and_snapshot()
        expected = Path(sums).read_bytes()
        pub = os.path.join(self.dir, "t.pub")
        sec = os.path.join(self.dir, "t.sec")
        subprocess.run(["minisign", "-G", "-W", "-p", pub, "-s", sec],
                       check=True, capture_output=True, timeout=60)
        replaced = []
        with mock.patch.object(bake.os, "replace",
                               side_effect=self._cross_fs_replace_guard(
                                   replaced)), \
                mock.patch.dict(os.environ, {
                    "XPF_SIGN_SECKEY": sec,
                    "XPF_SIGN_SECKEYS": "",
                }):
            bake.sign_manifest_step_from_snapshot(
                self.out, sums, "9", snap, self.work)
        sums_real = os.path.realpath(sums)
        self.assertTrue(
            {sums_real, sums_real + ".minisig"}.issubset(
                {dst for _src, dst in replaced}))
        self.assertEqual(Path(sums).read_bytes(), expected)
        self.assertEqual([n for n in os.listdir(self.out) if n.startswith(".")],
                         [])
        r = subprocess.run(["minisign", "-V", "-p", pub, "-m", sums,
                            "-x", sums + ".minisig"],
                           capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr[-500:])

    @unittest.skipUnless(_HAVE_MINISIGN, "minisign not installed")
    def test_sign_e2e_multi_key_verifies_both_keys_19460(self):
        # Real minisign multi-key end-to-end under cross-FS EXDEV guard.
        _live, snap, sums = self._hash_and_snapshot()
        expected = Path(sums).read_bytes()
        old_pub = os.path.join(self.dir, "old.pub")
        old_sec = os.path.join(self.dir, "old.sec")
        new_pub = os.path.join(self.dir, "new.pub")
        new_sec = os.path.join(self.dir, "new.sec")
        subprocess.run(["minisign", "-G", "-W", "-p", old_pub, "-s", old_sec],
                       check=True, capture_output=True, timeout=60)
        subprocess.run(["minisign", "-G", "-W", "-p", new_pub, "-s", new_sec],
                       check=True, capture_output=True, timeout=60)
        replaced = []
        with mock.patch.object(bake.os, "replace",
                               side_effect=self._cross_fs_replace_guard(
                                   replaced)), \
                mock.patch.dict(os.environ, {
                    "XPF_SIGN_SECKEY": old_sec,
                    "XPF_SIGN_SECKEYS": new_sec,
                }):
            bake.sign_manifest_step_from_snapshot(
                self.out, sums, "9", snap, self.work)
        sums_real = os.path.realpath(sums)
        new_key_id = sign.minisign_key_id(new_pub)
        self.assertTrue(
            {sums_real, sums_real + ".minisig",
             f"{sums_real}.minisig.{new_key_id}"}.issubset(
                {dst for _src, dst in replaced}))
        self.assertEqual(Path(sums).read_bytes(), expected)
        self.assertEqual([n for n in os.listdir(self.out) if n.startswith(".")],
                         [])
        sign.verify_signature(sums, sums + ".minisig", [old_pub])
        sign.verify_signature(sums, sums + ".minisig", [new_pub])


if __name__ == "__main__":
    unittest.main()
