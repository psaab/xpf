#!/usr/bin/env python3
"""Regression tests for scripts/image fixes (#20676, #20683, #20709, #20895)."""

import contextlib
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

_HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(_HERE.parent / "lib"))
from load_subject import load_subject  # noqa: E402

validate = load_subject("validate", _HERE / "validate.py")


class OwnedDeleteRetryAndMediaPreservation20676Tests(unittest.TestCase):
    def _harness(self):
        h = validate.Harness("img.qcow2", "meta.tar.gz", "xpf-image-net", keep=False)
        self.addCleanup(shutil.rmtree, h.work, ignore_errors=True)
        return h

    def test_transient_delete_failure_retries_in_cleanup_before_scratch_purge(self):
        h = self._harness()
        vm = h.iname("b")
        h.instances.append(vm)
        delete_attempts = []
        rm_calls = []

        def fake_incus(*args, check=True, capture=False, timeout=None):
            if args[:2] == ("config", "get"):
                return types.SimpleNamespace(returncode=0, stdout=h.run_id + "\n", stderr="")
            if args[:2] == ("delete", "-f"):
                delete_attempts.append(args[2])
                # First delete fails transiently, second succeeds.
                rc = 1 if len(delete_attempts) == 1 else 0
                return types.SimpleNamespace(returncode=rc, stdout="", stderr="busy" if rc else "")
            return types.SimpleNamespace(returncode=0, stdout="", stderr="")

        def fake_run(cmd, *a, **kw):
            rm_calls.append(tuple(cmd))
            return types.SimpleNamespace(returncode=0, stdout="", stderr="")

        with mock.patch.object(h, "_incus", fake_incus), \
             mock.patch.object(h, "_run", fake_run):
            h.drop(vm)
            # Transient failure kept VM registered for final sweep.
            self.assertIn(vm, h.instances)
            h.cleanup()

        self.assertEqual(delete_attempts, [vm, vm])
        self.assertEqual(h.instances, [])
        self.assertEqual(h.unresolved_instances, [])
        self.assertTrue(any(c[:2] == ("rm", "-rf") and h.work in c for c in rm_calls))

    def test_persistent_error_surfaces_unresolved_name_and_preserves_media(self):
        h = self._harness()
        vm = h.iname("b")
        h.instances.append(vm)
        rm_calls = []
        err = io.StringIO()

        def fake_incus(*args, check=True, capture=False, timeout=None):
            if args[:2] == ("config", "get"):
                return types.SimpleNamespace(returncode=1, stdout="", stderr="daemon unreachable")
            raise AssertionError(f"unexpected incus call: {args}")

        def fake_run(cmd, *a, **kw):
            rm_calls.append(tuple(cmd))
            return types.SimpleNamespace(returncode=0, stdout="", stderr="")

        with mock.patch.object(h, "_incus", fake_incus), \
             mock.patch.object(h, "_run", fake_run), \
             contextlib.redirect_stderr(err):
            h.drop(vm)
            self.assertIn(vm, h.instances)
            h.cleanup()

        self.assertEqual(h.unresolved_instances, [vm])
        self.assertIn(vm, err.getvalue())
        self.assertFalse(any(c[:2] == ("rm", "-rf") and h.work in c for c in rm_calls),
                         "scratch dir must be preserved when owned VM cleanup is unresolved")

    def test_absent_and_foreign_delete_nothing(self):
        h = self._harness()
        calls = []

        def fake_incus(*args, check=True, capture=False, timeout=None):
            calls.append(args)
            if args[:2] == ("config", "get") and args[2] == "vm-absent":
                return types.SimpleNamespace(returncode=1, stdout="", stderr="Error: Instance not found")
            if args[:2] == ("config", "get") and args[2] == "vm-foreign":
                return types.SimpleNamespace(returncode=0, stdout="other-owner\n", stderr="")
            raise AssertionError(f"unexpected delete call: {args}")

        with mock.patch.object(h, "_incus", fake_incus):
            self.assertEqual(h._owned_delete("vm-absent"), "absent")
            self.assertEqual(h._owned_delete("vm-foreign"), "foreign")
        self.assertFalse(any(c[:1] == ("delete",) for c in calls))


class WaitDeadlineTimeout20683Tests(unittest.TestCase):
    def test_wait_threads_diminishing_timeouts_and_bounds_stalled_probe(self):
        now = [100.0]
        seen_timeouts = []

        def fake_monotonic():
            return now[0]

        def fake_sleep(dt):
            now[0] += dt

        def fake_runner(argv, **kwargs):
            t = kwargs.get("timeout")
            seen_timeouts.append(t)
            if len(seen_timeouts) <= 2:
                now[0] += 2.0
                return types.SimpleNamespace(returncode=1, stdout="", stderr="not ready")
            # Third call simulates a stalled probe consuming remaining budget.
            now[0] += t
            raise subprocess.TimeoutExpired(argv, t)

        h = validate.Harness("img.qcow2", "meta.tar.gz", "xpf-image-net",
                             keep=False, runner=fake_runner)
        self.addCleanup(shutil.rmtree, h.work, ignore_errors=True)
        err_buf = io.StringIO()
        with mock.patch.object(validate.time, "monotonic", fake_monotonic), \
             mock.patch.object(validate.time, "sleep", fake_sleep), \
             contextlib.redirect_stderr(err_buf):
            with self.assertRaises(SystemExit) as cm:
                h._wait("vm1",
                        lambda rem: h.guest("vm1", "true", check=False, capture=True,
                                            timeout=rem).returncode == 0,
                        tries=10, secs=1, what="timed out")
        self.assertEqual(cm.exception.code, 1)
        self.assertIn("timed out", err_buf.getvalue())
        self.assertEqual(len(seen_timeouts), 3)
        self.assertAlmostEqual(seen_timeouts[0], 10.0, places=3)
        self.assertAlmostEqual(seen_timeouts[1], 7.0, places=3)
        self.assertAlmostEqual(seen_timeouts[2], 4.0, places=3)
        self.assertTrue(all(a > b for a, b in zip(seen_timeouts, seen_timeouts[1:])))

    def test_fast_first_probe_passes(self):
        seen_timeouts = []

        def fake_runner(argv, **kwargs):
            seen_timeouts.append(kwargs.get("timeout"))
            return types.SimpleNamespace(returncode=0, stdout="", stderr="")

        h = validate.Harness("img.qcow2", "meta.tar.gz", "xpf-image-net",
                             keep=False, runner=fake_runner)
        self.addCleanup(shutil.rmtree, h.work, ignore_errors=True)
        h.wait_agent("vm1")
        self.assertEqual(len(seen_timeouts), 1)
        self.assertGreater(seen_timeouts[0], 0)

    def test_wait_does_not_clobber_default_arg_closure_capture(self):
        captured = []
        h = validate.Harness("img.qcow2", "meta.tar.gz", "xpf-image-net",
                             keep=False, runner=lambda argv, **kw: types.SimpleNamespace(
                                 returncode=0, stdout="", stderr=""))
        self.addCleanup(shutil.rmtree, h.work, ignore_errors=True)
        h._wait("vm1", lambda u="xpf-uefi-slots.service": (captured.append(u), True)[1],
                tries=2, secs=1, what="closure capture")
        self.assertEqual(captured, ["xpf-uefi-slots.service"])

    def test_ab_kernel_channel_wait_passes_unit_name_and_timeout(self):
        seen_calls = []

        def fake_runner(argv, **kwargs):
            seen_calls.append((list(argv), kwargs.get("timeout")))
            # Return non-activating for the ActiveState wait loop, then raise
            # a sentinel on the ExecMainStatus call to stop after the wait loop.
            if "ActiveState" in argv:
                return types.SimpleNamespace(returncode=0, stdout="inactive\n", stderr="")
            raise RuntimeError("reached-post-wait")

        h = validate.Harness("img.qcow2", "meta.tar.gz", "xpf-image-net",
                             keep=False, runner=fake_runner)
        self.addCleanup(shutil.rmtree, h.work, ignore_errors=True)
        with self.assertRaisesRegex(RuntimeError, "reached-post-wait"):
            h.assert_ab_kernel_channel("vm1")
        active_calls = [(argv, t) for argv, t in seen_calls if "ActiveState" in argv]
        self.assertEqual(len(active_calls), 2)
        self.assertEqual(active_calls[0][0][-1], "xpf-uefi-slots.service")
        self.assertEqual(active_calls[1][0][-1], "xpf-kernel-promote.service")
        self.assertIsNotNone(active_calls[0][1])
        self.assertGreater(active_calls[0][1], 0)
        self.assertIsNotNone(active_calls[1][1])
        self.assertGreater(active_calls[1][1], 0)


class Day0StampFailureStopsProbe20709Tests(unittest.TestCase):
    def test_stamp_write_failure_keeps_labeled_config_and_skips_second_medium(self):
        script = _HERE / "xpf-day0-config"
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            xpf_dir = td / "etc-xpf"
            xpf_dir.mkdir()
            mnt = td / "mnt"
            mnt.mkdir()
            media = td / "media"
            (media / "sdb").mkdir(parents=True)
            (media / "sda").mkdir(parents=True)
            (media / "sdb" / "xpf.conf").write_text("system { host-name from-labeled; }\n")
            (media / "sda" / "xpf.conf").write_text("system { host-name from-iso; }\n")
            mount_log = td / "mounts.log"
            install_log = td / "installs.log"

            # Run real xpf-day0-config sourced with stubbed probe/mount/xpfd
            # and a stamp path inside a non-directory blocker so ONLY stamp
            # persistence fails after xpf.conf is durably installed.
            stamp_blocker = td / "stamp-blocker"
            stamp_blocker.write_text("not-a-dir\n")

            fake_bin = td / "bin"
            fake_bin.mkdir()
            (fake_bin / "mount").write_text(
                f"#!/bin/sh\n"
                f"dev=''\n"
                f"for a in \"$@\"; do case \"$a\" in /dev/*) dev=\"$a\" ;; esac; done\n"
                f"printf '%s\\n' \"$dev\" >> {str(mount_log)!r}\n"
                f"base=$(basename \"$dev\")\n"
                f"rm -rf {str(mnt)!r} && mkdir -p {str(mnt)!r}\n"
                f"cp -a {str(media)!r}/\"$base\"/. {str(mnt)!r}/\n"
            )
            (fake_bin / "mount").chmod(0o755)
            (fake_bin / "umount").write_text(
                f"#!/bin/sh\nrm -rf {str(mnt)!r} && mkdir -p {str(mnt)!r}\n"
            )
            (fake_bin / "umount").chmod(0o755)
            real_mktemp = shutil.which("mktemp")
            (fake_bin / "mktemp").write_text(
                f"#!/bin/sh\n"
                f"tpl=\"${{1:-tmp.XXXXXX}}\"\n"
                f"base=$(basename \"$tpl\")\n"
                f"exec {real_mktemp!r} {str(td)!r}/\"$base\"\n"
            )
            (fake_bin / "mktemp").chmod(0o755)

            driver = f"""
set -euo pipefail
export PATH={str(fake_bin)!r}:"$PATH"
export XPF_DAY0_SOURCE_ONLY=1
source {str(script)!r}
XPF_DIR={str(xpf_dir)!r}
MNT={str(mnt)!r}
STAMP={str(stamp_blocker / 'stamp')!r}
REJECT_MARKER={str(xpf_dir / '.day0-config-rejected')!r}
XPFD={str(td / 'fake-xpfd')!r}

probe_devices() {{
    printf '/dev/sdb\\n/dev/sda\\n'
}}
install_config_durable() {{
    printf 'installed\\n' >> {str(install_log)!r}
    cp "$1" "$XPF_DIR/xpf.conf"
    chmod 0600 "$XPF_DIR/xpf.conf"
}}
main
"""
            fake_xpfd = td / "fake-xpfd"
            fake_xpfd.write_text("#!/bin/sh\nexit 0\n")
            fake_xpfd.chmod(0o755)
            res = subprocess.run(["bash", "-c", driver], capture_output=True, text=True)
            self.assertEqual(res.returncode, 0, f"stamp failure must not block boot: {res.stderr}")
            self.assertEqual((xpf_dir / "xpf.conf").read_text(),
                             "system { host-name from-labeled; }\n")
            self.assertEqual(mount_log.read_text().splitlines(), ["/dev/sdb"],
                             "lower-priority ISO must never be mounted after durable install")
            self.assertEqual(install_log.read_text().splitlines(), ["installed"])
            self.assertIn("failed to persist day-0 stamp", res.stderr)


class ScenarioD2NoGrowControl20895Tests(unittest.TestCase):
    def test_transcript_classifier_rejects_actual_grow_with_done_and_accepts_nochange(self):
        actual_grow_transcript = (
            "xpf-grow-root: root device /dev/sda3 (disk /dev/sda partition 3) — attempting grow\n"
            "xpf-grow-root: growpart: CHANGED: partition=3 start=2097152 old: size=14678016 end=16775168 new: size=39845855 end=41943007\n"
            "xpf-grow-root: resize2fs: The filesystem on /dev/sda3 is now 4980731 (4k) blocks long.\n"
            "xpf-grow-root: stamped /etc/xpf/.root-grown — grow complete, will not run again\n"
            "xpf-grow-root: done\n"
        )
        self.assertFalse(
            validate.Harness._d2_grow_transcript_is_nochange(actual_grow_transcript),
            "D2 must reject an actual growth transcript ending in 'done'")

        bare_done_transcript = "xpf-grow-root: done\n"
        self.assertFalse(
            validate.Harness._d2_grow_transcript_is_nochange(bare_done_transcript),
            "D2 must reject a transcript containing only 'done' without NOCHANGE")

        real_nochange_transcript = (
            "xpf-grow-root: root device /dev/sda3 (disk /dev/sda partition 3) — attempting grow\n"
            "xpf-grow-root: growpart: already at full size (NOCHANGE) — no trailing free space\n"
            "xpf-grow-root: resize2fs: The filesystem is already 1834752 (4k) blocks long. Nothing to do!\n"
            "xpf-grow-root: stamped /etc/xpf/.root-grown — grow complete, will not run again\n"
            "xpf-grow-root: done\n"
        )
        self.assertTrue(
            validate.Harness._d2_grow_transcript_is_nochange(real_nochange_transcript),
            "D2 must accept a genuine NOCHANGE transcript")

    def test_scenario_d_checks_baked_disk_size_and_nochange_in_source(self):
        src = (_HERE / "validate.py").read_text()
        body = src.split("def scenario_d(self):", 1)[1].split("def scenario_e(self):", 1)[0]
        self.assertIn("baked_gib = self._baked_disk_gib()", body)
        self.assertIn("d2_disk_gib = self._root_disk_gib(d2)", body)
        self.assertIn("_d2_grow_transcript_is_nochange", body)
        self.assertNotIn("NOCHANGE|done", body)


if __name__ == "__main__":
    unittest.main()
