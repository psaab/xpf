#!/usr/bin/env python3
"""Regression tests for scripts/deploy fixes (#20598, #20666, #20815, #20819)."""

import contextlib
import io
import os
import subprocess
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "lib"))
from load_subject import load_subject

xpf_deploy = load_subject("xpf_deploy", Path(__file__).with_name("xpf-deploy.py"))
make_config_drive = load_subject(
    "make_config_drive",
    Path(__file__).resolve().parent.parent / "image" / "make_config_drive.py",
)


def _ap(name, mode="standalone", node_id=None, image="xpf-appliance", net="br0"):
    return {
        "name": name,
        "mode": mode,
        "node_id": node_id,
        "image": image,
        "cpu": 2,
        "memory": "4G",
        "config": None,
        "interfaces": [{"_name": "fxp0", "backing": "net", "source": net}],
        "pool": "default",
        "base_dir": "/tmp",
    }


class LibvirtGoldenCollisionProtection20598Tests(unittest.TestCase):
    def test_deploy_rejection_preserves_golden_bytes_with_no_unlink(self):
        with tempfile.TemporaryDirectory() as td:
            golden = os.path.join(td, "xpf-appliance.qcow2")
            payload = b"GOLDEN-IMAGE-BYTES-20598"
            with open(golden, "wb") as f:
                f.write(payload)

            ap = _ap("xpf-appliance", image="xpf-appliance")
            ap["interfaces"] = [{"_name": "fxp0", "backing": "bridge", "source": "lo"}]
            runner = xpf_deploy.Runner(dry=False)
            unlinks = []

            def spy_remove(path):
                unlinks.append(path)
                raise AssertionError(f"unexpected os.remove({path})")

            with mock.patch.object(xpf_deploy, "LIBVIRT_IMAGES", td), \
                 mock.patch.object(xpf_deploy, "_virsh_domain_exists", return_value=False), \
                 mock.patch.object(xpf_deploy, "_virsh_domain_locate",
                                   return_value=(xpf_deploy.DOMAIN_ABSENT, [])), \
                 mock.patch.object(os, "remove", side_effect=spy_remove):
                with self.assertRaises(SystemExit):
                    xpf_deploy.deploy_libvirt(ap, runner, start=False)

            self.assertEqual(unlinks, [])
            with open(golden, "rb") as f:
                self.assertEqual(f.read(), payload)

    def test_destroy_rejection_preserves_golden_bytes_with_no_unlink(self):
        with tempfile.TemporaryDirectory() as td:
            golden = os.path.join(td, "xpf-appliance.qcow2")
            payload = b"GOLDEN-DESTROY-BYTES-20598"
            with open(golden, "wb") as f:
                f.write(payload)

            ap = _ap("xpf-appliance", image="xpf-appliance")
            unlinks = []

            with mock.patch.object(xpf_deploy, "LIBVIRT_IMAGES", td), \
                 mock.patch.object(xpf_deploy, "_virsh_domain_locate",
                                   return_value=(xpf_deploy.DOMAIN_ABSENT, [])), \
                 mock.patch.object(os, "remove", side_effect=unlinks.append):
                with self.assertRaises(SystemExit):
                    xpf_deploy.destroy_libvirt(ap, xpf_deploy.Runner(dry=False))

            self.assertEqual(unlinks, [])
            with open(golden, "rb") as f:
                self.assertEqual(f.read(), payload)

    def test_failed_deploy_after_overlay_create_still_reclaims_new_overlay(self):
        with tempfile.TemporaryDirectory() as td:
            golden = os.path.join(td, "xpf-appliance.qcow2")
            overlay = os.path.join(td, "fw-new.qcow2")
            with open(golden, "wb") as f:
                f.write(b"GOLDEN")

            class FailOnVirtInstall:
                dry = False

                def run(self, argv):
                    if argv[0] == "qemu-img":
                        with open(argv[-1], "wb") as f:
                            f.write(b"NEW-OVERLAY")
                        return ""
                    if argv[0] == "virt-install":
                        xpf_deploy.die("simulated virt-install failure")
                    return ""

            ap = _ap("fw-new", image="xpf-appliance")
            ap["interfaces"] = [{"_name": "fxp0", "backing": "bridge", "source": "lo"}]
            with mock.patch.object(xpf_deploy, "LIBVIRT_IMAGES", td), \
                 mock.patch.object(xpf_deploy, "_virsh_domain_exists", return_value=False), \
                 mock.patch.object(xpf_deploy, "_virsh_domain_locate",
                                   return_value=(xpf_deploy.DOMAIN_ABSENT, [])):
                with self.assertRaises(SystemExit):
                    xpf_deploy.deploy_libvirt(ap, FailOnVirtInstall(), start=False)

            self.assertFalse(os.path.exists(overlay), "newly created overlay should be reclaimed")
            self.assertTrue(os.path.isfile(golden), "golden image must survive")


class TwoFileBatchPreflight20666Tests(unittest.TestCase):
    def _make_args(self, yamls, hypervisor="incus"):
        return types.SimpleNamespace(
            yamls=yamls,
            dry_run=False,
            hypervisor=hypervisor,
            image=None,
            no_start=True,
        )

    def test_duplicate_guest_names_with_distinct_ids_create_nothing(self):
        aps = [
            _ap("fw-same", mode="cluster", node_id=0, net="net0"),
            _ap("fw-same", mode="cluster", node_id=1, net="net0"),
        ]
        deploy_calls = []
        with mock.patch.object(xpf_deploy, "load_yaml_appliance", side_effect=aps), \
             mock.patch.object(xpf_deploy, "deploy", side_effect=deploy_calls.append):
            with self.assertRaises(SystemExit) as cm:
                xpf_deploy.cmd_deploy(self._make_args(["a.yaml", "b.yaml"]))
        self.assertIn("repeats appliance name", str(cm.exception.code))
        self.assertEqual(deploy_calls, [])

    def test_missing_network_only_on_guest2_creates_nothing(self):
        aps = [
            _ap("fw0", mode="cluster", node_id=0, net="net-ok"),
            _ap("fw1", mode="cluster", node_id=1, net="net-missing"),
        ]
        deploy_calls = []

        def fake_incus_exists(kind, name):
            if kind == "image":
                return True
            if kind == "instance":
                return False
            if kind == "network":
                return name == "net-ok"
            return False

        with mock.patch.object(xpf_deploy, "load_yaml_appliance", side_effect=aps), \
             mock.patch.object(xpf_deploy, "_incus_exists", side_effect=fake_incus_exists), \
             mock.patch.object(xpf_deploy, "deploy", side_effect=deploy_calls.append):
            with self.assertRaises(SystemExit) as cm:
                xpf_deploy.cmd_deploy(self._make_args(["a.yaml", "b.yaml"]))
        self.assertIn("net-missing", str(cm.exception.code))
        self.assertEqual(deploy_calls, [])

    def test_two_distinct_valid_guests_both_deploy(self):
        aps = [
            _ap("fw0", mode="cluster", node_id=0, net="net-ok"),
            _ap("fw1", mode="cluster", node_id=1, net="net-ok"),
        ]
        deploy_calls = []

        def fake_incus_exists(kind, name):
            return kind in ("image", "network")

        with mock.patch.object(xpf_deploy, "load_yaml_appliance", side_effect=aps), \
             mock.patch.object(xpf_deploy, "_incus_exists", side_effect=fake_incus_exists), \
             mock.patch.object(xpf_deploy, "deploy", side_effect=lambda ap, args: deploy_calls.append(ap["name"])):
            rc = xpf_deploy.cmd_deploy(self._make_args(["a.yaml", "b.yaml"]))
        self.assertEqual(rc, 0)
        self.assertEqual(deploy_calls, ["fw0", "fw1"])


class YamlClusterNodeIdStrict20815Tests(unittest.TestCase):
    def test_rejects_booleans_and_floats_in_validate_appliance(self):
        for bad in (True, False, 0.0, 1.0, "0", "1", 2, None):
            ap = _ap("fw0", mode="cluster", node_id=bad)
            with self.assertRaises(SystemExit, msg=f"expected rejection for node_id={bad!r}"):
                xpf_deploy.validate_appliance(ap, "test.yaml")

    def test_accepts_int_0_and_1_in_validate_appliance(self):
        for good in (0, 1):
            ap = _ap(f"fw{good}", mode="cluster", node_id=good)
            xpf_deploy.validate_appliance(ap, "test.yaml")

    def test_make_config_drive_rejects_bool_and_float_and_writes_literal_digits(self):
        with tempfile.TemporaryDirectory() as td:
            conf = os.path.join(td, "xpf.conf")
            with open(conf, "w") as f:
                f.write("system { host-name fw0; }\n")
            out = os.path.join(td, "day0.iso")
            for bad in (True, False, 0.0, 1.0, 2, "True"):
                with self.assertRaises(ValueError, msg=f"expected ValueError for {bad!r}"):
                    make_config_drive.write_day0_iso(conf, out, node_id=bad, iso_tool="xorriso")

            for good, want in ((0, "0\n"), (1, "1\n")):
                captured = {}

                def fake_run(argv, check=True):
                    stage_dir = argv[-1]
                    with open(os.path.join(stage_dir, "node-id")) as f:
                        captured["content"] = f.read()
                    with open(out, "wb") as f:
                        f.write(b"ISO")

                make_config_drive.write_day0_iso(
                    conf, out, node_id=good, iso_tool="xorriso", run=fake_run)
                self.assertEqual(captured["content"], want)


class IncusCleanupAndDriveReclaim20819Tests(unittest.TestCase):
    def _make_fail_runner(self):
        class FailAtDeviceAdd:
            dry = False

            def run(self, argv):
                if "device" in argv and "add" in argv:
                    xpf_deploy.die("original device-add failure")
                return ""

        return FailAtDeviceAdd()

    def test_confirmed_delete_reclaims_generated_drive(self):
        with tempfile.TemporaryDirectory() as td:
            iso = os.path.join(td, "fw-clean.iso")
            with open(iso, "wb") as f:
                f.write(b"DAY0-ISO")
            ap = _ap("fw-clean")

            with mock.patch.object(xpf_deploy, "preflight_incus", lambda a, r: None), \
                 mock.patch.object(xpf_deploy, "build_config_drive", lambda a, r: iso), \
                 mock.patch.object(xpf_deploy.subprocess, "run",
                                   return_value=subprocess.CompletedProcess([], 0, "", "")), \
                 mock.patch.object(xpf_deploy, "_incus_state",
                                   return_value=xpf_deploy.DOMAIN_ABSENT):
                with self.assertRaises(SystemExit) as cm:
                    xpf_deploy.deploy_incus(ap, self._make_fail_runner(), start=False)

            self.assertIn("original device-add failure", str(cm.exception.code))
            self.assertFalse(os.path.exists(iso), "confirmed deletion must reclaim generated drive")

    def test_failed_delete_retains_drive_and_reports_guest_without_masking_error(self):
        with tempfile.TemporaryDirectory() as td:
            iso = os.path.join(td, "fw-stuck.iso")
            with open(iso, "wb") as f:
                f.write(b"DAY0-ISO")
            ap = _ap("fw-stuck")
            err_buf = io.StringIO()

            with mock.patch.object(xpf_deploy, "preflight_incus", lambda a, r: None), \
                 mock.patch.object(xpf_deploy, "build_config_drive", lambda a, r: iso), \
                 mock.patch.object(xpf_deploy.subprocess, "run",
                                   return_value=subprocess.CompletedProcess([], 1, "", "permission denied")), \
                 mock.patch.object(xpf_deploy, "_incus_state",
                                   return_value=xpf_deploy.DOMAIN_PRESENT), \
                 contextlib.redirect_stderr(err_buf):
                with self.assertRaises(SystemExit) as cm:
                    xpf_deploy.deploy_incus(ap, self._make_fail_runner(), start=False)

            self.assertIn("original device-add failure", str(cm.exception.code))
            self.assertTrue(os.path.isfile(iso), "failed delete must retain generated drive")
            self.assertIn("fw-stuck", err_buf.getvalue())
            self.assertIn("permission denied", err_buf.getvalue())


if __name__ == "__main__":
    unittest.main()
