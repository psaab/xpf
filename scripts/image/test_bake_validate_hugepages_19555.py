#!/usr/bin/env python3
"""Hermetic parity tests for rig-image hugepage baking + validation (#19555).

Before #19555, `bake.py --hugepages 1440` baked vm.nr_hugepages = 1440
(2880 MiB) into the image, recorded no hugepage field in xpf-<ver>.manifest,
and invoked `validate.py` with no provenance. `validate.py` booted a hardcoded
2 GiB VM and ran `_memory_floor_verdict(meminfo, 90)`, so every rig image
deterministically failed Scenario A unless `--skip-validate` was passed.
`parse_hugepages_arg` also accepted 90..1439 in `main()`, only to fail inside
`virt_customize` after building the .deb.

These tests pin the full contract end to end without a hypervisor:
  1. `bake.parse_hugepages_arg` fails fast on 90..1439 and malformed values
     before any build work starts.
  2. `bake.build_manifest_text` records `hugepages: 90` for default images and
     `hugepages: N` for rig images (>=1440), rejects invalid values, and stays
     compatible with `sign.parse_sidecar_fields`, `sign.assert_bake_set`, and
     `xpf-deploy.py`'s manifest parser.
  3. `bake.validation_gate_step` and `bake.main()` forward `--manifest` to
     `validate.py` and preserve `hugepages: N` when flipping `validated: true`.
  4. `validate.py` reads `hugepages` from `--manifest` or sibling
     `<qcow2-stem>.manifest`, freezes it into private 0700 staging, verifies it
     against the same signed `SHA256SUMS` when signatures are present, sizes
     both Incus (`limits.memory`) and QEMU (`-m`) VMs with >= 2 GiB headroom
     above `N * 2 MiB`, and enforces `HugePages_Total <= N` + `MemAvailable >=
     1 GiB` while keeping default images (no manifest, omitted field, or 90)
     strictly pinned to `90` / `2GiB` and failing closed on tampered/corrupt
     manifest values.
"""

from __future__ import annotations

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

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "lib"))
from load_subject import load_subject  # noqa: E402

_HERE = Path(__file__).resolve().parent
_ROOT = _HERE.parent.parent

bake = load_subject("bake", _HERE / "bake.py")
validate = load_subject("validate", _HERE / "validate.py")
sign = load_subject("sign", _ROOT / "scripts" / "dist" / "sign.py")
deploy = load_subject("xpf_deploy", _ROOT / "scripts" / "deploy" / "xpf-deploy.py")

FAKE_SHA = "a" * 64


def _completed(rc=0, stdout="", stderr=""):
    return types.SimpleNamespace(returncode=rc, stdout=stdout, stderr=stderr)


def _meminfo(total_pages, avail_kib=1500000, mem_total_kib=5242880):
    return (
        f"MemTotal:        {mem_total_kib} kB\n"
        f"MemFree:         {avail_kib} kB\n"
        f"MemAvailable:    {avail_kib} kB\n"
        "Buffers:           20000 kB\n"
        "Cached:           300000 kB\n"
        f"HugePages_Total:   {total_pages}\n"
        f"HugePages_Free:    {total_pages}\n"
        "HugePages_Rsvd:         0\n"
        "HugePages_Surp:         0\n"
        "Hugepagesize:       2048 kB\n"
    )


def _sample_manifest(*, hugepages=None, validated=True, omit_hugepages=False):
    text = bake.build_manifest_text(
        ver="1.0.0+g123456789abc",
        commit="123456789abc",
        base_url="https://mirror.invalid/rel",
        base_img="ubuntu.img",
        rel="26.04",
        base_sha=FAKE_SHA,
        base_pinned=True,
        validated=validated,
        source_dirty=False,
        bake_date="2026-12-06T00:00:00Z",
        kernel="6.18.0-test",
        guest_kernel="7.0.0-15-generic",
        hugepages=hugepages,
    )
    if omit_hugepages:
        lines = [ln for ln in text.splitlines(keepends=True)
                 if not ln.startswith("hugepages:")]
        text = "".join(lines)
    return text


class _RecordingRunner:
    def __init__(self, meminfo_stdout=""):
        self.calls = []
        self.meminfo_stdout = meminfo_stdout

    def __call__(self, argv, **kwargs):
        self.calls.append(list(argv))
        if argv[0] == "incus":
            if argv[1:3] == ["config", "get"]:
                return _completed(1, "", "Error: not found")
            if argv[1] == "exec":
                if argv[-1] == validate.MEMINFO_PROBE:
                    return _completed(0, self.meminfo_stdout)
                return _completed(0, "")
            return _completed(0, "")
        if argv[0] == "qemu-img":
            if argv[1] == "info":
                return _completed(0, json.dumps({
                    "format": "qcow2",
                    "virtual-size": validate.BAKE_MIN_BYTES,
                }))
            return _completed(0, "")
        if argv[0] == "rm":
            return _completed(0, "")
        raise AssertionError(f"unexpected runner argv: {argv!r}")


class _RecordingPopen:
    def __init__(self, argv, **kwargs):
        self.argv = list(argv)
        self.returncode = None

    def poll(self):
        return None

    def communicate(self):
        return (b"", b"")

    def terminate(self):
        self.returncode = 0

    def wait(self, timeout=None):
        return 0

    def kill(self):
        self.returncode = -9


class BakeHugepagesFastFailAndManifestTests(unittest.TestCase):
    def test_parse_hugepages_arg_fails_fast_below_large_ring_floor(self):
        self.assertEqual(bake.HUGEPAGES_MAX, 65536)
        self.assertEqual(validate._RIG_HUGEPAGES_MAX, bake.HUGEPAGES_MAX)
        self.assertEqual(bake.parse_hugepages_arg("1440"), 1440)
        self.assertEqual(bake.parse_hugepages_arg("2400"), 2400)
        self.assertEqual(bake.parse_hugepages_arg("65536"), 65536)
        for bad in ("0", "89", "90", "91", "600", "1439", "01440", "0x5A0",
                    "+1440", "-1440", "1_440", " 1440", "1440 ", "", "lots",
                    "65537", "1000000000", str(2**64 - 1), str(2**64)):
            with self.subTest(bad=bad):
                with self.assertRaises(SystemExit):
                    bake.parse_hugepages_arg(bad)
        for over in (65537, 1000000000):
            with self.subTest(over=over):
                with self.assertRaises(SystemExit):
                    bake.hugepages_conf(pages=over)

    def test_main_rejects_short_override_before_build_or_fetch(self):
        for bad in ("90", "600", "1439"):
            with self.subTest(bad=bad):
                args = types.SimpleNamespace(
                    version="0.0.10+g123456789abc",
                    out="/tmp/unused-out",
                    skip_build=False,
                    skip_validate=False,
                    keep_work=False,
                    hugepages=bad,
                )
                with (
                    mock.patch.object(bake.argparse.ArgumentParser,
                                      "parse_args", return_value=args),
                    mock.patch.object(bake, "run") as run_mock,
                    mock.patch.object(bake, "fetch_base") as fetch_mock,
                ):
                    with self.assertRaises(SystemExit):
                        bake.main()
                run_mock.assert_not_called()
                fetch_mock.assert_not_called()

    def test_build_manifest_text_records_default_and_rig_hugepages(self):
        default_text = _sample_manifest(hugepages=None)
        self.assertIn("hugepages: 90\n", default_text)
        self.assertEqual(sign.parse_sidecar_fields(default_text)["hugepages"], "90")
        self.assertEqual(deploy._parse_image_manifest_versions(default_text)["hugepages"], "90")
        self.assertEqual(validate._parse_manifest_hugepages(default_text), 90)

        for pages in (1440, 2400):
            with self.subTest(pages=pages):
                rig_text = _sample_manifest(hugepages=pages)
                self.assertIn(f"hugepages: {pages}\n", rig_text)
                self.assertEqual(
                    sign.parse_sidecar_fields(rig_text)["hugepages"], str(pages))
                self.assertEqual(
                    deploy._parse_image_manifest_versions(rig_text)["hugepages"],
                    str(pages))
                self.assertEqual(
                    validate._parse_manifest_hugepages(rig_text), pages)

    def test_build_manifest_text_rejects_invalid_hugepages(self):
        for bad in (0, -1, 89, 91, 600, 1439, 65537, 1000000000,
                    True, False, "1440", 2**64 - 1, 2**64):
            with self.subTest(bad=bad):
                with self.assertRaises(SystemExit):
                    _sample_manifest(hugepages=bad)

    def test_validation_gate_step_forwards_manifest_only_when_supplied(self):
        with mock.patch.object(
                bake.subprocess, "run", return_value=_completed(0)) as sub:
            self.assertTrue(
                bake.validation_gate_step(
                    False, "/frozen/img.qcow2", "/frozen/meta.tar.gz",
                    manifest="/out/xpf-1.manifest"))
        cmd = sub.call_args.args[0]
        self.assertEqual(cmd[:6], [
            bake.sys.executable, os.path.join(bake.HERE, "validate.py"),
            "--qcow2", "/frozen/img.qcow2",
            "--metadata", "/frozen/meta.tar.gz",
        ])
        self.assertEqual(cmd[6:], ["--manifest", "/out/xpf-1.manifest", "all"])

        with mock.patch.object(
                bake.subprocess, "run", return_value=_completed(0)) as sub:
            self.assertTrue(
                bake.validation_gate_step(
                    False, "/frozen/img.qcow2", "/frozen/meta.tar.gz"))
        self.assertNotIn("--manifest", sub.call_args.args[0])
        self.assertEqual(sub.call_args.args[0][-1], "all")

        with mock.patch.object(
                bake.subprocess, "run", return_value=_completed(0)) as sub:
            self.assertFalse(
                bake.validation_gate_step(
                    True, "/frozen/img.qcow2", "/frozen/meta.tar.gz",
                    manifest="/out/xpf-1.manifest"))
        self.assertNotIn("--manifest", sub.call_args.args[0])
        self.assertIn("--seal-only", sub.call_args.args[0])

    def test_bake_main_rig_override_wires_manifest_to_validate_and_keeps_pool(self):
        with tempfile.TemporaryDirectory() as temp:
            out_dir = os.path.join(temp, "dist")
            os.makedirs(out_dir)
            version = "0.0.10+g123456789abc"
            deb = Path(temp, f"xpf_{version}_amd64.deb")
            deb.write_text("stub")
            cached = os.path.join(temp, "base.img")
            args = types.SimpleNamespace(
                version=version,
                out=out_dir,
                skip_build=True,
                skip_validate=False,
                keep_work=False,
                hugepages="1440",
            )
            virt_customize_cmds = []
            subprocess_calls = []

            def fake_run(argv, **kwargs):
                if argv[0] == "dpkg-deb":
                    staged_xpfd = Path(argv[3], "usr/local/share/xpf/staged/xpfd")
                    staged_xpfd.parent.mkdir(parents=True)
                    staged_xpfd.write_text("stub")
                    staged_xpfd.chmod(0o755)
                elif argv[0] == "virt-customize" and "--write" in argv:
                    virt_customize_cmds.append(list(argv))
                elif argv[0] == "virt-sparsify":
                    Path(argv[-1]).write_text("qcow")
                elif argv[0] == "tar":
                    Path(argv[argv.index("-czf") + 1]).write_text("metadata")

            def fake_out_text(argv):
                if argv[0] == "dpkg-deb" and argv[1] == "-f":
                    return version + "\n"
                if argv[-1] == "version":
                    return "xpfd release (commit 123456789abc, built test)\n"
                if argv[0] == "virt-filesystems":
                    return "/dev/sda1 1 ext4 2\n"
                if argv[0] == "virt-cat":
                    if argv[-1] == bake.image_inventory.INVENTORY_GUEST_PATH:
                        return "guest_kernel: 7.0.0-15-generic\npackages:\nxpf=1\n"
                    return ("-----BEGIN PGP PUBLIC KEY BLOCK-----\n"
                            "test key\n"
                            "-----END PGP PUBLIC KEY BLOCK-----\n")
                if argv[0] == "git":
                    if argv[3] == "rev-list":
                        return "1\n"
                    if argv[3] == "rev-parse" and "--short=12" in argv:
                        return "123456789abc\n"
                    raise subprocess.CalledProcessError(128, argv)
                if argv[-1] == "protocol-versions":
                    return "ha-protocol-version=1\n"
                raise AssertionError(f"unexpected out_text: {argv}")

            def fake_sub_run(argv, **kwargs):
                subprocess_calls.append(list(argv))
                if argv[:3] == ["go", "env", "GOFLAGS"]:
                    return _completed(0, "", "")
                empty = "" if kwargs.get("text") else b""
                if argv[0] == "sudo":
                    return _completed(1, empty, empty)
                return _completed(0, empty, empty)

            with (
                mock.patch.object(bake.argparse.ArgumentParser, "parse_args",
                                  return_value=args),
                mock.patch.object(bake, "require"),
                mock.patch.object(bake, "ensure_memlock"),
                mock.patch.object(bake, "run", side_effect=fake_run),
                mock.patch.object(bake, "out_text", side_effect=fake_out_text),
                mock.patch.object(bake, "fetch_base",
                                  return_value=("26.04", "https://example",
                                                "base.img", cached, FAKE_SHA, True)),
                mock.patch.object(bake.image_inventory, "parse",
                                  return_value=("7.0.0-15-generic", ["xpf=1"])),
                mock.patch.object(bake.subprocess, "run", side_effect=fake_sub_run),
                mock.patch("glob.glob", return_value=[str(deb)]),
                mock.patch.dict(os.environ, {"XDG_CACHE_HOME": temp}, clear=False),
            ):
                os.environ.pop("XPF_SIGN_SECKEY", None)
                os.environ.pop("XPF_SIGN_SECKEYS", None)
                rc = bake.main()

            self.assertEqual(rc, 0)
            self.assertEqual(len(virt_customize_cmds), 1)
            hp_write = next(
                v for f, v in zip(virt_customize_cmds[0], virt_customize_cmds[0][1:])
                if f == "--write" and v.startswith("/etc/sysctl.d/99-xpf-hugepages.conf:")
            )
            self.assertEqual(
                bake.effective_hugepages(
                    hp_write.split(":", 1)[1]),
                1440)
            manifest_path = Path(out_dir, f"xpf-{version}.manifest")
            validate_cmd = subprocess_calls[-1]
            self.assertIn("--manifest", validate_cmd)
            passed_manifest = validate_cmd[validate_cmd.index("--manifest") + 1]
            # #9921 F-068 / #19555: validate.py must receive the privately
            # staged frozen manifest copy, NEVER the writable live path in out_dir.
            self.assertNotEqual(passed_manifest, str(manifest_path))
            self.assertNotEqual(
                os.path.dirname(os.path.abspath(passed_manifest)),
                os.path.abspath(out_dir))
            self.assertEqual(
                os.path.basename(passed_manifest),
                os.path.basename(manifest_path))
            self.assertEqual(
                os.path.dirname(passed_manifest),
                os.path.dirname(validate_cmd[validate_cmd.index("--qcow2") + 1]))
            self.assertEqual(validate_cmd[-1], "all")
            manifest_text = manifest_path.read_text()
            self.assertIn("hugepages: 1440\n", manifest_text)
            self.assertIn("validated: true\n", manifest_text)

    def test_bake_stage_freezes_manifest_against_live_swap(self):
        # #9921 F-068 / #19555: staging the manifest into private 0700 work
        # before snapshot + validation ensures a concurrent live swap in out_dir
        # neither changes what validate.py reads nor escapes drift detection.
        with tempfile.TemporaryDirectory() as temp:
            work = os.path.join(temp, "work")
            out_dir = os.path.join(temp, "dist")
            os.makedirs(work)
            os.makedirs(out_dir)
            ver = "1.0.0+g123456789abc"
            names = sign.bake_set_basenames(ver)
            qcow = os.path.join(out_dir, names[0])
            meta = os.path.join(out_dir, names[1])
            manifest = os.path.join(out_dir, names[2])
            pkgs = os.path.join(out_dir, names[3])
            Path(qcow).write_bytes(b"QCOW")
            Path(meta).write_bytes(b"META")
            Path(manifest).write_text(
                _sample_manifest(hugepages=None, validated=False),
                encoding="utf-8")
            Path(pkgs).write_text("pkg=1\n", encoding="utf-8")

            staged_map = bake.stage_artifacts_for_gate(
                work, qcow, meta, manifest=manifest)
            self.assertIn(manifest, staged_map)
            staged_manifest = staged_map[manifest]
            self.assertTrue(staged_manifest.startswith(work + os.sep))

            live_inputs = [qcow, meta, manifest, pkgs]
            manifest_inputs = [staged_map.get(p, p) for p in live_inputs]
            sizes = {}
            snapshot = bake.snapshot_manifest_inputs(manifest_inputs, sizes)
            sums = os.path.join(out_dir, f"xpf-{ver}.SHA256SUMS")
            sign.write_manifest(sums, manifest_inputs, recorded_hashes=snapshot,
                                recorded_sizes=sizes)

            # Attacker swaps the live manifest in out_dir after staging to
            # claim a rig pool (1440) during the validation gate window.
            Path(manifest).write_text(
                _sample_manifest(hugepages=1440, validated=False),
                encoding="utf-8")

            # validate.py receives staged_manifest, which still holds 90.
            self.assertEqual(
                validate._parse_manifest_hugepages(
                    Path(staged_manifest).read_text(encoding="utf-8")),
                90)
            # record_validation_success detects the live manifest drift against
            # the frozen snapshot and refuses to mark validated: true.
            with self.assertRaises(SystemExit) as ctx:
                bake.record_validation_success(
                    manifest, sums, manifest_inputs, snapshot, sizes)
            self.assertIn("drifted during validation", str(ctx.exception))


class ValidateHugepagesParsingAndSizingTests(unittest.TestCase):
    def test_parse_manifest_hugepages_defaults_and_rig_values(self):
        self.assertEqual(validate._parse_manifest_hugepages(None), 90)
        self.assertEqual(
            validate._parse_manifest_hugepages(
                _sample_manifest(omit_hugepages=True)),
            90)
        self.assertEqual(
            validate._parse_manifest_hugepages(_sample_manifest(hugepages=None)),
            90)
        self.assertEqual(
            validate._parse_manifest_hugepages(_sample_manifest(hugepages=1440)),
            1440)
        self.assertEqual(
            validate._parse_manifest_hugepages(_sample_manifest(hugepages=2400)),
            2400)
        self.assertEqual(
            validate._parse_manifest_hugepages(_sample_manifest(hugepages=65536)),
            65536)

    def test_parse_manifest_hugepages_rejects_tampered_or_corrupt_fields(self):
        cases = {
            "empty value": "version: 1\nhugepages:\n",
            "whitespace value": "version: 1\nhugepages:   \n",
            "non-numeric": "version: 1\nhugepages: lots\n",
            "zero": "version: 1\nhugepages: 0\n",
            "below default": "version: 1\nhugepages: 89\n",
            "just above default": "version: 1\nhugepages: 91\n",
            "short rig": "version: 1\nhugepages: 600\n",
            "just below rig floor": "version: 1\nhugepages: 1439\n",
            "above rig sanity cap": "version: 1\nhugepages: 65537\n",
            "huge sanity cap": "version: 1\nhugepages: 1000000000\n",
            "u64 max": f"version: 1\nhugepages: {2**64 - 1}\n",
            "negative": "version: 1\nhugepages: -1440\n",
            "leading plus": "version: 1\nhugepages: +1440\n",
            "leading zero octal": "version: 1\nhugepages: 01440\n",
            "hex": "version: 1\nhugepages: 0x5A0\n",
            "underscore": "version: 1\nhugepages: 1_440\n",
            "unicode digits": "version: 1\nhugepages: １４４０\n",
            "nbsp before key": "version: 1\n\u00a0hugepages: 1440\n",
            "nbsp before value": "version: 1\nhugepages: \u00a01440\n",
            "unicode line sep U+2028": "# ok\u2028hugepages: 1440\n",
            "unicode para sep U+2029": "# ok\u2029hugepages: 1440\n",
            "NEL U+0085": "# ok\u0085hugepages: 1440\n",
            "vertical tab": "version: 1\x0bhugepages: 1440\n",
            "form feed": "version: 1\x0chugepages: 1440\n",
            "inline comment": "version: 1\nhugepages: 1440 # pages\n",
            "ulong overflow": f"version: 1\nhugepages: {2**64}\n",
            "case-spoofed key": "version: 1\nHugePages: 1440\n",
            "duplicate default then rig": "version: 1\nhugepages: 90\nhugepages: 1440\n",
            "duplicate rig then default": "version: 1\nhugepages: 1440\nhugepages: 90\n",
            "cr-smuggled duplicate": "version: 1\nhugepages: 90\rhugepages: 1440\n",
        }
        for name, text in cases.items():
            with self.subTest(name=name):
                with self.assertRaises(ValueError, msg=name):
                    validate._parse_manifest_hugepages(text)

    def test_vm_memory_sizing_formula_and_headroom_invariant(self):
        self.assertEqual(validate._vm_memory_gib(90), 2)
        self.assertEqual(validate._vm_memory_gib(1440), 5)
        self.assertEqual(validate._vm_memory_gib(1536), 5)
        self.assertEqual(validate._vm_memory_gib(1537), 6)
        self.assertEqual(validate._vm_memory_gib(2400), 7)
        for pages in (1440, 1536, 1537, 2000, 2400, 4096):
            gib = validate._vm_memory_gib(pages)
            headroom_mib = gib * 1024 - pages * 2
            self.assertGreaterEqual(headroom_mib, 2048, f"pages={pages}")
            self.assertLess(headroom_mib, 2048 + 1024, f"pages={pages}")

    def test_memory_floor_verdict_rig_pool_positive_and_negative_controls(self):
        ok, reason = validate._memory_floor_verdict(_meminfo(1440, 1500000), 1440)
        self.assertTrue(ok, reason)
        self.assertIn("HugePages_Total=1440", reason)
        self.assertIn("== 1440 rig-pool pages", reason)

        ok, reason = validate._memory_floor_verdict(_meminfo(1441, 1500000), 1440)
        self.assertFalse(ok)
        self.assertIn("HugePages_Total=1441", reason)
        self.assertIn("1440", reason)

        # Rig pool lower-bound check: a broken sysctl leaving 0, 90, or N-1
        # pages on a rig image must FAIL (unlike default images where <= 90
        # passes).
        for short in (0, 90, 1439):
            with self.subTest(short=short):
                ok, reason = validate._memory_floor_verdict(
                    _meminfo(short, 1500000), 1440)
                self.assertFalse(ok)
                self.assertIn(f"HugePages_Total={short}", reason)
                self.assertIn("below", reason)

        ok, reason = validate._memory_floor_verdict(_meminfo(1440, 500000), 1440)
        self.assertFalse(ok)
        self.assertIn("below", reason)
        self.assertIn("5 GiB Tier-1 VM", reason)


class ValidateHarnessParityTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="xpf-19555-")
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self._harnesses = []

    def tearDown(self):
        for h in self._harnesses:
            shutil.rmtree(h.work, ignore_errors=True)

    def _pair(self, stem="xpf-1.0.0", manifest_text=None, write_sibling=False):
        q = os.path.join(self.tmp, f"{stem}.qcow2")
        m = os.path.join(self.tmp, f"{stem}.incus-metadata.tar.gz")
        Path(q).write_bytes(b"QCOW2")
        Path(m).write_bytes(b"META")
        manifest_path = None
        if manifest_text is not None:
            manifest_path = (
                os.path.join(self.tmp, f"{stem}.manifest")
                if write_sibling
                else os.path.join(self.tmp, f"explicit-{stem}.manifest")
            )
            Path(manifest_path).write_text(manifest_text, encoding="utf-8")
        return q, m, manifest_path

    def _harness(self, q, m, *, manifest=None, runner=None, popen=None,
                 verify_sig=False):
        h = validate.Harness(q, m, "xpf-image-net", False,
                             verify_sig=verify_sig, runner=runner, popen=popen,
                             manifest=manifest)
        self._harnesses.append(h)
        return h

    def _run_qemu_boot(self, h):
        procs = []

        def fake_popen(argv, **kwargs):
            proc = _RecordingPopen(argv, **kwargs)
            procs.append(proc)
            return proc

        h.popen = fake_popen
        ovmf_code = os.path.join(self.tmp, "OVMF_CODE.fd")
        ovmf_vars = os.path.join(self.tmp, "OVMF_VARS.fd")
        Path(ovmf_code).write_bytes(b"code")
        Path(ovmf_vars).write_bytes(b"vars")

        def fake_build_drive(conf, out, validate=True):
            Path(out).write_bytes(b"iso")
            Path(h.work, "qemu-serial.log").write_text(
                "booting\nday-0 config installed\n")
            return out

        with (
            mock.patch.object(validate.shutil, "which",
                              side_effect=lambda t: f"/fake/{t}"),
            mock.patch.object(validate, "_qemu_firmware_choice",
                              return_value=(ovmf_code, ovmf_vars, True, "sb")),
            mock.patch.object(validate.os, "access", return_value=True),
            mock.patch.object(validate.make_config_drive, "build_config_drive",
                              side_effect=fake_build_drive),
            mock.patch.object(validate.time, "sleep", return_value=None),
            contextlib.redirect_stdout(io.StringIO()),
        ):
            h.scenario_qemu()
        self.assertEqual(len(procs), 1)
        return procs[0].argv

    def test_default_image_remains_pinned_to_90_and_2gib(self):
        for label, mtext in (
            ("no manifest", None),
            ("omitted hugepages field", _sample_manifest(omit_hugepages=True)),
            ("explicit default 90", _sample_manifest(hugepages=None)),
        ):
            with self.subTest(label=label):
                q, m, mp = self._pair(
                    stem=f"def-{label.replace(' ', '-')}",
                    manifest_text=mtext,
                    write_sibling=False,
                )
                runner = _RecordingRunner(meminfo_stdout=_meminfo(90, 1500000))
                h = self._harness(q, m, manifest=mp, runner=runner)
                with contextlib.redirect_stdout(io.StringIO()):
                    h.freeze_artifacts()
                    h.launch("vm-a")
                    h.assert_memory_floor("vm-a")
                init_call = next(c for c in runner.calls if c[:2] == ["incus", "init"])
                self.assertIn("limits.memory=2GiB", init_call)
                qemu_argv = self._run_qemu_boot(h)
                self.assertEqual(qemu_argv[qemu_argv.index("-m") + 1], "2048")

                # Negative control: default image shipping >90 hugepages MUST FAIL.
                runner.meminfo_stdout = _meminfo(1440, 1500000)
                stderr = io.StringIO()
                with contextlib.redirect_stderr(stderr):
                    with self.assertRaises(SystemExit):
                        h.assert_memory_floor("vm-a")
                self.assertIn("default-pool memory floor assertion FAILED",
                              stderr.getvalue())

    def test_rig_image_1440_and_2400_size_vm_and_enforce_rig_bounds(self):
        for pages, want_gib, want_mib in (
            (1440, "5GiB", "5120"),
            (2400, "7GiB", "7168"),
        ):
            with self.subTest(pages=pages):
                q, m, mp = self._pair(
                    stem=f"rig-{pages}",
                    manifest_text=_sample_manifest(hugepages=pages),
                    write_sibling=False,
                )
                runner = _RecordingRunner(meminfo_stdout=_meminfo(pages, 1500000))
                h = self._harness(q, m, manifest=mp, runner=runner)
                with contextlib.redirect_stdout(io.StringIO()):
                    h.freeze_artifacts()
                    h.launch("vm-a")
                    h.assert_memory_floor("vm-a")
                init_call = next(c for c in runner.calls if c[:2] == ["incus", "init"])
                self.assertIn(f"limits.memory={want_gib}", init_call)
                qemu_argv = self._run_qemu_boot(h)
                self.assertEqual(qemu_argv[qemu_argv.index("-m") + 1], want_mib)

                # Over-bound fails closed.
                runner.meminfo_stdout = _meminfo(pages + 1, 1500000)
                stderr = io.StringIO()
                with contextlib.redirect_stderr(stderr):
                    with self.assertRaises(SystemExit):
                        h.assert_memory_floor("vm-a")
                self.assertIn("rig-pool memory floor assertion FAILED",
                              stderr.getvalue())

                # Under-bound (0, 90, N-1) fails closed for rig images.
                for short in (0, 90, pages - 1):
                    with self.subTest(pages=pages, short=short):
                        runner.meminfo_stdout = _meminfo(short, 1500000)
                        stderr = io.StringIO()
                        with contextlib.redirect_stderr(stderr):
                            with self.assertRaises(SystemExit):
                                h.assert_memory_floor("vm-a")
                        self.assertIn("rig-pool memory floor assertion FAILED",
                                      stderr.getvalue())
                        self.assertIn("below", stderr.getvalue())

                # Under MemAvailable floor fails closed even within page bound.
                runner.meminfo_stdout = _meminfo(pages, 500000)
                stderr = io.StringIO()
                with contextlib.redirect_stderr(stderr):
                    with self.assertRaises(SystemExit):
                        h.assert_memory_floor("vm-a")
                self.assertIn("below", stderr.getvalue())

    def test_standalone_sibling_manifest_auto_discovery_sizes_rig_vm(self):
        q, m, _mp = self._pair(
            stem="xpf-rig-auto",
            manifest_text=_sample_manifest(hugepages=1440),
            write_sibling=True,
        )
        runner = _RecordingRunner(meminfo_stdout=_meminfo(1440, 1500000))
        h = self._harness(q, m, manifest=None, runner=runner)
        with contextlib.redirect_stdout(io.StringIO()):
            h.freeze_artifacts()
            h.launch("vm-a")
            h.assert_memory_floor("vm-a")
        self.assertEqual(h.expected_hugepages, 1440)
        init_call = next(c for c in runner.calls if c[:2] == ["incus", "init"])
        self.assertIn("limits.memory=5GiB", init_call)

    def test_corrupt_manifest_fails_closed_at_freeze_and_main(self):
        q, m, mp = self._pair(
            stem="corrupt",
            manifest_text="version: 1\nhugepages: 600\n",
            write_sibling=False,
        )
        h = self._harness(q, m, manifest=mp)
        copied = []
        real_copy = validate.shutil.copyfile

        def spy_copy(src, dst):
            copied.append(src)
            return real_copy(src, dst)

        stderr = io.StringIO()
        with (
            mock.patch.object(validate.shutil, "copyfile", side_effect=spy_copy),
            contextlib.redirect_stderr(stderr),
        ):
            with self.assertRaises(SystemExit):
                h.freeze_artifacts()
        self.assertIn("invalid provenance manifest", stderr.getvalue())
        # Corrupt manifest must fail fast BEFORE copying multi-GB qcow2 bytes.
        self.assertEqual(copied, [mp])

        # Missing explicit --manifest also fails closed in main().
        stderr = io.StringIO()
        with (
            mock.patch.object(validate, "maybe_reexec_incus_admin"),
            mock.patch.object(
                validate.sys, "argv",
                ["validate.py", "--qcow2", q, "--metadata", m,
                 "--manifest", os.path.join(self.tmp, "missing.manifest"), "a"]),
            contextlib.redirect_stderr(stderr),
        ):
            with self.assertRaises(SystemExit):
                validate.main()
        self.assertIn("--manifest not found", stderr.getvalue())

    def test_validate_main_forwards_explicit_non_sibling_rig_manifest(self):
        # Positive end-to-end validate.main() forwarding test: qcow2 has NO
        # sibling .manifest, so the ONLY way Harness can resolve 1440 / 5GiB
        # is through validate.main() forwarding --manifest into Harness(...).
        q, m, mp = self._pair(
            stem="no-sibling-qcow",
            manifest_text=_sample_manifest(hugepages=1440),
            write_sibling=False,
        )
        self.assertFalse(
            os.path.exists(os.path.join(self.tmp, "no-sibling-qcow.manifest")))
        observed = {}
        RealHarness = validate.Harness

        class SpyHarness(RealHarness):
            def assert_image_sealed(self):
                observed["manifest_src"] = self.manifest_src
                observed["manifest"] = self.manifest
                observed["work"] = self.work
                observed["expected_hugepages"] = self.expected_hugepages
                observed["vm_memory_gib"] = self.vm_memory_gib

            def ensure_network(self):
                pass

            def import_image(self):
                pass

            def scenario_a(self):
                observed["scenario_a"] = True

            def cleanup(self):
                shutil.rmtree(self.work, ignore_errors=True)

        with (
            mock.patch.object(validate, "Harness", SpyHarness),
            mock.patch.object(validate, "maybe_reexec_incus_admin"),
            mock.patch.object(
                validate.sys, "argv",
                ["validate.py", "--qcow2", q, "--metadata", m,
                 "--manifest", mp, "--no-verify-sig", "a"]),
            contextlib.redirect_stdout(io.StringIO()),
        ):
            rc = validate.main()

        self.assertEqual(rc, 0)
        self.assertTrue(observed.get("scenario_a"))
        self.assertEqual(observed.get("manifest_src"), mp)
        self.assertTrue(
            observed.get("manifest", "").startswith(observed["work"] + os.sep))
        self.assertEqual(observed.get("expected_hugepages"), 1440)
        self.assertEqual(observed.get("vm_memory_gib"), 5)

    def test_post_freeze_live_manifest_swap_is_invisible(self):
        q, m, mp = self._pair(
            stem="toctou",
            manifest_text=_sample_manifest(hugepages=None),
            write_sibling=False,
        )
        h = self._harness(q, m, manifest=mp)
        with contextlib.redirect_stdout(io.StringIO()):
            h.freeze_artifacts()
        self.assertEqual(h.expected_hugepages, 90)
        self.assertEqual(h.vm_memory_gib, 2)
        # Swap live manifest after freeze: must not raise bound or break gate.
        Path(mp).write_text(_sample_manifest(hugepages=1440), encoding="utf-8")
        self.assertEqual(h.expected_hugepages, 90)
        self.assertEqual(h.vm_memory_gib, 2)
        self.assertIn("hugepages: 90\n", Path(h.manifest).read_text())

    def test_verify_signatures_authenticates_frozen_manifest_alongside_artifacts(self):
        q, m, mp = self._pair(
            stem="signed-rig",
            manifest_text=_sample_manifest(hugepages=1440),
            write_sibling=True,
        )
        sums = os.path.join(self.tmp, "xpf-signed-rig.SHA256SUMS")
        Path(sums).write_text("00  stub\n")
        Path(sums + ".minisig").write_text("sig\n")
        real_sha = validate.sign.sha256_file
        good_map = {
            os.path.basename(q): real_sha(q),
            os.path.basename(m): real_sha(m),
            os.path.basename(mp): real_sha(mp),
        }
        verify_calls = []
        hashed = []

        def fake_verify_map(manifest, sig, pubkey_path=None):
            verify_calls.append((manifest, sig))
            return dict(good_map)

        def spy_sha(path):
            hashed.append(path)
            return real_sha(path)

        h = self._harness(q, m, manifest=None, verify_sig=True)
        with (
            mock.patch.object(validate.sign, "verify_manifest_map",
                              side_effect=fake_verify_map),
            mock.patch.object(validate.sign, "sha256_file",
                              side_effect=spy_sha),
            contextlib.redirect_stdout(io.StringIO()),
        ):
            h.verify_signatures()
        # Verified ONCE per candidate SHA256SUMS (not re-reading live sums 3x).
        self.assertEqual(verify_calls, [(sums, sums + ".minisig")])
        self.assertTrue(all(p.startswith(h.work + os.sep) for p in hashed),
                        hashed)
        self.assertEqual(
            [os.path.basename(p) for p in hashed[-3:]],
            [os.path.basename(q), os.path.basename(m), os.path.basename(mp)])

        # Tampered manifest hash mismatch must abort the gate.
        bad_hash_map = dict(good_map)
        bad_hash_map[os.path.basename(mp)] = "f" * 64
        h2 = self._harness(q, m, manifest=None, verify_sig=True)
        stderr = io.StringIO()
        with (
            mock.patch.object(validate.sign, "verify_manifest_map",
                              return_value=bad_hash_map),
            contextlib.redirect_stdout(io.StringIO()),
            contextlib.redirect_stderr(stderr),
        ):
            with self.assertRaises(SystemExit):
                h2.verify_signatures()
        self.assertIn("image signature verification FAILED", stderr.getvalue())
        self.assertIn("SHA256 MISMATCH", stderr.getvalue())

        # Unlisted manifest sidecar in signed SHA256SUMS must abort the gate.
        unlisted_map = {k: v for k, v in good_map.items()
                        if k != os.path.basename(mp)}
        h3 = self._harness(q, m, manifest=None, verify_sig=True)
        stderr = io.StringIO()
        with (
            mock.patch.object(validate.sign, "verify_manifest_map",
                              return_value=unlisted_map),
            contextlib.redirect_stdout(io.StringIO()),
            contextlib.redirect_stderr(stderr),
        ):
            with self.assertRaises(SystemExit):
                h3.verify_signatures()
        self.assertIn("image signature verification FAILED", stderr.getvalue())
        self.assertIn("is not listed in the signed manifest", stderr.getvalue())


class DistSignManifestCompatibilityTests(unittest.TestCase):
    def test_assert_bake_set_accepts_default_rig_and_legacy_manifests(self):
        for label, text in (
            ("default-90", _sample_manifest(hugepages=None, validated=True)),
            ("rig-1440", _sample_manifest(hugepages=1440, validated=True)),
            ("legacy-omitted", _sample_manifest(omit_hugepages=True, validated=True)),
        ):
            with self.subTest(label=label):
                with tempfile.TemporaryDirectory() as tmp:
                    ver = "1.0.0+g123456789abc"
                    files = [os.path.join(tmp, n)
                             for n in sign.bake_set_basenames(ver)]
                    for path in files:
                        if path.endswith(".manifest"):
                            Path(path).write_text(text, encoding="utf-8")
                        else:
                            Path(path).write_text("artifact\n", encoding="utf-8")
                    sums = os.path.join(tmp, f"xpf-{ver}.SHA256SUMS")
                    sign.write_manifest(sums, files)
                    recorded = sign.assert_bake_set(sums, files)
                    self.assertEqual(set(recorded), set(sign.bake_set_basenames(ver)))


if __name__ == "__main__":
    unittest.main()
