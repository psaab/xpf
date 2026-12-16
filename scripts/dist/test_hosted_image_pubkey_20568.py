#!/usr/bin/env python3
"""Regression tests for hosted dist/xpf-image.pub binding (#20568)."""

from __future__ import annotations

import hashlib
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

_HERE = Path(__file__).resolve().parent
_ROOT = _HERE.parent.parent
sys.path.insert(0, str(_HERE))
sys.path.insert(0, str(_ROOT / "scripts" / "image"))
sys.path.insert(0, str(_ROOT / "scripts" / "lib"))

import publish  # noqa: E402
import sign  # noqa: E402
from load_subject import load_subject  # noqa: E402

bake = load_subject("bake_20568", _ROOT / "scripts" / "image" / "bake.py")


def _gen_keypair(directory: Path, name: str) -> tuple[Path, Path]:
    pub = directory / f"{name}.pub"
    sec = directory / f"{name}.sec"
    subprocess.run(
        ["minisign", "-G", "-W", "-p", str(pub), "-s", str(sec)],
        check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
    )
    return pub, sec


@unittest.skipUnless(shutil.which("minisign"), "minisign is required")
class HostedImagePubkeyBindingTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(prefix="xpf-20568.")
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)
        self.pub1, self.sec1 = _gen_keypair(self.root, "k1")
        self.pub2, self.sec2 = _gen_keypair(self.root, "k2")
        self.other_pub, _ = _gen_keypair(self.root, "other")

    def _seed_bake_artifacts(self, out_dir: Path, ver: str = "1.2.3"):
        out_dir.mkdir(parents=True, exist_ok=True)
        snapshot = {}
        files = []
        for name in sign.bake_set_basenames(ver):
            p = out_dir / name
            if name.endswith(".manifest"):
                p.write_text(
                    f"version: {ver}\nvalidated: true\nbase_image_pinned: true\n"
                    "guest_kernel: 6.18.0-fixture\n",
                    encoding="utf-8",
                )
            elif name.endswith(".pkgs"):
                p.write_text(
                    "# xpf appliance image inventory\n"
                    "guest_kernel: 6.18.0-fixture\npackages:\n"
                    + "".join(f"p{i}=1\n" for i in range(60)),
                    encoding="utf-8",
                )
            else:
                p.write_bytes(f"fixture bytes for {name}\n".encode("utf-8"))
            snapshot[name] = hashlib.sha256(p.read_bytes()).hexdigest()
            files.append(str(p))
        sums = out_dir / f"xpf-{ver}.SHA256SUMS"
        sign.write_manifest(str(sums), files)
        return sums, snapshot

    def test_bake_env_only_signing_never_publishes_placeholder(self):
        out_dir = self.root / "dist-env-only"
        work_dir = self.root / "work-env-only"
        work_dir.mkdir()
        sums, snapshot = self._seed_bake_artifacts(out_dir)
        # Plant a stale xpf-image.pub to verify bake removes it rather than leaving it behind.
        (out_dir / "xpf-image.pub").write_text("stale\n", encoding="utf-8")

        env = {**os.environ, "XPF_SIGN_SECKEY": str(self.sec1)}
        env.pop("XPF_SIGN_SECKEYS", None)
        env.pop("XPF_IMAGE_PUBKEY", None)
        env.pop("XPF_IMAGE_PUBKEYS", None)
        with mock.patch.dict(os.environ, env, clear=True):
            bake.sign_manifest_step_from_snapshot(
                str(out_dir), str(sums), "1.2.3", snapshot, str(work_dir))

        self.assertTrue((out_dir / "xpf-1.2.3.SHA256SUMS.minisig").is_file())
        self.assertFalse(
            (out_dir / "xpf-image.pub").exists(),
            "env-only signing must never emit placeholder or stale xpf-image.pub",
        )

    def test_bake_publishes_matching_verifying_pubkey_and_omits_mismatched(self):
        # Matching single key: dist/xpf-image.pub equals the verifying pubkey.
        out_ok = self.root / "dist-ok"
        work_ok = self.root / "work-ok"
        work_ok.mkdir()
        sums_ok, snap_ok = self._seed_bake_artifacts(out_ok)
        env_ok = {
            **os.environ,
            "XPF_SIGN_SECKEY": str(self.sec1),
            "XPF_IMAGE_PUBKEY": str(self.pub1),
        }
        env_ok.pop("XPF_SIGN_SECKEYS", None)
        env_ok.pop("XPF_IMAGE_PUBKEYS", None)
        with mock.patch.dict(os.environ, env_ok, clear=True):
            bake.sign_manifest_step_from_snapshot(
                str(out_ok), str(sums_ok), "1.2.3", snap_ok, str(work_ok))
        self.assertEqual((out_ok / "xpf-image.pub").read_bytes(), self.pub1.read_bytes())

        # Rotation (k1 canonical + k2 overlap): dist/xpf-image.pub matches canonical k1.
        out_rot = self.root / "dist-rot"
        work_rot = self.root / "work-rot"
        work_rot.mkdir()
        sums_rot, snap_rot = self._seed_bake_artifacts(out_rot)
        env_rot = {
            **os.environ,
            "XPF_SIGN_SECKEYS": f"{self.sec1}{os.pathsep}{self.sec2}",
            "XPF_IMAGE_PUBKEYS": f"{self.pub1}{os.pathsep}{self.pub2}",
        }
        env_rot.pop("XPF_SIGN_SECKEY", None)
        env_rot.pop("XPF_IMAGE_PUBKEY", None)
        with mock.patch.dict(os.environ, env_rot, clear=True):
            bake.sign_manifest_step_from_snapshot(
                str(out_rot), str(sums_rot), "1.2.3", snap_rot, str(work_rot))
        self.assertEqual((out_rot / "xpf-image.pub").read_bytes(), self.pub1.read_bytes())

        # Mismatched XPF_IMAGE_PUBKEY (does not match canonical signature): omitted.
        out_bad = self.root / "dist-bad"
        work_bad = self.root / "work-bad"
        work_bad.mkdir()
        sums_bad, snap_bad = self._seed_bake_artifacts(out_bad)
        env_bad = {
            **os.environ,
            "XPF_SIGN_SECKEY": str(self.sec1),
            "XPF_IMAGE_PUBKEY": str(self.other_pub),
        }
        env_bad.pop("XPF_SIGN_SECKEYS", None)
        env_bad.pop("XPF_IMAGE_PUBKEYS", None)
        with mock.patch.dict(os.environ, env_bad, clear=True):
            bake.sign_manifest_step_from_snapshot(
                str(out_bad), str(sums_bad), "1.2.3", snap_bad, str(work_bad))
        self.assertFalse((out_bad / "xpf-image.pub").exists())

    def test_publish_gate_images_binds_hosted_pubkey_to_verifying_set(self):
        dist = self.root / "dist-pub"
        work = self.root / "work-pub"
        work.mkdir()
        sums, snap = self._seed_bake_artifacts(dist)
        env = {
            **os.environ,
            "XPF_SIGN_SECKEY": str(self.sec1),
            "XPF_IMAGE_PUBKEY": str(self.pub1),
        }
        env.pop("XPF_SIGN_SECKEYS", None)
        env.pop("XPF_IMAGE_PUBKEYS", None)
        with mock.patch.dict(os.environ, env, clear=True):
            bake.sign_manifest_step_from_snapshot(
                str(dist), str(sums), "1.2.3", snap, str(work))
            # 1. Hosted key equals verifying key -> PASSES.
            versions, pub = publish.gate_images(str(dist), require_installer=False)
            self.assertIn("1.2.3", versions)
            self.assertEqual(pub, [str(self.pub1)])

            # 2. Hosted key replaced with placeholder -> REFUSED.
            placeholder = _HERE / "xpf-image.pub.placeholder"
            shutil.copyfile(placeholder, dist / "xpf-image.pub")
            with self.assertRaises(SystemExit) as ctx_ph:
                publish.gate_images(str(dist), require_installer=False)
            self.assertIn("xpf-image.pub", str(ctx_ph.exception))

            # 3. Hosted key replaced with an unrelated real minisign pubkey -> REFUSED.
            shutil.copyfile(self.other_pub, dist / "xpf-image.pub")
            with self.assertRaises(SystemExit) as ctx_other:
                publish.gate_images(str(dist), require_installer=False)
            self.assertIn("does not match", str(ctx_other.exception))

            # 4. Hosted key absent -> PASSES.
            (dist / "xpf-image.pub").unlink()
            versions2, _ = publish.gate_images(str(dist), require_installer=False)
            self.assertIn("1.2.3", versions2)


if __name__ == "__main__":
    unittest.main()
