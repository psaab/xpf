#!/usr/bin/env python3
"""Decoupled ssh host-key regeneration after an interrupted zeroize (#16445).

On base, the only xpf regenerator was regen_ssh_host_keys() inside
xpf-day0-config, gated by the unit's
ConditionPathExists=!/etc/xpf/.day0-config-applied. A zeroize writes its
pending marker at that exact path BEFORE the seal leg erases
/etc/ssh/ssh_host_* and rotates the machine-id, so any later leg failure
or power loss leaves: marker present, host keys absent, machine-id real.
Next boot the day-0 unit is condition-skipped, Ubuntu's sshd-keygen
(ConditionFirstBoot=yes) is defeated by the real machine-id, and
sshd -t fails -- console-only.

This test exercises the REAL production artifacts, not a re-implementation:

  * It evaluates the REAL units' ConditionPathExists lines with
    systemd-analyze condition against a fixture root holding the
    failed-reset state (pending marker present, no host keys): the
    day-0 loader's condition must FAIL (twin: loader still skipped)
    while the regenerator's condition must SUCCEED.
  * It then runs the regenerator unit's REAL ExecStart (ssh-keygen -A,
    retargeted at the fixture root via its documented -f prefix) in
    that same state and asserts host keys materialize and sshd -t
    passes with them -- the boot outcome the issue requires.
  * With a host key already present, the regenerator's condition must
    FAIL, so existing keys are never rotated by this unit.

RED on revert: delete xpf-ssh-hostkeys.service, re-gate it on the day-0
stamp/first-boot, or move regeneration back into the day-0 script, and
the failed-reset arm reds (no condition succeeds / no keys appear).
"""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

_HERE = Path(__file__).resolve().parent
_DAY0_UNIT = _HERE / "xpf-day0-config.service"
_REGEN_UNIT = _HERE / "xpf-ssh-hostkeys.service"

_HAS_SYSTEMD_ANALYZE = shutil.which("systemd-analyze") is not None
_HAS_SSH = (shutil.which("ssh-keygen") is not None
            and (Path("/usr/sbin/sshd").is_file()
                 or shutil.which("sshd") is not None))


def _directives(unit: Path, key: str) -> list[str]:
    out = []
    for line in unit.read_text().splitlines():
        line = line.strip()
        if line.startswith(key + "="):
            out.append(line[len(key) + 1:])
    if not out:
        raise AssertionError(f"{unit.name}: no {key}= directive")
    return out


def _directive(unit: Path, key: str) -> str:
    return _directives(unit, key)[0]


def _condition_holds(unit: Path, root: Path) -> bool:
    """Evaluate all ConditionPathExists lines against a fixture root.

    Each production condition is an absolute path with optional `|`
    (triggering/OR) and `!` (negation) prefixes; retarget only its
    leading '/' onto the fixture root, preserving prefixes and the exact
    production path underneath (#16445, #20486).
    """
    exprs = []
    for cond in _directives(unit, "ConditionPathExists"):
        prefix = ""
        rest = cond
        if rest.startswith("|"):
            prefix += "|"
            rest = rest[1:]
        if rest.startswith("!"):
            prefix += "!"
            rest = rest[1:]
        assert rest.startswith("/"), cond
        exprs.append(f"ConditionPathExists={prefix}{root}{rest}")
    res = subprocess.run(
        ["systemd-analyze", "condition", *exprs],
        capture_output=True, text=True)
    # systemd-analyze condition: rc 0 iff all conditions succeed.
    return res.returncode == 0


@unittest.skipUnless(_HAS_SYSTEMD_ANALYZE and _HAS_SSH,
                     "systemd-analyze, ssh-keygen and sshd are required")
class TestSSHHostkeysRegen16445(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)
        # Failed-reset state: pending marker at the day-0 stamp path,
        # host keys erased, machine-id freshly rotated (real value).
        xpf = self.root / "etc" / "xpf"
        xpf.mkdir(parents=True)
        (xpf / ".day0-config-applied").write_text(
            "#xpf-zeroize-pending v=1\n")
        (self.root / "etc" / "machine-id").write_text(
            "9b7fad82" + "0" * 24 + "\n")
        self.ssh_dir = self.root / "etc" / "ssh"
        self.ssh_dir.mkdir(parents=True)

    def test_failed_reset_regenerates_and_sshd_validates(self):
        # Twin: with the pending marker present the day-0 loader is
        # still skipped -- its condition must FAIL.
        self.assertFalse(
            _condition_holds(_DAY0_UNIT, self.root),
            "day-0 loader must stay skipped under the pending marker")
        # The regenerator's gate is key absence: it must SUCCEED in
        # exactly the state above.
        self.assertTrue(
            _condition_holds(_REGEN_UNIT, self.root),
            "regen unit must run when host keys are absent, marker or not")

        # Explicit fixture sshd_config pointing solely at the fixture's
        # host-key paths (never host /etc/ssh via -f /dev/null, #20486).
        sshd = shutil.which("sshd") or "/usr/sbin/sshd"
        fixture_cfg = self.root / "sshd_config"
        fixture_cfg.write_text(
            f"HostKey {self.ssh_dir}/ssh_host_rsa_key\n"
            f"HostKey {self.ssh_dir}/ssh_host_ecdsa_key\n"
            f"HostKey {self.ssh_dir}/ssh_host_ed25519_key\n"
        )
        # Negative control BEFORE regeneration: with all fixture host keys
        # absent, sshd -t must fail specifically because no host keys exist.
        bad = subprocess.run(
            [sshd, "-t", "-f", str(fixture_cfg)],
            capture_output=True, text=True)
        self.assertNotEqual(bad.returncode, 0,
                            "sshd -t unexpectedly passed with no fixture host keys")
        self.assertIn("no hostkeys available", bad.stderr.lower(), bad.stderr)

        # Run the unit's real ExecStart, retargeted at the fixture via
        # ssh-keygen -A's documented -f prefix (same generation logic,
        # fixture paths only).
        exec_start = _directive(_REGEN_UNIT, "ExecStart")
        self.assertEqual(exec_start, "/usr/bin/ssh-keygen -A")
        subprocess.run(
            ["ssh-keygen", "-A", "-f", str(self.root)],
            check=True, capture_output=True, text=True)
        for name in ("ssh_host_rsa_key", "ssh_host_ecdsa_key", "ssh_host_ed25519_key"):
            self.assertTrue((self.ssh_dir / name).is_file(),
                            f"ssh-keygen -A did not create {name}")

        # Positive check AFTER regeneration: sshd -t with the fixture config passes.
        ok = subprocess.run(
            [sshd, "-t", "-f", str(fixture_cfg)],
            capture_output=True, text=True)
        self.assertEqual(ok.returncode, 0, ok.stderr)

    def test_partial_key_set_triggers_completion_without_rotating_survivors(self):
        """Regression for #20486: any partial key set triggers completion without rotation."""
        all_keys = (
            ("rsa", "ssh_host_rsa_key"),
            ("ecdsa", "ssh_host_ecdsa_key"),
            ("ed25519", "ssh_host_ed25519_key"),
        )
        # Every non-empty proper subset (1 or 2 keys surviving an interrupted
        # zeroize, including ed25519-only with ecdsa/rsa already erased).
        subsets = [
            ("ed25519",),
            ("rsa",),
            ("ecdsa",),
            ("ed25519", "rsa"),
            ("ed25519", "ecdsa"),
            ("rsa", "ecdsa"),
        ]
        for present in subsets:
            with self.subTest(present=present):
                with tempfile.TemporaryDirectory(prefix="xpf-ssh-20486.") as td:
                    root = Path(td)
                    ssh_dir = root / "etc" / "ssh"
                    ssh_dir.mkdir(parents=True)
                    before = {}
                    for ktype, fname in all_keys:
                        if ktype not in present:
                            continue
                        kpath = ssh_dir / fname
                        subprocess.run(
                            ["ssh-keygen", "-q", "-t", ktype, "-N", "", "-f", str(kpath)],
                            check=True, capture_output=True, text=True)
                        before[fname] = kpath.read_bytes()

                    # Partial set: condition MUST succeed so ssh-keygen -A completes it.
                    self.assertTrue(
                        _condition_holds(_REGEN_UNIT, root),
                        f"regen unit skipped on partial key set {present}",
                    )
                    subprocess.run(
                        ["ssh-keygen", "-A", "-f", str(root)],
                        check=True, capture_output=True, text=True)
                    for _ktype, fname in all_keys:
                        self.assertTrue((ssh_dir / fname).is_file(),
                                        f"missing {fname} after completion")
                    for fname, orig_bytes in before.items():
                        self.assertEqual(
                            (ssh_dir / fname).read_bytes(), orig_bytes,
                            f"surviving {fname} was rotated during completion",
                        )
                    # Once all standard keys exist, condition MUST fail (skip).
                    self.assertFalse(
                        _condition_holds(_REGEN_UNIT, root),
                        "regen unit should skip once full key set exists",
                    )

    def test_complete_key_set_skips_regeneration(self):
        before = {}
        for ktype, fname in (
            ("rsa", "ssh_host_rsa_key"),
            ("ecdsa", "ssh_host_ecdsa_key"),
            ("ed25519", "ssh_host_ed25519_key"),
        ):
            key = self.ssh_dir / fname
            subprocess.run(
                ["ssh-keygen", "-q", "-t", ktype, "-N", "", "-f", str(key)],
                check=True, capture_output=True, text=True)
            before[fname] = key.read_bytes()
        self.assertFalse(
            _condition_holds(_REGEN_UNIT, self.root),
            "regen unit must be skipped when all standard host keys exist")
        for fname, orig_bytes in before.items():
            self.assertEqual((self.ssh_dir / fname).read_bytes(), orig_bytes)


if __name__ == "__main__":
    unittest.main()
