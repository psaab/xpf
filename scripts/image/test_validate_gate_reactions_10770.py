#!/usr/bin/env python3
"""Behavioral Tier-1 gate reactions for cohort #10770 / #10772.

Each negative reading enters the real Harness assertion method and must raise
SystemExit through validate.fail; pure-verdict tests and call-site scans cannot
prove that reaction. The paired passing readings prove each fixture is otherwise
usable, so an unrelated earlier failure cannot satisfy a negative cell.
"""

from __future__ import annotations

import contextlib
import io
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
_PROMOTE_SCRIPT = _HERE / "xpf-kernel-promote"
validate = load_subject("validate", _HERE / "validate.py")

_PROMOTE_PATHS = (
    "/var/lib/xpf/versions/current/xpfd",
    "/usr/local/sbin/xpfd",
    "/var/lib/xpf/kernel-promote-binary",
    "/var/lib/xpf/kernel-upgrade.state",
    "/var/lib/xpf/kernel-promote-refusal",
)

_KVER = "7.0.0-15-generic"
_EFIBOOTMGR = "\n".join((
    "BootCurrent: 0003",
    "Timeout: 0 seconds",
    "BootOrder: 0003,0004",
    "Boot0003* xpf-A\tHD(1,GPT,1234)/File(\\EFI\\xpf-A\\shimx64.efi)",
    "Boot0004* xpf-B\tHD(1,GPT,1234)/File(\\EFI\\xpf-B\\shimx64.efi)",
)) + "\n"


def _result(stdout="", returncode=0, stderr=""):
    return types.SimpleNamespace(stdout=stdout, returncode=returncode,
                                 stderr=stderr)


def _esp_output(missing_b_shim=False):
    lines = []
    for slot in validate._AB_SLOTS:
        for filename in validate._AB_SLOT_FILES:
            missing = (missing_b_shim and slot == "xpf-B" and
                       filename == "shimx64.efi")
            state = "MISSING" if missing else "present"
            lines.append(f"FILE {slot} {filename} {state}")
        lines.append(f'SEL {slot} set xpf_slot_kernel="vmlinuz-{_KVER}"')
        lines.append(f'SEL {slot} set xpf_slot_initrd="initrd.img-{_KVER}"')
    return "\n".join(lines) + "\n"

def _hash_output():
    lines = []
    for d in ("ubuntu",) + validate._AB_SLOTS:
        for filename in validate._AB_LOADER_FILES:
            lines.append(f"HASH {d} {filename} {'a' * 64}")
    return "\n".join(lines) + "\n"


def _run_real_promote_ordinary_boot(tmp_dir: Path) -> str:
    """Run the real xpf-kernel-promote on an absent-journal ordinary boot.

    State paths are re-rooted into tmp_dir so the test is hermetic and never
    reads or mutates /var/lib/xpf. Returns the real journal output (stdout +
    stderr) that journald records for xpf-kernel-promote.service (#19408).
    """
    fake_root = tmp_dir / "root"
    stub_bin = tmp_dir / "bin"
    stub_bin.mkdir(parents=True, exist_ok=True)

    stub_xpfd = tmp_dir / "live-xpfd"
    stub_xpfd.write_text(
        "#!/bin/sh\n"
        'echo "no armed kernel candidate; nothing to promote"\n'
        "exit 0\n",
        encoding="utf-8",
    )
    stub_xpfd.chmod(0o755)

    stub_systemctl = stub_bin / "systemctl"
    stub_systemctl.write_text(
        "#!/bin/sh\n"
        'if [ "$1" = "show" ]; then\n'
        '  case "$*" in\n'
        '    *MainPID*) echo 0 ;;\n'
        '    *ControlGroup*) echo "" ;;\n'
        '    *ExecStart*) printf \'{ path=%s ; argv[]=%s }\\n\' "$STUB_XPFD" "$STUB_XPFD" ;;\n'
        '    *LoadState*) echo loaded ;;\n'
        "  esac\n"
        "  exit 0\n"
        "fi\n"
        "exit 0\n",
        encoding="utf-8",
    )
    stub_systemctl.chmod(0o755)

    text = _PROMOTE_SCRIPT.read_text(encoding="utf-8")
    for p in _PROMOTE_PATHS:
        text = text.replace(p, str(fake_root) + p)
    script_copy = tmp_dir / "xpf-kernel-promote"
    script_copy.write_text(text, encoding="utf-8")
    script_copy.chmod(0o755)

    env = dict(os.environ)
    env["PATH"] = f"{stub_bin}{os.pathsep}{env.get('PATH', '/usr/bin:/bin')}"
    env["STUB_XPFD"] = str(stub_xpfd)
    res = subprocess.run(
        ["/bin/sh", str(script_copy)],
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
    )
    if res.returncode != 0:
        raise AssertionError(
            f"xpf-kernel-promote ordinary boot exited {res.returncode}: {res.stderr}"
        )
    return res.stdout + res.stderr


def _run_guest_journal_grep(tmp_dir: Path, command: str, journal_text: str) -> bool:
    """Execute validate.py's real guest_sh grep command against stub journalctl."""
    jbin = tmp_dir / "jbin"
    jbin.mkdir(parents=True, exist_ok=True)
    journal_file = tmp_dir / "promote.journal"
    journal_file.write_text(journal_text, encoding="utf-8")
    stub_journalctl = jbin / "journalctl"
    stub_journalctl.write_text(
        "#!/bin/sh\n"
        'if [ "$*" != "-u xpf-kernel-promote -b --no-pager" ]; then\n'
        '  echo "unexpected journalctl args: $*" >&2\n'
        "  exit 99\n"
        "fi\n"
        'cat "$STUB_JOURNAL_FILE"\n',
        encoding="utf-8",
    )
    stub_journalctl.chmod(0o755)

    env = dict(os.environ)
    env["PATH"] = f"{jbin}{os.pathsep}{env.get('PATH', '/usr/bin:/bin')}"
    env["STUB_JOURNAL_FILE"] = str(journal_file)
    res = subprocess.run(
        ["/bin/sh", "-c", command],
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
    )
    if res.returncode == 99:
        raise AssertionError(res.stderr.strip())
    return res.returncode == 0


class GateReactionTests(unittest.TestCase):
    def setUp(self):
        self.harness = validate.Harness("unused.qcow2", "unused.tar.gz",
                                        "unused-net", False, verify_sig=False)
        self.addCleanup(shutil.rmtree, self.harness.work, ignore_errors=True)

    def _expect_gate_failure(self, call):
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            with self.assertRaises(SystemExit) as raised:
                call()
        self.assertEqual(raised.exception.code, 1)
        return stderr.getvalue()

    def _exercise_ab(self, branch):
        status = {
            "xpf-uefi-slots.service": {
                "ExecMainStatus": "1" if branch == "registration-oneshot" else "0",
                "ActiveState": "failed" if branch == "registration-oneshot" else "active",
                "Result": "exit-code" if branch == "registration-oneshot" else "success",
            },
            "xpf-kernel-promote.service": {
                "ExecMainStatus": "1" if branch == "promotion-oneshot" else "0",
                "ActiveState": "failed" if branch == "promotion-oneshot" else "active",
                "Result": "exit-code" if branch == "promotion-oneshot" else "success",
            },
        }

        def show_unit(_inst, unit, prop):
            return status[unit][prop]

        def guest(_inst, *cmd, **_kwargs):
            if cmd[:2] == ("uname", "-r"):
                return _result(_KVER)
            if cmd[:2] == ("sh", "-c") and cmd[2] == validate._AB_SLOT_ESP_PROBE:
                return _result(_esp_output(
                    missing_b_shim=branch == "esp-staging"))
            if cmd[:2] == ("sh", "-c") and cmd[2] == validate._AB_SLOT_HASH_PROBE:
                return _result(_hash_output())
            if cmd[0] == "efibootmgr":
                if branch == "efibootmgr-command":
                    # The command fails, but the captured text is valid: if the
                    # command-failure reaction is neutered, no later gate masks it.
                    return _result(_EFIBOOTMGR, 1, "temporary error")
                if branch == "slot-registration":
                    return _result(_EFIBOOTMGR.replace(
                        "Boot0004* xpf-B\tHD(1,GPT,1234)/File(\\EFI\\xpf-B\\shimx64.efi)\n", ""))
                return _result(_EFIBOOTMGR)
            if cmd[0] == "journalctl":
                return _result("captured unit journal\n")
            raise AssertionError(f"unexpected guest command: {cmd!r}")

        with tempfile.TemporaryDirectory(prefix="xpf-ab-react-") as td:
            tmp_dir = Path(td)
            promote_journal = (
                "" if branch == "ordinary-boot-log"
                else _run_real_promote_ordinary_boot(tmp_dir)
            )

            def guest_sh(_inst, command):
                return _run_guest_journal_grep(tmp_dir, command, promote_journal)

            output = io.StringIO()
            with mock.patch.object(self.harness, "_wait"), \
                    mock.patch.object(self.harness, "_show_unit", side_effect=show_unit), \
                    mock.patch.object(self.harness, "guest", side_effect=guest), \
                    mock.patch.object(self.harness, "guest_sh", side_effect=guest_sh), \
                    contextlib.redirect_stdout(output):
                self.harness.assert_ab_kernel_channel("guest")
            return output.getvalue()

    def test_image_seal_bad_identity_fails_and_sealed_inventory_passes(self):
        def run_seal(bad):
            def fake_run(argv, **_kwargs):
                if argv[0] == "virt-ls":
                    names = "ssh_host_ed25519_key\n" if bad and argv[-1] == "/etc/ssh" else ""
                    return _result(names)
                if argv[0] == "virt-cat":
                    return _result("")
                raise AssertionError(f"unexpected command: {argv!r}")

            output = io.StringIO()
            with mock.patch.object(self.harness, "freeze_artifacts"), \
                    mock.patch.object(validate.shutil, "which", return_value="/usr/bin/tool"), \
                    mock.patch.object(self.harness, "_run", side_effect=fake_run), \
                    contextlib.redirect_stdout(output):
                self.harness.assert_image_sealed()
            return output.getvalue()

        failure = self._expect_gate_failure(lambda: run_seal(True))
        self.assertIn("image is NOT sealed", failure)
        self.assertIn("image seal verified", run_seal(False))

    def test_day0_permission_failure_fails_and_root_mode_600_passes(self):
        def run_assertion(stat):
            output = io.StringIO()
            with mock.patch.object(self.harness, "guest", return_value=_result(stat)), \
                    contextlib.redirect_stdout(output):
                self.harness.assert_day0_conf_perms("guest")
            return output.getvalue()

        failure = self._expect_gate_failure(
            lambda: run_assertion("644 root:root regular file"))
        self.assertIn("day-0 config permission assertion FAILED", failure)
        self.assertIn("mode 600", run_assertion("600 root:root regular file"))

    def test_secure_boot_off_fails_and_enabled_passes(self):
        def run_assertion(efivar):
            def guest(_inst, *cmd, **_kwargs):
                script = cmd[2]
                if script.startswith("od "):
                    return _result(efivar)
                if script.startswith("command -v mokutil"):
                    return _result("")
                if script.startswith("cat /sys/kernel/security/lockdown"):
                    return _result("")
                raise AssertionError(f"unexpected guest probe: {script!r}")

            output = io.StringIO()
            with mock.patch.object(self.harness, "guest", side_effect=guest), \
                    contextlib.redirect_stdout(output):
                self.harness.assert_secure_boot("guest")
            return output.getvalue()

        failure = self._expect_gate_failure(lambda: run_assertion("0"))
        self.assertIn("Secure Boot assertion FAILED", failure)
        self.assertIn("ENABLED", run_assertion("1"))

    def test_unheld_kernel_fails_and_all_packages_held_passes(self):
        packages = "linux-image-7.0.0-15-generic\nlinux-modules-7.0.0-15-generic\n"

        def run_assertion(held):
            # Route by the probe command; the first query enumerates packages,
            # and the second query returns apt-mark's hold list.
            def guest(_inst, *cmd, **_kwargs):
                output = (packages if cmd[2] == validate._INSTALLED_KERNEL_PKGS_PROBE
                          else held)
                return _result(output)

            output = io.StringIO()
            with mock.patch.object(self.harness, "guest", side_effect=guest), \
                    contextlib.redirect_stdout(output):
                self.harness.assert_kernel_hold("guest")
            return output.getvalue()

        failure = self._expect_gate_failure(
            lambda: run_assertion("linux-image-7.0.0-15-generic\n"))
        self.assertIn("kernel hold assertion FAILED", failure)
        self.assertIn("all 2 installed kernel packages held",
                      run_assertion(packages))

    def test_each_ab_channel_failure_reaction_exits_and_all_good_passes(self):
        expected = {
            "registration-oneshot": "A/B slot registration:",
            "esp-staging": "A/B slot ESP staging FAILED",
            "efibootmgr-command": "efibootmgr failed in the guest",
            "slot-registration": "A/B slot registration FAILED in-guest",
            "promotion-oneshot": "promotion gate:",
            "ordinary-boot-log": "ordinary-boot path",
        }
        for branch, message in expected.items():
            with self.subTest(branch=branch):
                failure = self._expect_gate_failure(lambda b=branch: self._exercise_ab(b))
                self.assertIn(message, failure)
        output = self._exercise_ab("all-good")
        self.assertIn("promotion gate ran clean on this ordinary boot", output)


if __name__ == "__main__":
    unittest.main()
