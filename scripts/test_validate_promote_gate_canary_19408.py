#!/usr/bin/env python3
"""Cross-language hermetic canary binding validate.py to xpf-kernel-promote (#19408).

Before #19408, validate.py's Scenario A (`Harness.assert_ab_kernel_channel`)
grepped `journalctl -u xpf-kernel-promote -b --no-pager` for the stale literal
"no armed kernel candidate recorded", which #16809 had changed to "no kernel
candidate in trial recorded". Because test_validate_gate_reactions_10770.py
mocked `guest_sh` against the same stale literal, `make selftest` stayed green
while every real validated bake failed Scenario A and could never be signed.

This canary runs under both `scripts/ci_tooling_check.sh` and
`scripts/run-selftests.sh` (`make selftest`) with zero skips and binds both
sides across languages:

  1. Executes the real POSIX shell `scripts/image/xpf-kernel-promote` in an
     isolated temporary root (re-rooting `/var/lib/xpf/...` state paths and
     stubbing `systemctl` / `xpfd`) across all ordinary-boot shapes:
       - absent arm record + absent journal + live `xpfd.service`
         (factory boot with #17860 deferred-prune collector),
       - absent arm record + absent journal + no resolved `xpfd.service`,
       - absent arm record + terminal `PROMOTED` (`not-armed`) journal.
  2. Asserts the real shell script exits 0 and emits
     `validate._PROMOTE_ORDINARY_BOOT_LOG`.
  3. Feeds the real shell output through a stub `journalctl` into the real
     `validate.Harness.assert_ab_kernel_channel`, running `validate.py`'s
     actual `guest_sh` grep pipeline under `/bin/sh -c`, and asserts PASS.
  4. Bidirectional mutation kills (both sides must turn RED):
       - mutating the shell emitter back to the stale pre-#16809 string fails
         `assert_ab_kernel_channel` with SystemExit(1);
       - mutating `validate._PROMOTE_ORDINARY_BOOT_LOG` to the stale string
         against unmodified shell output fails `assert_ab_kernel_channel` with
         SystemExit(1).
  5. Zero-exit negative controls: running real `xpf-kernel-promote` on an
     `ARMED` journal without an arm record (loud refusal, exit 0), an `ARMING`
     journal without an arm record (#17862 loud warning, exit 0), or an empty
     journal (Condition-skipped unit) all FAIL `assert_ab_kernel_channel`.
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

_SCRIPTS_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(_SCRIPTS_DIR / "lib"))
from load_subject import load_subject  # noqa: E402

_IMAGE_DIR = _SCRIPTS_DIR / "image"
_PROMOTE_SCRIPT = _IMAGE_DIR / "xpf-kernel-promote"
validate = load_subject("validate", _IMAGE_DIR / "validate.py")

_KVER = "7.0.0-15-generic"
_EFIBOOTMGR = "\n".join((
    "BootCurrent: 0003",
    "Timeout: 0 seconds",
    "BootOrder: 0003,0004",
    "Boot0003* xpf-A\tHD(1,GPT,1234)/File(\\EFI\\xpf-A\\shimx64.efi)",
    "Boot0004* xpf-B\tHD(1,GPT,1234)/File(\\EFI\\xpf-B\\shimx64.efi)",
)) + "\n"

_ARM_RECORD = "/var/lib/xpf/kernel-promote-binary"
_KERNEL_JOURNAL = "/var/lib/xpf/kernel-upgrade.state"
_REFUSAL_RECORD = "/var/lib/xpf/kernel-promote-refusal"
_PROMOTE_PATHS = (
    "/var/lib/xpf/versions/current/xpfd",
    "/usr/local/sbin/xpfd",
    _ARM_RECORD,
    _KERNEL_JOURNAL,
    _REFUSAL_RECORD,
)


def _result(stdout="", returncode=0, stderr=""):
    return types.SimpleNamespace(
        stdout=stdout, returncode=returncode, stderr=stderr
    )


def _esp_output():
    lines = []
    for slot in validate._AB_SLOTS:
        for filename in validate._AB_SLOT_FILES:
            lines.append(f"FILE {slot} {filename} present")
        lines.append(f'SEL {slot} set xpf_slot_kernel="vmlinuz-{_KVER}"')
        lines.append(f'SEL {slot} set xpf_slot_initrd="initrd.img-{_KVER}"')
    return "\n".join(lines) + "\n"


def _hash_output():
    lines = []
    for directory in ("ubuntu",) + validate._AB_SLOTS:
        for filename in validate._AB_LOADER_FILES:
            lines.append(f"HASH {directory} {filename} {'a' * 64}")
    return "\n".join(lines) + "\n"


def _journal_body(state: str) -> str:
    return (
        "{\n"
        '  "candidate_version": "7.0.0-16-generic",\n'
        f'  "known_good_version": "{_KVER}",\n'
        '  "active_slot": "xpf-A",\n'
        '  "inactive_slot": "xpf-B",\n'
        f'  "state": "{state}",\n'
        '  "started_at": "2026-12-07T00:00:00Z",\n'
        '  "boot_id": "Boot0004",\n'
        '  "promote_binary": "/usr/local/sbin/xpfd"\n'
        "}"
    )


class PromoteGateOrdinaryBootCanaryTests(unittest.TestCase):
    def setUp(self):
        self.harness = validate.Harness(
            "unused.qcow2", "unused.tar.gz", "unused-net", False,
            verify_sig=False,
        )
        self.addCleanup(shutil.rmtree, self.harness.work, ignore_errors=True)

    def _run_promote_script(
        self,
        tmp_dir: Path,
        *,
        live_xpfd: bool = True,
        journal_state: str | None = None,
        script_mutator=None,
    ):
        """Run scripts/image/xpf-kernel-promote in an isolated fake root."""
        fake_root = tmp_dir / "root"
        stub_bin = tmp_dir / "bin"
        stub_bin.mkdir(parents=True, exist_ok=True)
        xpfd_marker = tmp_dir / "xpfd.ran"

        stub_xpfd = tmp_dir / "live-xpfd"
        stub_xpfd.write_text(
            "#!/bin/sh\n"
            'printf "%s\\n" "$*" >> "$STUB_XPFD_MARKER"\n'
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
            '    *ExecStart*)\n'
            '      if [ -n "${STUB_XPFD-}" ]; then\n'
            '        printf \'{ path=%s ; argv[]=%s }\\n\' "$STUB_XPFD" "$STUB_XPFD"\n'
            '      else\n'
            '        echo ""\n'
            '      fi\n'
            '      ;;\n'
            '    *LoadState*) printf "%s\\n" "${STUB_LOADSTATE-not-found}" ;;\n'
            "  esac\n"
            "  exit 0\n"
            "fi\n"
            "exit 0\n",
            encoding="utf-8",
        )
        stub_systemctl.chmod(0o755)

        if journal_state is not None:
            jpath = Path(str(fake_root) + _KERNEL_JOURNAL)
            jpath.parent.mkdir(parents=True, exist_ok=True)
            jpath.write_text(_journal_body(journal_state), encoding="utf-8")

        text = _PROMOTE_SCRIPT.read_text(encoding="utf-8")
        if script_mutator is not None:
            text = script_mutator(text)
        for path in _PROMOTE_PATHS:
            text = text.replace(path, str(fake_root) + path)

        script_copy = tmp_dir / "xpf-kernel-promote"
        script_copy.write_text(text, encoding="utf-8")
        script_copy.chmod(0o755)

        env = dict(os.environ)
        env["PATH"] = f"{stub_bin}{os.pathsep}{env.get('PATH', '/usr/bin:/bin')}"
        env["STUB_XPFD_MARKER"] = str(xpfd_marker)
        if live_xpfd:
            env["STUB_XPFD"] = str(stub_xpfd)
            env["STUB_LOADSTATE"] = "loaded"
        else:
            env.pop("STUB_XPFD", None)
            env["STUB_LOADSTATE"] = "not-found"

        res = subprocess.run(
            ["/bin/sh", str(script_copy)],
            env=env,
            capture_output=True,
            text=True,
            timeout=30,
        )
        return res, xpfd_marker

    def _run_validate_with_journal(self, tmp_dir: Path, journal_text: str):
        """Drive validate.Harness.assert_ab_kernel_channel with real grep."""
        jbin = tmp_dir / "jbin"
        jbin.mkdir(parents=True, exist_ok=True)
        journal_file = tmp_dir / "promote.journal"
        journal_file.write_text(journal_text, encoding="utf-8")
        seen_args_file = tmp_dir / "journalctl.args"

        stub_journalctl = jbin / "journalctl"
        stub_journalctl.write_text(
            "#!/bin/sh\n"
            'printf "%s\\n" "$*" > "$STUB_JOURNAL_ARGS"\n'
            'if [ "$*" != "-u xpf-kernel-promote -b --no-pager" ]; then\n'
            '  echo "unexpected journalctl args: $*" >&2\n'
            "  exit 99\n"
            "fi\n"
            'cat "$STUB_JOURNAL_FILE"\n',
            encoding="utf-8",
        )
        stub_journalctl.chmod(0o755)

        status = {
            "xpf-uefi-slots.service": {
                "ExecMainStatus": "0",
                "ActiveState": "active",
                "Result": "success",
            },
            "xpf-kernel-promote.service": {
                "ExecMainStatus": "0",
                "ActiveState": "active",
                "Result": "success",
            },
        }

        def show_unit(_inst, unit, prop):
            return status[unit][prop]

        def guest(_inst, *cmd, **_kwargs):
            if cmd[:2] == ("uname", "-r"):
                return _result(_KVER)
            if cmd[:2] == ("sh", "-c") and cmd[2] == validate._AB_SLOT_ESP_PROBE:
                return _result(_esp_output())
            if cmd[:2] == ("sh", "-c") and cmd[2] == validate._AB_SLOT_HASH_PROBE:
                return _result(_hash_output())
            if cmd[0] == "efibootmgr":
                return _result(_EFIBOOTMGR)
            if cmd[0] == "journalctl":
                return _result(journal_text)
            raise AssertionError(f"unexpected guest command: {cmd!r}")

        def guest_sh(_inst, command):
            env = dict(os.environ)
            env["PATH"] = f"{jbin}{os.pathsep}{env.get('PATH', '/usr/bin:/bin')}"
            env["STUB_JOURNAL_FILE"] = str(journal_file)
            env["STUB_JOURNAL_ARGS"] = str(seen_args_file)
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

        stdout = io.StringIO()
        stderr = io.StringIO()
        with mock.patch.object(self.harness, "_wait"), \
                mock.patch.object(self.harness, "_show_unit", side_effect=show_unit), \
                mock.patch.object(self.harness, "guest", side_effect=guest), \
                mock.patch.object(self.harness, "guest_sh", side_effect=guest_sh), \
                contextlib.redirect_stdout(stdout), \
                contextlib.redirect_stderr(stderr):
            try:
                self.harness.assert_ab_kernel_channel("guest")
                return 0, stdout.getvalue(), stderr.getvalue(), seen_args_file
            except SystemExit as exc:
                return exc.code, stdout.getvalue(), stderr.getvalue(), seen_args_file

    def test_ordinary_boot_absent_journal_with_live_xpfd_passes_validate_gate(self):
        with tempfile.TemporaryDirectory(prefix="xpf-canary-19408-") as td:
            tmp_dir = Path(td)
            res, xpfd_marker = self._run_promote_script(tmp_dir, live_xpfd=True)
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertEqual(
                xpfd_marker.read_text(encoding="utf-8").strip(),
                "upgrade kernel promote",
            )
            self.assertIn(validate._PROMOTE_ORDINARY_BOOT_LOG, res.stderr)

            rc, out, err, seen_args = self._run_validate_with_journal(
                tmp_dir, res.stdout + res.stderr
            )
            self.assertEqual(rc, 0, err)
            self.assertEqual(
                seen_args.read_text(encoding="utf-8").strip(),
                "-u xpf-kernel-promote -b --no-pager",
            )
            self.assertIn("promotion gate ran clean on this ordinary boot", out)

    def test_ordinary_boot_absent_journal_without_live_xpfd_passes_validate_gate(self):
        with tempfile.TemporaryDirectory(prefix="xpf-canary-19408-") as td:
            tmp_dir = Path(td)
            res, xpfd_marker = self._run_promote_script(tmp_dir, live_xpfd=False)
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertFalse(xpfd_marker.exists())
            self.assertIn(validate._PROMOTE_ORDINARY_BOOT_LOG, res.stderr)

            rc, out, err, _ = self._run_validate_with_journal(
                tmp_dir, res.stdout + res.stderr
            )
            self.assertEqual(rc, 0, err)
            self.assertIn("promotion gate ran clean on this ordinary boot", out)

    def test_ordinary_boot_not_armed_journal_passes_validate_gate(self):
        with tempfile.TemporaryDirectory(prefix="xpf-canary-19408-") as td:
            tmp_dir = Path(td)
            res, xpfd_marker = self._run_promote_script(
                tmp_dir, live_xpfd=True, journal_state="PROMOTED"
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertFalse(xpfd_marker.exists())
            self.assertIn(validate._PROMOTE_ORDINARY_BOOT_LOG, res.stderr)

            rc, out, err, _ = self._run_validate_with_journal(
                tmp_dir, res.stdout + res.stderr
            )
            self.assertEqual(rc, 0, err)
            self.assertIn("promotion gate ran clean on this ordinary boot", out)

    def test_emitter_drift_mutation_turns_canary_red(self):
        """Mutating the shell emitter's log line must fail assert_ab_kernel_channel."""
        def drift_emitter(src: str) -> str:
            needle = validate._PROMOTE_ORDINARY_BOOT_LOG
            self.assertIn(needle, src)
            return src.replace(needle, "no armed kernel candidate recorded", 1)

        with tempfile.TemporaryDirectory(prefix="xpf-canary-19408-") as td:
            tmp_dir = Path(td)
            res, _ = self._run_promote_script(
                tmp_dir, live_xpfd=True, script_mutator=drift_emitter
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertNotIn(validate._PROMOTE_ORDINARY_BOOT_LOG, res.stderr)

            rc, _out, err, _ = self._run_validate_with_journal(
                tmp_dir, res.stdout + res.stderr
            )
            self.assertEqual(rc, 1)
            self.assertIn("ordinary-boot path", err)
            self.assertIn(validate._PROMOTE_ORDINARY_BOOT_LOG, err)

    def test_validator_literal_drift_mutation_turns_canary_red(self):
        """Mutating validate.py's literal against real emitter output must fail."""
        with tempfile.TemporaryDirectory(prefix="xpf-canary-19408-") as td:
            tmp_dir = Path(td)
            res, _ = self._run_promote_script(tmp_dir, live_xpfd=True)
            self.assertEqual(res.returncode, 0, res.stderr)

            stale = "no armed kernel candidate recorded"
            with mock.patch.object(validate, "_PROMOTE_ORDINARY_BOOT_LOG", stale):
                rc, _out, err, _ = self._run_validate_with_journal(
                    tmp_dir, res.stdout + res.stderr
                )
            self.assertEqual(rc, 1)
            self.assertIn("ordinary-boot path", err)
            self.assertIn(stale, err)

    def test_armed_without_record_refusal_fails_ordinary_boot_gate(self):
        """A zero-exit refusal (ARMED journal, absent record) must not pass."""
        with tempfile.TemporaryDirectory(prefix="xpf-canary-19408-") as td:
            tmp_dir = Path(td)
            res, _ = self._run_promote_script(
                tmp_dir, live_xpfd=True, journal_state="ARMED"
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertIn("REFUSING to promote", res.stderr)

            rc, _out, err, _ = self._run_validate_with_journal(
                tmp_dir, res.stdout + res.stderr
            )
            self.assertEqual(rc, 1)
            self.assertIn("ordinary-boot path", err)

    def test_unrecorded_arming_warning_fails_ordinary_boot_gate(self):
        """A zero-exit #17862 ARMING-without-record warning must not pass."""
        with tempfile.TemporaryDirectory(prefix="xpf-canary-19408-") as td:
            tmp_dir = Path(td)
            res, _ = self._run_promote_script(
                tmp_dir, live_xpfd=True, journal_state="ARMING"
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertIn("WARNING: the promotion gate did NOT run", res.stderr)

            rc, _out, err, _ = self._run_validate_with_journal(
                tmp_dir, res.stdout + res.stderr
            )
            self.assertEqual(rc, 1)
            self.assertIn("ordinary-boot path", err)

    def test_empty_journal_skipped_unit_fails_ordinary_boot_gate(self):
        """A Condition-skipped unit with empty journal must not pass."""
        with tempfile.TemporaryDirectory(prefix="xpf-canary-19408-") as td:
            rc, _out, err, _ = self._run_validate_with_journal(Path(td), "")
            self.assertEqual(rc, 1)
            self.assertIn("ordinary-boot path", err)


if __name__ == "__main__":
    unittest.main()
