#!/usr/bin/env python3
"""Regression tests for root:root ownership of --copy-in boot files (#20394)."""

from __future__ import annotations

import os
import shlex
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "lib"))
from load_subject import load_subject  # noqa: E402

bake = load_subject("bake", Path(__file__).with_name("bake.py"))


class BakeCopyInOwnershipTests(unittest.TestCase):
    def test_every_persistent_copy_in_is_chowned_to_root_after_last_copy_in(self):
        calls = []
        with patch.object(bake, "run", side_effect=lambda argv: calls.append(argv)):
            bake.virt_customize("appliance.qcow2", "xpf.deb")

        self.assertEqual(len(calls), 1)
        argv = calls[0]
        copied = bake.copy_in_guest_paths(argv)
        self.assertGreaterEqual(len(copied), 15)
        for must_have in (
            "/etc/grub.d/09_xpf",
            "/usr/local/sbin/xpf-boot-fence",
            "/usr/local/sbin/xpf-uefi-slots",
            "/usr/local/sbin/xpf-kernel-promote",
            "/usr/local/sbin/xpf-grow-root",
            "/usr/lib/systemd/incus-agent-setup",
            "/usr/lib/systemd/system/xpf-ssh-hostkeys.service",
            "/usr/lib/systemd/system/xpf-uefi-slots.service",
            "/usr/lib/systemd/system/xpf-kernel-promote.service",
            "/usr/lib/systemd/system/xpf-grow-root.service",
            "/usr/lib/udev/rules.d/99-incus-agent.rules",
        ):
            self.assertIn(must_have, copied)

        # Normalization command must run AFTER the final --copy-in so no later
        # copy-in can overwrite a normalized file with host UID:GID.
        last_copy_idx = max(i for i, tok in enumerate(argv) if tok == "--copy-in")
        post_run_cmds = [
            argv[i + 1]
            for i in range(last_copy_idx + 1, len(argv) - 1)
            if argv[i] == "--run-command"
        ]
        norm_cmds = [c for c in post_run_cmds if "chown 0:0 " in c]
        self.assertEqual(len(norm_cmds), 1, f"expected 1 chown 0:0 cmd, got {norm_cmds}")
        norm_cmd = norm_cmds[0]
        for path in copied:
            self.assertIn(shlex.quote(path), norm_cmd)
        self.assertIn("chmod go-w ", norm_cmd)
        self.assertIn('stat -c "%u:%g"', norm_cmd)
        self.assertIn('[ "$owner" = "0:0" ]', norm_cmd)

    def test_ownership_assertion_script_fails_on_non_root_and_passes_on_root(self):
        with tempfile.TemporaryDirectory(prefix="xpf-20394.") as td:
            root = Path(td)
            bin_dir = root / "bin"
            bin_dir.mkdir()
            target = root / "xpf-kernel-promote"
            target.write_text("#!/bin/sh\n", encoding="utf-8")
            target.chmod(0o755)

            # Stub chown (no-op as unprivileged test runner) and stat to verify
            # both the pass (0:0, 755) and fail (1000:1000 or 775) paths of the
            # exact shell command emitted by normalize_copy_in_ownership_cmd.
            (bin_dir / "chown").write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            (bin_dir / "chown").chmod(0o755)
            stat_stub = bin_dir / "stat"
            stat_stub.write_text(
                "#!/bin/sh\n"
                'if [ "$2" = "%u:%g" ]; then echo "${MOCK_OWNER}"; exit 0; fi\n'
                'if [ "$2" = "%a" ]; then echo "${MOCK_MODE}"; exit 0; fi\n'
                "exit 1\n",
                encoding="utf-8",
            )
            stat_stub.chmod(0o755)

            cmd = bake.normalize_copy_in_ownership_cmd([str(target)])
            base_env = {**os.environ, "PATH": f"{bin_dir}:{os.environ.get('PATH', '')}"}

            ok = subprocess.run(
                ["sh", "-c", cmd],
                env={**base_env, "MOCK_OWNER": "0:0", "MOCK_MODE": "755"},
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(ok.returncode, 0, ok.stderr)

            bad_owner = subprocess.run(
                ["sh", "-c", cmd],
                env={**base_env, "MOCK_OWNER": "1000:1000", "MOCK_MODE": "755"},
                capture_output=True, text=True, check=False,
            )
            self.assertNotEqual(bad_owner.returncode, 0)
            self.assertIn("owned by 1000:1000", bad_owner.stderr)

            bad_mode = subprocess.run(
                ["sh", "-c", cmd],
                env={**base_env, "MOCK_OWNER": "0:0", "MOCK_MODE": "775"},
                capture_output=True, text=True, check=False,
            )
            self.assertNotEqual(bad_mode.returncode, 0)
            self.assertIn("group/world writable", bad_mode.stderr)


if __name__ == "__main__":
    unittest.main()
