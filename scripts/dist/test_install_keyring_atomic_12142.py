#!/usr/bin/env python3
"""Regression tests for transactional archive-key installation (#12142)."""

from __future__ import annotations

import os
import signal
import shutil
import stat
import subprocess
import tempfile
import time
import unittest
from pathlib import Path

_DIST = Path(__file__).resolve().parent
_INSTALLSH = _DIST / "install.sh"

# A validly armored PGP PUBLIC KEY BLOCK with correct CRC24, but its payload is
# not an OpenPGP packet. Armor-only/dearmor checks accept it; key parsing must
# reject it before the installer mutates host state.
_NON_KEY_ARMOR = """-----BEGIN PGP PUBLIC KEY BLOCK-----

dGhpcyBpcyBub3QgYW4gT3BlblBHUCBwYWNrZXQsIGp1c3QgZmlsbGVyIGJ5dGVz
LCBub3Qga2V5IGRhdGEuLi4u
=u6TI
-----END PGP PUBLIC KEY BLOCK-----"""


class InstallerKeyringTransactionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.gpg = shutil.which("gpg")
        cls.test_key = None
        cls.test_secret_key = None
        if cls.gpg:
            cls.gpg_home = tempfile.TemporaryDirectory(prefix="xpf-keyring-gpg-12142-")
            os.chmod(cls.gpg_home.name, 0o700)
            identity = "xpf-12142-test <xpf-12142@example.invalid>"
            subprocess.run(
                [cls.gpg, "--batch", "--homedir", cls.gpg_home.name,
                 "--passphrase", "", "--quick-generate-key", identity,
                 "rsa1024", "sign", "never"],
                check=True, capture_output=True, text=True, timeout=30)
            exported = subprocess.run(
                [cls.gpg, "--batch", "--homedir", cls.gpg_home.name,
                 "--armor", "--export", identity],
                check=True, capture_output=True, timeout=30)
            cls.test_key = exported.stdout.decode().rstrip("\n")
            exported_secret = subprocess.run(
                [cls.gpg, "--batch", "--homedir", cls.gpg_home.name,
                 "--armor", "--export-secret-keys", identity],
                check=True, capture_output=True, timeout=30)
            public_packets = subprocess.run(
                [cls.gpg, "--batch", "--dearmor"], input=exported.stdout,
                check=True, capture_output=True, timeout=30)
            secret_packets = subprocess.run(
                [cls.gpg, "--batch", "--dearmor"], input=exported_secret.stdout,
                check=True, capture_output=True, timeout=30)
            armored_mixed = subprocess.run(
                [cls.gpg, "--batch", "--enarmor"],
                input=public_packets.stdout + secret_packets.stdout,
                check=True, capture_output=True, timeout=30)
            cls.test_secret_public_block = armored_mixed.stdout.replace(
                b"PGP ARMORED FILE", b"PGP PUBLIC KEY BLOCK").decode().rstrip("\n")

    @classmethod
    def tearDownClass(cls):
        if hasattr(cls, "gpg_home"):
            cls.gpg_home.cleanup()

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="xpf-keyring-12142-")
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.bindir = self.root / "bin"
        self.bindir.mkdir()
        self.keyring_dir = self.root / "keyrings"
        self.keyring_dir.mkdir()
        self.keyring = self.keyring_dir / "xpf-archive-keyring.asc"
        self.source = self.root / "sources" / "xpf.sources"
        self.pin = self.root / "preferences.d" / "xpf-channel.pref"
        self.before = self.root / "keyring.before"
        self.atomic_trace = self.root / "atomic-renames"
        self.atomic_trace.touch()

        self._shim("uname", """#!/bin/sh
case "$1" in
  -m) echo x86_64 ;;
  -r) echo 6.18.0-test ;;
  *) exit 1 ;;
esac
""")
        self._shim("systemctl", "#!/bin/sh\nexit 0\n")
        self._shim("install", """#!/bin/sh
if [ "$1" = "-d" ]; then
    mkdir -p "$XPF_TEST_INSTALL_DIR"
    exit 0
fi
exec /usr/bin/install "$@"
""")
        self._shim("mv", """#!/bin/sh
if [ "$XPF_TEST_FAIL_KEYRING_MV" = "1" ] &&
   [ "$#" -eq 3 ] && [ "$1" = "-f" ] && [ "$3" = "$XPF_TEST_KEYRING" ]; then
    case "$2" in
        "$XPF_TEST_KEYRING_DIR"/.xpf-archive-keyring.asc.tmp.*) exit 93 ;;
    esac
fi
if [ "$#" -eq 3 ] && [ "$1" = "-f" ] && [ "$3" = "$XPF_TEST_KEYRING" ]; then
    case "$2" in
        "$XPF_TEST_KEYRING_DIR"/.xpf-archive-keyring.asc.tmp.*)
            [ "$(dirname "$2")" = "$(dirname "$3")" ] || exit 90
            [ -f "$2" ] || exit 91
            cmp -s "$3" "$XPF_TEST_BEFORE" || exit 92
            printf '%s\n' "$2" >> "$XPF_TEST_ATOMIC_TRACE"
            ;;
    esac
fi
exec /bin/mv "$@"
""")

    def _shim(self, name: str, body: str):
        path = self.bindir / name
        path.write_text(body)
        path.chmod(0o755)

    def _env(self):
        env = dict(os.environ)
        env.update({
            "XPF_INSTALL_SOURCE_ONLY": "1",
            "XPF_APT_BASE_URL": "https://packages.example.invalid",
            "XPF_TEST_INSTALL_DIR": str(self.keyring_dir),
            "XPF_TEST_KEYRING": str(self.keyring),
            "XPF_TEST_KEYRING_DIR": str(self.keyring_dir),
            "XPF_TEST_BEFORE": str(self.before),
            "XPF_TEST_ATOMIC_TRACE": str(self.atomic_trace),
            "XPF_TEST_SOURCE": str(self.source),
            "XPF_TEST_PACKAGE_PAYLOAD": "",
            "XPF_TEST_IDENT_TRACE": str(self.root / "ident-trace"),
            "PATH": str(self.bindir) + os.pathsep + env.get("PATH", ""),
            "XPF_TEST_FAIL_KEYRING_MV": "",
        })
        return env

    def _shim_apt_install_fails_after_unpack(self):
        self._shim("apt-get", """#!/bin/sh
case "$1" in
  update) exit 0 ;;
  indextargets)
    printf 'Sourcesentry: %s:1\\nSuite: stable\\nCodename: stable\\n' "$XPF_TEST_SOURCE"
    exit 0 ;;
  install)
    # Simulate dpkg unpack: rename its .dpkg-new file over the package-owned
    # keyring, then fail as a maintainer script or later package could.
    printf '%s\\n' "$XPF_TEST_PACKAGE_PAYLOAD" > "$XPF_TEST_KEYRING.dpkg-new"
    mv -f "$XPF_TEST_KEYRING.dpkg-new" "$XPF_TEST_KEYRING"
    exit 100 ;;
  *) exit 1 ;;
esac
""")

    def _shim_apt_install_fails_after_unpack_with_ident_trace(self):
        self._shim("apt-get", """#!/bin/sh
case "$1" in
  update) exit 0 ;;
  indextargets)
    printf 'Sourcesentry: %s:1\nSuite: stable\nCodename: stable\n' "$XPF_TEST_SOURCE"
    exit 0 ;;
  install)
    # Simulate dpkg unpack with inode tracing: stat the bootstrap object
    # BEFORE the rename-over, then stat the package object after (#12543).
    stat -c '%d:%i' "$XPF_TEST_KEYRING" >> "$XPF_TEST_IDENT_TRACE"
    printf '%s\n' "$XPF_TEST_PACKAGE_PAYLOAD" > "$XPF_TEST_KEYRING.dpkg-new"
    mv -f "$XPF_TEST_KEYRING.dpkg-new" "$XPF_TEST_KEYRING"
    stat -c '%d:%i' "$XPF_TEST_KEYRING" >> "$XPF_TEST_IDENT_TRACE"
    exit 100 ;;
  *) exit 1 ;;
esac
""")

    def _shim_apt_install_rewrites_keyring_in_place(self):
        self._shim("apt-get", """#!/bin/sh
case "$1" in
  update) exit 0 ;;
  indextargets)
    printf 'Sourcesentry: %s:1\\nSuite: stable\\nCodename: stable\\n' "$XPF_TEST_SOURCE"
    exit 0 ;;
  install)
    # A truncating write through the live path (cp or a shell redirect, not
    # dpkg's rename-over) keeps the bootstrap inode but changes its bytes
    # (#12543). Trace the identity on both sides of the rewrite.
    stat -c '%d:%i' "$XPF_TEST_KEYRING" >> "$XPF_TEST_IDENT_TRACE"
    printf '%s\\n' "$XPF_TEST_PACKAGE_PAYLOAD" > "$XPF_TEST_KEYRING"
    stat -c '%d:%i' "$XPF_TEST_KEYRING" >> "$XPF_TEST_IDENT_TRACE"
    exit 100 ;;
  *) exit 1 ;;
esac
""")


    def _run(self, body: str, *args: str, env=None):
        return subprocess.run(
            ["/bin/dash", "-c", body, "sh", str(_INSTALLSH), *map(str, args)],
            capture_output=True, text=True, env=env or self._env(), timeout=30)

    def _install_setup_args(self):
        return str(self.keyring), str(self.source), str(self.pin)

    @unittest.skipUnless(shutil.which("gpg"), "gpg is required for public-key parsing")
    def test_non_key_armor_fails_validation_without_touching_old_keyring(self):
        old = b"prior package keyring bytes\x00\xff\n"
        self.keyring.write_bytes(old)
        script = """. "$1"
preflight() { :; }
CHANNEL=stable; DRY=1; KEYRING="$2"; SRC="$3"; PIN="$4"; ARCHIVE_KEY="$5"
validate
"""
        result = self._run(script, *self._install_setup_args(), _NON_KEY_ARMOR)
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("archive key", (result.stdout + result.stderr).lower())
        self.assertEqual(self.keyring.read_bytes(), old)

    def test_missing_gpg_fails_closed_during_validation(self):
        old = b"prior keyring bytes" + bytes((10,))
        self.keyring.write_bytes(old)
        env = self._env()
        env["PATH"] = str(self.bindir)
        for command in ("cat", "cut", "grep", "tr"):
            (self.bindir / command).symlink_to(shutil.which(command))
        script = """. "$1"
preflight() { :; }
CHANNEL=stable; DRY=1; KEYRING="$2"; SRC="$3"; PIN="$4"; ARCHIVE_KEY="$5"
validate
"""
        result = self._run(script, *self._install_setup_args(), _NON_KEY_ARMOR, env=env)
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("gpg is required", (result.stdout + result.stderr).lower())
        self.assertEqual(self.keyring.read_bytes(), old)

    @unittest.skipUnless(shutil.which("gpg"), "gpg is required for public-key parsing")
    def test_valid_public_key_passes_key_validation(self):
        script = ". \"$1\"; ARCHIVE_KEY=\"$2\"; validate_archive_key\n"
        result = self._run(script, self.test_key)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    @unittest.skipUnless(shutil.which("gpg"), "gpg is required for public-key parsing")
    def test_archive_key_validation_unset_tmpdir_avoids_worktrees_scratch(self):
        # #16539: under `curl | sudo sh` TMPDIR is unset; validate_archive_key
        # must not create / use the developer /var/worktrees scratch tree.
        # Shim mktemp/mkdir to record argv, then delegate to the real tools:
        # pre-fix the unset cell logs `mkdir -p /var/worktrees/.cache/tmpdir`
        # and a mktemp template under that tree; post-fix it logs only
        # `mktemp -d -t xpf-archive-key-check.XXXXXX`.
        trace = self.root / "mktemp-mkdir-trace"
        trace.touch()
        real_mktemp = shutil.which("mktemp")
        real_mkdir = shutil.which("mkdir")
        self.assertIsNotNone(real_mktemp)
        self.assertIsNotNone(real_mkdir)
        self._shim("mktemp", "#!/bin/sh\n"
                             "printf 'mktemp %s\\n' \"$*\" >> \"$XPF_TEST_TRACE\"\n"
                             f"exec {real_mktemp} \"$@\"\n")
        self._shim("mkdir", "#!/bin/sh\n"
                            "printf 'mkdir %s\\n' \"$*\" >> \"$XPF_TEST_TRACE\"\n"
                            f"exec {real_mkdir} \"$@\"\n")
        env = self._env()
        env.pop("TMPDIR", None)
        env["XPF_TEST_TRACE"] = str(trace)
        script = ". \"$1\"; ARCHIVE_KEY=\"$2\"; validate_archive_key\n"
        result = self._run(script, self.test_key, env=env)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        logged = trace.read_text()
        self.assertNotIn("/var/worktrees", logged)
        self.assertIn("mktemp -d -t xpf-archive-key-check.XXXXXX", logged)
        # TMPDIR set: mktemp -t honours it (no /var/worktrees either).
        custom = self.root / "custom-tmpdir"
        custom.mkdir()
        trace.write_text("")
        env["TMPDIR"] = str(custom)
        result = self._run(script, self.test_key, env=env)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertNotIn("/var/worktrees", trace.read_text())
        self.assertEqual(list(custom.glob("xpf-archive-key-check.*")), [])

    @unittest.skipUnless(shutil.which("gpg"), "gpg is required for secret-key parsing")
    def test_secret_key_material_is_rejected(self):
        script = """. "$1"; ARCHIVE_KEY="$2"; validate_archive_key
"""
        result = self._run(script, self.test_secret_public_block)
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("secret OpenPGP key material", result.stderr)

    def test_keyring_replace_is_same_directory_atomic_and_cleans_success_backup(self):
        old = b"prior keyring before atomic replace\n"
        self.keyring.write_bytes(old)
        self.before.write_bytes(old)
        replacement = "-----BEGIN PGP PUBLIC KEY BLOCK-----\nnew test key\n-----END PGP PUBLIC KEY BLOCK-----"
        script = """. \"$1\"
DRY=0; KEYRING=\"$2\"; SRC=\"$3\"; PIN=\"$4\"; ARCHIVE_KEY=\"$5\"
install_keyring
INSTALL_OK=1
"""
        result = self._run(script, *self._install_setup_args(), replacement)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(self.keyring.read_text(), replacement + "\n")
        self.assertEqual(stat.S_IMODE(self.keyring.stat().st_mode), 0o644)
        self.assertEqual(len(self.atomic_trace.read_text().splitlines()), 1,
                         "replacement must use same-directory temp + rename while old path remains intact")
        self.assertEqual(list(self.keyring_dir.glob(".xpf-archive-keyring.asc.*")), [])

    def test_later_install_failure_restores_previous_keyring_byte_for_byte(self):
        old = b"previous signed-by keyring bytes\x00\xff\n"
        self.keyring.write_bytes(old)
        self.before.write_bytes(old)
        old_mode = stat.S_IMODE(self.keyring.stat().st_mode)
        replacement = "-----BEGIN PGP PUBLIC KEY BLOCK-----\nnew test key\n-----END PGP PUBLIC KEY BLOCK-----"
        script = """. \"$1\"
DRY=0; KEYRING=\"$2\"; SRC=\"$3\"; PIN=\"$4\"; ARCHIVE_KEY=\"$5\"
install_keyring
false
"""
        result = self._run(script, *self._install_setup_args(), replacement)
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(self.keyring.read_bytes(), old)
        self.assertEqual(stat.S_IMODE(self.keyring.stat().st_mode), old_mode)
        self.assertEqual(len(self.atomic_trace.read_text().splitlines()), 1)

    def _run_apt_unpack_failure(self):
        self.source.parent.mkdir(parents=True, exist_ok=True)
        self.pin.parent.mkdir(parents=True, exist_ok=True)
        payload = "PACKAGE PAYLOAD KEYRING (dpkg-owned, K_new)"
        env = self._env()
        env["XPF_TEST_PACKAGE_PAYLOAD"] = payload
        replacement = "-----BEGIN PGP PUBLIC KEY BLOCK-----\nnew test key\n-----END PGP PUBLIC KEY BLOCK-----"
        script = """. "$1"
DRY=0; CHANNEL=stable; KEYRING="$2"; SRC="$3"; PIN="$4"; ARCHIVE_KEY="$5"
install_keyring
write_source
do_install
"""
        result = self._run(script, *self._install_setup_args(), replacement, env=env)
        return result, payload

    def test_apt_install_failure_after_unpack_preserves_dpkg_keyring(self):
        old = b"previous signed-by keyring bytes\x00\xff\n"
        self.keyring.write_bytes(old)
        self.before.write_bytes(old)
        self._shim_apt_install_fails_after_unpack()
        result, payload = self._run_apt_unpack_failure()
        self.assertEqual(result.returncode, 100, result.stdout + result.stderr)
        self.assertEqual(self.keyring.read_bytes(), (payload + "\n").encode())
        self.assertFalse(self.source.exists())
        self.assertFalse(self.pin.exists())
        self.assertEqual(list(self.keyring_dir.glob(".xpf-archive-keyring.asc.*")), [])

    def test_apt_install_failure_after_unpack_first_install_keeps_package_keyring(self):
        self._shim("mv", '#!/bin/sh\nexec /bin/mv "$@"\n')
        self._shim_apt_install_fails_after_unpack()
        result, payload = self._run_apt_unpack_failure()
        self.assertEqual(result.returncode, 100, result.stdout + result.stderr)
        self.assertEqual(self.keyring.read_bytes(), (payload + "\n").encode())
        self.assertEqual(list(self.keyring_dir.glob(".xpf-archive-keyring.asc.*")), [])

    def _run_apt_unpack_failure_equal_payload(self, preexisting_old_or_none):
        # #12543 shape: the dpkg payload is BYTE-IDENTICAL to the bootstrap
        # ARCHIVE_KEY (same-key release ships the archive key in the .deb).
        self.source.parent.mkdir(parents=True, exist_ok=True)
        self.pin.parent.mkdir(parents=True, exist_ok=True)
        replacement = "-----BEGIN PGP PUBLIC KEY BLOCK-----\nnew test key\n-----END PGP PUBLIC KEY BLOCK-----"
        env = self._env()
        env["XPF_TEST_PACKAGE_PAYLOAD"] = replacement
        if preexisting_old_or_none is not None:
            self.keyring.write_bytes(preexisting_old_or_none)
            self.before.write_bytes(preexisting_old_or_none)
        script = """. "$1"
DRY=0; CHANNEL=stable; KEYRING="$2"; SRC="$3"; PIN="$4"; ARCHIVE_KEY="$5"
install_keyring
write_source
do_install
"""
        result = self._run(script, *self._install_setup_args(), replacement, env=env)
        return result, replacement

    def test_apt_unpack_equal_payload_existing_key_preserves_package_inode_12543(self):
        old = b"previous signed-by keyring bytes\x00\xff\n"
        self._shim_apt_install_fails_after_unpack_with_ident_trace()
        result, payload = self._run_apt_unpack_failure_equal_payload(old)
        self.assertEqual(result.returncode, 100, result.stdout + result.stderr)
        trace = (self.root / "ident-trace").read_text().splitlines()
        self.assertEqual(len(trace), 2, "ident trace must prove the unpack rename")
        self.assertNotEqual(trace[0], trace[1], "package inode must differ from bootstrap inode")
        # Byte-identical payload, REPLACEMENT inode: rollback must preserve it.
        self.assertEqual(self.keyring.read_bytes(), (payload + "\n").encode())
        self.assertFalse(self.source.exists())
        self.assertFalse(self.pin.exists())
        self.assertEqual(list(self.keyring_dir.glob(".xpf-archive-keyring.asc.*")), [])

    def test_apt_unpack_equal_payload_first_install_keeps_package_keyring_12543(self):
        self._shim("mv", '#!/bin/sh\nexec /bin/mv "$@"\n')
        self._shim_apt_install_fails_after_unpack_with_ident_trace()
        result, payload = self._run_apt_unpack_failure_equal_payload(None)
        self.assertEqual(result.returncode, 100, result.stdout + result.stderr)
        trace = (self.root / "ident-trace").read_text().splitlines()
        self.assertEqual(len(trace), 2, "ident trace must prove the unpack rename")
        self.assertNotEqual(trace[0], trace[1], "package inode must differ from bootstrap inode")
        self.assertEqual(self.keyring.read_bytes(), (payload + "\n").encode())
        self.assertEqual(list(self.keyring_dir.glob(".xpf-archive-keyring.asc.*")), [])

    def test_apt_in_place_rewrite_existing_key_is_left_intact_12543(self):
        old = b"previous signed-by keyring bytes\x00\xff\n"
        self.keyring.write_bytes(old)
        self.before.write_bytes(old)
        self._shim_apt_install_rewrites_keyring_in_place()
        result, payload = self._run_apt_unpack_failure()
        self.assertEqual(result.returncode, 100, result.stdout + result.stderr)
        self.assertEqual(len(self.atomic_trace.read_text().splitlines()), 1)
        trace = (self.root / "ident-trace").read_text().splitlines()
        self.assertEqual(len(trace), 2, "ident trace must bracket the rewrite")
        self.assertEqual(trace[0], trace[1], "in-place rewrite must keep the bootstrap inode")
        # Same inode, other bytes: only the byte check keeps the stale backup
        # from being restored over the rewrite.
        self.assertEqual(self.keyring.read_bytes(), (payload + "\n").encode())
        self.assertIn("changed after bootstrap; leaving it intact", result.stdout)
        self.assertFalse(self.source.exists())
        self.assertFalse(self.pin.exists())
        self.assertEqual(list(self.keyring_dir.glob(".xpf-archive-keyring.asc.*")), [])

    def test_apt_in_place_rewrite_first_install_is_left_intact_12543(self):
        self._shim("mv", '#!/bin/sh\nexec /bin/mv "$@"\n')
        self._shim_apt_install_rewrites_keyring_in_place()
        result, payload = self._run_apt_unpack_failure()
        self.assertEqual(result.returncode, 100, result.stdout + result.stderr)
        trace = (self.root / "ident-trace").read_text().splitlines()
        self.assertEqual(len(trace), 2, "ident trace must bracket the rewrite")
        self.assertEqual(trace[0], trace[1], "in-place rewrite must keep the bootstrap inode")
        # Same inode, other bytes: only the byte check keeps the first-install
        # removal from deleting the rewrite.
        self.assertEqual(self.keyring.read_bytes(), (payload + "\n").encode())
        self.assertIn("changed after bootstrap; leaving it intact", result.stdout)
        self.assertFalse(self.source.exists())
        self.assertFalse(self.pin.exists())
        self.assertEqual(list(self.keyring_dir.glob(".xpf-archive-keyring.asc.*")), [])

    def test_symlink_keyring_is_refused_without_touching_target(self):
        target = self.root / "keyring-target"
        old = b"symlink target bytes\n"
        target.write_bytes(old)
        self.keyring.symlink_to(target)
        script = """. "$1"; DRY=0; KEYRING="$2"; install_keyring
"""
        result = self._run(script, self.keyring)
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertTrue(self.keyring.is_symlink())
        self.assertEqual(target.read_bytes(), old)

    def test_non_regular_keyring_is_refused(self):
        self.keyring.mkdir()
        script = """. "$1"; DRY=0; KEYRING="$2"; install_keyring
"""
        result = self._run(script, self.keyring)
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertTrue(self.keyring.is_dir())
        self.assertEqual(list(self.keyring_dir.glob(".xpf-archive-keyring.asc.*")), [])

    def test_first_install_failure_removes_bootstrap_keyring(self):
        self.assertFalse(self.keyring.exists())
        # Plain pass-through mv: the default stand-in compares the live path
        # with keyring.before, which a first install never has, so it refuses
        # the rename (exit 92) and the removal branch is never reached.
        self._shim("mv", '#!/bin/sh\nexec /bin/mv "$@"\n')
        replacement = "-----BEGIN PGP PUBLIC KEY BLOCK-----\nnew test key\n-----END PGP PUBLIC KEY BLOCK-----"
        script = """. "$1"; DRY=0; KEYRING="$2"; ARCHIVE_KEY="$3"
install_keyring
printf '%s\\n' "$ARCHIVE_KEY" | cmp -s - "$KEYRING" || exit 77
false
"""
        result = self._run(script, self.keyring, replacement)
        # rc 1 is the later `false`; 77 would mean the rename never put the
        # bootstrap keyring at the live path.
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("removing new %s" % self.keyring, result.stdout)
        self.assertFalse(self.keyring.exists())
        self.assertEqual(list(self.keyring_dir.glob(".xpf-archive-keyring.asc.*")), [])

    def test_failed_atomic_rename_keeps_previous_keyring_and_cleans_files(self):
        old = b"original bytes remain after failed rename\n"
        self.keyring.write_bytes(old)
        self.before.write_bytes(old)
        env = self._env()
        env["XPF_TEST_FAIL_KEYRING_MV"] = "1"
        replacement = "-----BEGIN PGP PUBLIC KEY BLOCK-----\nnew test key\n-----END PGP PUBLIC KEY BLOCK-----"
        script = """. "$1"; DRY=0; KEYRING="$2"; ARCHIVE_KEY="$3"
install_keyring
"""
        result = self._run(script, self.keyring, replacement, env=env)
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(self.keyring.read_bytes(), old)
        self.assertEqual(list(self.keyring_dir.glob(".xpf-archive-keyring.asc.*")), [])

    def test_identity_capture_failure_dies_before_rename_12543(self):
        # An empty identity never matches the live path, so carrying on would
        # keep the bootstrap key and discard the backup on any later failure.
        # A stat that fails, or prints nothing, must stop before the rename.
        self._shim("stat", """#!/bin/sh
for a do
    case "$a" in
        "$XPF_TEST_KEYRING_DIR"/.xpf-archive-keyring.asc.tmp.*)
            [ "$XPF_TEST_STAT_MODE" = "empty" ] && exit 0
            exit 1 ;;
    esac
done
exec /usr/bin/stat "$@"
""")
        replacement = "-----BEGIN PGP PUBLIC KEY BLOCK-----\nnew test key\n-----END PGP PUBLIC KEY BLOCK-----"
        script = """. "$1"; DRY=0; KEYRING="$2"; ARCHIVE_KEY="$3"
install_keyring
echo reached-after-install_keyring
"""
        for mode in ("fail", "empty"):
            with self.subTest(stat=mode):
                old = ("prior keyring survives stat %s\n" % mode).encode()
                self.keyring.write_bytes(old)
                self.before.write_bytes(old)
                env = self._env()
                env["XPF_TEST_STAT_MODE"] = mode
                result = self._run(script, self.keyring, replacement, env=env)
                self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                self.assertIn("cannot record bootstrap keyring identity", result.stderr)
                self.assertNotIn("reached-after-install_keyring", result.stdout)
                self.assertEqual(self.keyring.read_bytes(), old)
                self.assertEqual(self.atomic_trace.read_text(), "")
                self.assertEqual(list(self.keyring_dir.glob(".xpf-archive-keyring.asc.*")), [])

    def test_interrupt_signals_run_exit_rollback(self):
        replacement = "-----BEGIN PGP PUBLIC KEY BLOCK-----\nnew test key\n-----END PGP PUBLIC KEY BLOCK-----"
        script = """. "$1"; DRY=0; KEYRING="$2"; ARCHIVE_KEY="$3"
install_keyring
sleep 30
"""
        self._shim("sleep", """#!/bin/sh
: > "$XPF_TEST_SLEEP_READY"
exec /bin/sleep "$@"
""")
        env = self._env()
        ready = self.root / "sleep-ready"
        env["XPF_TEST_SLEEP_READY"] = str(ready)

        for sig, status in ((signal.SIGINT, 130), (signal.SIGTERM, 143),
                            (signal.SIGHUP, 129)):
            with self.subTest(signal=sig):
                old = ("keyring before signal %d\n" % sig).encode()
                self.keyring.write_bytes(old)
                self.before.write_bytes(old)
                ready.unlink(missing_ok=True)
                proc = subprocess.Popen(
                    ["/bin/dash", "-c", script, "sh", str(_INSTALLSH),
                     str(self.keyring), replacement],
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                    env=env, start_new_session=True)
                try:
                    deadline = time.monotonic() + 5
                    while not ready.exists() and proc.poll() is None and time.monotonic() < deadline:
                        time.sleep(0.01)
                    self.assertTrue(ready.exists(), "installer did not reach the interruptible apt stand-in")
                    os.killpg(proc.pid, sig)
                    stdout, stderr = proc.communicate(timeout=10)
                    self.assertEqual(proc.returncode, status, stdout + stderr)
                    self.assertEqual(self.keyring.read_bytes(), old)
                    self.assertEqual(list(self.keyring_dir.glob(".xpf-archive-keyring.asc.*")), [])
                finally:
                    if proc.poll() is None:
                        os.killpg(proc.pid, signal.SIGKILL)
                        proc.communicate(timeout=10)

    def test_signal_during_keyring_rename_restores_previous_keyring_12543(self):
        # The signals above land after install_keyring returned. This one lands
        # while mv runs, so the identity must already be on record: otherwise
        # the bootstrap key stays and the backup is discarded.
        old = b"keyring before rename-window signal\n"
        self.keyring.write_bytes(old)
        self.before.write_bytes(old)
        self._shim("mv", """#!/bin/sh
if [ "$#" -eq 3 ] && [ "$1" = "-f" ] && [ "$3" = "$XPF_TEST_KEYRING" ]; then
    case "$2" in
        "$XPF_TEST_KEYRING_DIR"/.xpf-archive-keyring.asc.tmp.*)
            /bin/mv "$@" || exit $?
            kill -TERM "$PPID"
            exit 0 ;;
    esac
fi
exec /bin/mv "$@"
""")
        replacement = "-----BEGIN PGP PUBLIC KEY BLOCK-----\nnew test key\n-----END PGP PUBLIC KEY BLOCK-----"
        script = """. "$1"; DRY=0; KEYRING="$2"; ARCHIVE_KEY="$3"
install_keyring
echo reached-after-install_keyring
"""
        result = self._run(script, self.keyring, replacement)
        self.assertEqual(result.returncode, 143, result.stdout + result.stderr)
        self.assertNotIn("reached-after-install_keyring", result.stdout)
        self.assertIn("restoring previous %s" % self.keyring, result.stdout)
        self.assertEqual(self.keyring.read_bytes(), old)
        self.assertEqual(list(self.keyring_dir.glob(".xpf-archive-keyring.asc.*")), [])

    @unittest.skipUnless(shutil.which("gpg"), "gpg is required for rotation keyring tests")
    def test_successful_rerun_preserves_superset_rotated_keyring_20481(self):
        """Regression for #20481: successful rerun with I subset of K keeps rotated K keys."""
        with tempfile.TemporaryDirectory(prefix="xpf-gpg-20481-") as gpg_home:
            os.chmod(gpg_home, 0o700)
            id_a = "xpf-20481-old <old@example.invalid>"
            id_b = "xpf-20481-rot <rot@example.invalid>"
            for identity in (id_a, id_b):
                subprocess.run(
                    [self.gpg, "--batch", "--homedir", gpg_home,
                     "--passphrase", "", "--quick-generate-key", identity,
                     "rsa1024", "sign", "never"],
                    check=True, capture_output=True, text=True, timeout=30)
            key_a = subprocess.run(
                [self.gpg, "--batch", "--homedir", gpg_home, "--armor", "--export", id_a],
                check=True, capture_output=True, text=True, timeout=30).stdout.rstrip("\n")
            key_both = subprocess.run(
                [self.gpg, "--batch", "--homedir", gpg_home, "--armor", "--export", id_a, id_b],
                check=True, capture_output=True, text=True, timeout=30).stdout

            def primary_fprs(path: Path) -> set[str]:
                with tempfile.TemporaryDirectory(prefix="xpf-fpr-20481-") as gh:
                    os.chmod(gh, 0o700)
                    out = subprocess.run(
                        [self.gpg, "--batch", "--quiet", "--homedir", gh,
                         "--with-colons", "--show-keys", str(path)],
                        check=True, capture_output=True, text=True, timeout=30).stdout
                fprs = set()
                in_pub = False
                for line in out.splitlines():
                    parts = line.split(":")
                    if parts[0] == "pub":
                        in_pub = True
                    elif in_pub and parts[0] == "fpr":
                        fprs.add(parts[9])
                        in_pub = False
                return fprs

            # Pre-existing dpkg-owned keyring holds superset K = {A, B}.
            self.keyring.write_text(key_both, encoding="utf-8")
            self.before.write_text(key_both, encoding="utf-8")
            expected_fprs = primary_fprs(self.keyring)
            self.assertEqual(len(expected_fprs), 2)

            # No-op apt-get install (package already at latest version: no unpack).
            self._shim("apt-get", """#!/bin/sh
case "$1" in
  update) exit 0 ;;
  indextargets)
    printf 'Sourcesentry: %s:1\\nSuite: edge\\nCodename: edge\\n' "$XPF_TEST_SOURCE"
    exit 0 ;;
  install) exit 0 ;;
  *) exit 1 ;;
esac
""")
            self.source.parent.mkdir(parents=True, exist_ok=True)
            self.pin.parent.mkdir(parents=True, exist_ok=True)
            script = """. "$1"
DRY=0; CHANNEL=edge; KEYRING="$2"; SRC="$3"; PIN="$4"; ARCHIVE_KEY="$5"
install_keyring
write_source
do_install
INSTALL_OK=1
"""
            res = self._run(script, *self._install_setup_args(), key_a)
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            self.assertIn("preserving existing keyring", res.stdout)
            # Both A and rotated key B MUST remain in the on-disk keyring.
            self.assertEqual(primary_fprs(self.keyring), expected_fprs)
            self.assertEqual(self.keyring.read_text(encoding="utf-8"), key_both)

            # Verify a signature produced ONLY by rotated key B still verifies
            # against the preserved on-disk keyring.
            inrelease = self.root / "InRelease"
            subprocess.run(
                [self.gpg, "--batch", "--homedir", gpg_home,
                 "--local-user", id_b, "--clearsign", "--output", str(inrelease)],
                input=b"Suite: edge\n", check=True, capture_output=True, timeout=30)
            with tempfile.TemporaryDirectory(prefix="xpf-verify-20481-") as vh:
                os.chmod(vh, 0o700)
                keyring_gpg = Path(vh) / "trusted.gpg"
                subprocess.run(
                    [self.gpg, "--batch", "--homedir", vh, "--dearmor",
                     "--output", str(keyring_gpg), str(self.keyring)],
                    check=True, capture_output=True, timeout=30)
                verify = subprocess.run(
                    [self.gpg, "--batch", "--homedir", vh, "--no-default-keyring",
                     "--keyring", str(keyring_gpg), "--verify", str(inrelease)],
                    capture_output=True, text=True, timeout=30)
                self.assertEqual(verify.returncode, 0, verify.stderr)

    @unittest.skipUnless(shutil.which("gpg"), "gpg is required for rotation keyring tests")
    def test_rerun_replaces_disjoint_real_keyring_20481(self):
        """When existing keyring does NOT cover embedded key I, it is replaced."""
        with tempfile.TemporaryDirectory(prefix="xpf-gpg-20481-disj-") as gpg_home:
            os.chmod(gpg_home, 0o700)
            id_a = "xpf-20481-emb <emb@example.invalid>"
            id_b = "xpf-20481-other <other@example.invalid>"
            for identity in (id_a, id_b):
                subprocess.run(
                    [self.gpg, "--batch", "--homedir", gpg_home,
                     "--passphrase", "", "--quick-generate-key", identity,
                     "rsa1024", "sign", "never"],
                    check=True, capture_output=True, text=True, timeout=30)
            key_a = subprocess.run(
                [self.gpg, "--batch", "--homedir", gpg_home, "--armor", "--export", id_a],
                check=True, capture_output=True, text=True, timeout=30).stdout.rstrip("\n")
            key_b = subprocess.run(
                [self.gpg, "--batch", "--homedir", gpg_home, "--armor", "--export", id_b],
                check=True, capture_output=True, text=True, timeout=30).stdout

            self.keyring.write_text(key_b, encoding="utf-8")
            self.before.write_text(key_b, encoding="utf-8")
            script = """. "$1"
DRY=0; KEYRING="$2"; SRC="$3"; PIN="$4"; ARCHIVE_KEY="$5"
install_keyring
INSTALL_OK=1
"""
            res = self._run(script, *self._install_setup_args(), key_a)
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            self.assertEqual(self.keyring.read_text(encoding="utf-8"), key_a + "\n")

    @unittest.skipUnless(shutil.which("gpg"), "gpg is required for rotation keyring tests")
    def test_rerun_replaces_unreadable_non_armored_or_expired_keyring_20481(self):
        """Regression for #20481: 0600, binary/non-armored, and expired keyrings are replaced."""
        script = """. "$1"
DRY=0; KEYRING="$2"; SRC="$3"; PIN="$4"; ARCHIVE_KEY="$5"
install_keyring
INSTALL_OK=1
"""
        # 1. Mode 0600 (unreadable by _apt) containing the exact embedded key -> replaced at 0644.
        self.keyring.write_text(self.test_key + "\n", encoding="utf-8")
        self.keyring.chmod(0o600)
        self.before.write_bytes(self.keyring.read_bytes())
        r_mode = self._run(script, *self._install_setup_args(), self.test_key)
        self.assertEqual(r_mode.returncode, 0, r_mode.stdout + r_mode.stderr)
        self.assertNotIn("preserving existing keyring", r_mode.stdout)
        self.assertEqual(stat.S_IMODE(self.keyring.stat().st_mode), 0o644)

        # 2. Binary (non-armored) OpenPGP key at .asc path -> replaced with armored ARCHIVE_KEY.
        binary_key = subprocess.run(
            [self.gpg, "--batch", "--dearmor"],
            input=(self.test_key + "\n").encode("utf-8"),
            check=True, capture_output=True, timeout=30,
        ).stdout
        self.keyring.write_bytes(binary_key)
        self.keyring.chmod(0o644)
        self.before.write_bytes(binary_key)
        r_bin = self._run(script, *self._install_setup_args(), self.test_key)
        self.assertEqual(r_bin.returncode, 0, r_bin.stdout + r_bin.stderr)
        self.assertNotIn("preserving existing keyring", r_bin.stdout)
        self.assertEqual(self.keyring.read_text(encoding="utf-8"), self.test_key + "\n")

        # 3. Expired primary key on disk (same fingerprint as fresh embedded key) -> replaced.
        with tempfile.TemporaryDirectory(prefix="xpf-gpg-20481-exp-") as gh:
            os.chmod(gh, 0o700)
            ident = "xpf-20481-exp <exp@example.invalid>"
            # Create key backdated to 2020-01-01 expiring after 1 day (2020-01-02 -> expired).
            subprocess.run(
                [self.gpg, "--batch", "--homedir", gh, "--faked-system-time", "20200101T000000",
                 "--passphrase", "", "--quick-generate-key", ident, "rsa1024", "sign", "1d"],
                check=True, capture_output=True, text=True, timeout=30)
            expired_pub = subprocess.run(
                [self.gpg, "--batch", "--homedir", gh, "--armor", "--export", ident],
                check=True, capture_output=True, text=True, timeout=30).stdout
            # Extend expiration on the same primary key so ARCHIVE_KEY has the
            # same fingerprint but is now non-expired.
            fpr_out = subprocess.run(
                [self.gpg, "--batch", "--homedir", gh, "--with-colons", "--list-keys", ident],
                check=True, capture_output=True, text=True, timeout=30).stdout
            fpr = next(line.split(":")[9] for line in fpr_out.splitlines() if line.startswith("fpr:"))
            subprocess.run(
                [self.gpg, "--batch", "--homedir", gh, "--passphrase", "",
                 "--quick-set-expire", fpr, "never"],
                check=True, capture_output=True, text=True, timeout=30)
            fresh_pub = subprocess.run(
                [self.gpg, "--batch", "--homedir", gh, "--armor", "--export", ident],
                check=True, capture_output=True, text=True, timeout=30).stdout.rstrip("\n")

            self.keyring.write_text(expired_pub, encoding="utf-8")
            self.keyring.chmod(0o644)
            self.before.write_text(expired_pub, encoding="utf-8")
            r_exp = self._run(script, *self._install_setup_args(), fresh_pub)
            self.assertEqual(r_exp.returncode, 0, r_exp.stdout + r_exp.stderr)
            self.assertNotIn("preserving existing keyring", r_exp.stdout)
            self.assertEqual(self.keyring.read_text(encoding="utf-8"), fresh_pub + "\n")


if __name__ == "__main__":
    unittest.main()
