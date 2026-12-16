#!/usr/bin/env python3
"""Hermetic channel-contract tests for xpf-day0-config.service (#19432).

validate.py Scenario Q boots the baked qcow2 under direct QEMU with
`-serial file:<work>/qemu-serial.log` and polls that serial log for the
day-0 loader's exact status lines:

  * stdout (`log`):  "day-0 config installed"
  * stderr (`warn`): "REJECTED by commit-check"

Scenarios B and C simultaneously query `journalctl -u xpf-day0-config`.
When xpf-day0-config.service set `StandardOutput=journal` and
`StandardError=journal`, systemd sent the loader's stdout/stderr solely to
journald and never to `/dev/console` (ttyS0), so Scenario Q's boot leg
could never observe either marker and always timed out after 360s on any
host with qemu-system + KVM + OVMF.

This test pins all four links of that contract hermetically (no QEMU/KVM
required, zero skips — runs under `ci_tooling_check.sh` and
`run-selftests.sh`):

  1. Unit file: `scripts/image/xpf-day0-config.service` sets both
     `StandardOutput=journal+console` and `StandardError=journal+console`
     under `[Service]`.
  2. Packaging / single source: `debian/rules` stages and enables that
     exact unit, `bake.py` installs the built `.deb` into the image, and no
     duplicate `xpf-day0-config.service` exists anywhere else in the tree.
  3. Consumer AST: `validate.py`'s `Harness.scenario_qemu` launches QEMU
     with `-serial file:...` and polls for the exact two markers, while
     Scenarios B/C query `journalctl -u xpf-day0-config`.
  4. Real loader runtime + secret non-leakage: running the real
     `scripts/image/xpf-day0-config` `try_device` against stubbed
     `mount`/`umount`/`install`/`mktemp`/`xpfd` confirms the accept marker
     hits stdout, the reject marker hits stderr, and a secret canary inside
     the config file is never printed to stdout or stderr.

RED on revert: changing `StandardOutput` or `StandardError` back to
`journal` (or bare `console`) immediately fails this suite.
"""

from __future__ import annotations

import ast
import os
import re
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

_ROOT = Path(__file__).resolve().parent.parent
_UNIT = _ROOT / "scripts" / "image" / "xpf-day0-config.service"
_LOADER = _ROOT / "scripts" / "image" / "xpf-day0-config"
_VALIDATE = _ROOT / "scripts" / "image" / "validate.py"
_BAKE = _ROOT / "scripts" / "image" / "bake.py"
_RULES = _ROOT / "debian" / "rules"

_ACCEPT_MARKER = "day-0 config installed"
_REJECT_MARKER = "REJECTED by commit-check"

_MOCK_MOUNT = """#!/usr/bin/env bash
args=()
while (( $# )); do
  case "$1" in
    -o) shift 2 ;;
    *) args+=("$1"); shift ;;
  esac
done
dev="${args[0]}"; mnt="${args[1]}"
src="$MOCK_MEDIA/$(basename "$dev")"
[ -d "$src" ] || exit 1
mkdir -p "$mnt"
cp -a "$src"/. "$mnt"/
exit 0
"""

_MOCK_UMOUNT = """#!/usr/bin/env bash
exit 0
"""

_MOCK_INSTALL = """#!/usr/bin/env bash
args=()
while (( $# )); do
  case "$1" in
    -o|-g) shift 2 ;;
    *) args+=("$1"); shift ;;
  esac
done
exec /usr/bin/install "${args[@]}"
"""

_MOCK_MKTEMP = """#!/usr/bin/env bash
args=()
for a in "$@"; do args+=("${a/#\\/run\\//$MOCK_RUN/}"); done
exec /usr/bin/mktemp "${args[@]}"
"""


def parse_service_directives(unit_text: str) -> dict[str, str]:
    """Parse key=value directives in the [Service] section (last wins)."""
    directives: dict[str, str] = {}
    section = None
    for raw in unit_text.splitlines():
        line = raw.strip()
        if not line or line[0] in "#;":
            continue
        if line.startswith("[") and line.endswith("]"):
            section = line[1:-1].strip()
            continue
        if section == "Service" and "=" in line:
            key, _, val = line.partition("=")
            directives[key.strip()] = val.strip()
    return directives


def check_unit_channel_contract(unit_text: str) -> list[str]:
    """Return problems if unit_text fails the journal+console contract."""
    problems: list[str] = []
    directives = parse_service_directives(unit_text)
    if directives.get("ExecStart") != "/usr/local/sbin/xpf-day0-config":
        problems.append(
            f"unexpected ExecStart={directives.get('ExecStart')!r}")
    for key in ("StandardOutput", "StandardError"):
        val = directives.get(key)
        if val != "journal+console":
            problems.append(
                f"{key}={val!r}; want 'journal+console' so both journalctl "
                "(Scenarios B/C) and QEMU /dev/console (Scenario Q) receive "
                "loader status lines"
            )
    return problems


_UNIT_BASENAME = "xpf-day0-config.service"
_DEBIAN_BUILD_DIRS = frozenset({"xpf", "xpf-appliance", "tmp", ".debhelper"})


def find_day0_unit_sources(root: Path) -> list[str]:
    """Return non-ignored source paths named xpf-day0-config.service (#20573).

    In a git checkout, consult `git ls-files --cached --others --exclude-standard`
    so debhelper build outputs ignored by `debian/.gitignore` (such as
    `debian/xpf/usr/lib/systemd/system/xpf-day0-config.service` left behind by
    `make deb`) do not trigger false duplicate-unit failures, while both
    tracked and newly added non-ignored duplicates are still caught.
    Falls back to a build-tree-filtered filesystem walk outside git.
    """
    tops = ("scripts", "debian", "etc")
    existing = [top for top in tops if (root / top).is_dir()]
    if not existing:
        return []
    probe = subprocess.run(
        ["git", "-C", str(root), "rev-parse", "--is-inside-work-tree"],
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        text=True,
        check=False,
    )
    if probe.returncode == 0 and probe.stdout.strip() == "true":
        res = subprocess.run(
            [
                "git", "-C", str(root), "ls-files", "-z",
                "--cached", "--others", "--exclude-standard",
                "--", *existing,
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=True,
        )
        paths = [
            p for p in res.stdout.decode("utf-8", errors="surrogateescape").split("\0")
            if p and Path(p).name == _UNIT_BASENAME
        ]
        return sorted(set(paths))

    found: list[str] = []
    for top in existing:
        for p in (root / top).rglob(_UNIT_BASENAME):
            rel = p.relative_to(root)
            if rel.parts[0] == "debian" and len(rel.parts) > 1 and rel.parts[1] in _DEBIAN_BUILD_DIRS:
                continue
            found.append(str(rel))
    return sorted(found)


def _write_exec(path: Path, content: str) -> None:
    path.write_text(content, encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)


class Day0ConsoleRoutingTests(unittest.TestCase):
    def test_unit_routes_stdout_and_stderr_to_journal_and_console(self):
        problems = check_unit_channel_contract(_UNIT.read_text(encoding="utf-8"))
        self.assertEqual(problems, [])

    def test_reverted_journal_only_unit_fails_contract(self):
        """Counterfactual RED-on-revert check on the exact pre-#19432 unit."""
        text = _UNIT.read_text(encoding="utf-8")
        reverted = (
            text.replace("StandardOutput=journal+console",
                         "StandardOutput=journal")
                .replace("StandardError=journal+console",
                         "StandardError=journal")
        )
        self.assertNotEqual(reverted, text)
        problems = check_unit_channel_contract(reverted)
        self.assertEqual(len(problems), 2, problems)
        self.assertTrue(any("StandardOutput" in p for p in problems), problems)
        self.assertTrue(any("StandardError" in p for p in problems), problems)

    def test_console_only_unit_also_fails_contract(self):
        """Bare console would break Scenarios B/C journalctl checks."""
        text = _UNIT.read_text(encoding="utf-8")
        bare = (
            text.replace("StandardOutput=journal+console",
                         "StandardOutput=console")
                .replace("StandardError=journal+console",
                         "StandardError=console")
        )
        problems = check_unit_channel_contract(bare)
        self.assertEqual(len(problems), 2, problems)

    def test_deb_and_bake_install_this_exact_single_unit(self):
        # No duplicate unit file anywhere in tracked/non-ignored packaging or
        # scripts (#20573: ignore retained debhelper build trees under debian/).
        found = find_day0_unit_sources(_ROOT)
        self.assertEqual(found, ["scripts/image/xpf-day0-config.service"])

        rules = _RULES.read_text(encoding="utf-8")
        self.assertIn(
            "cp scripts/image/xpf-day0-config.service "
            "debian/xpf.xpf-day0-config.service",
            rules,
        )
        self.assertRegex(
            rules,
            r"dh_installsystemd\b[^\n]*--name=xpf-day0-config\b",
        )

        # bake.py installs xpf-day0-config.service via the .deb, not a second copy.
        bake = _BAKE.read_text(encoding="utf-8")
        self.assertNotIn("xpf-day0-config.service:/", bake)
        self.assertIn("apt-get install", bake)

    def test_unit_census_ignores_debian_build_tree_but_catches_duplicates(self):
        """Regression for #20573: make deb leaves debian/xpf/ in place."""
        with tempfile.TemporaryDirectory(prefix="xpf-day0-20573.") as td:
            root = Path(td)
            src = root / "scripts" / "image" / _UNIT_BASENAME
            src.parent.mkdir(parents=True)
            src.write_text("[Unit]\n", encoding="utf-8")
            (root / "debian").mkdir()
            (root / "debian" / ".gitignore").write_text(
                (_ROOT / "debian" / ".gitignore").read_text(encoding="utf-8"),
                encoding="utf-8",
            )
            # Retained dpkg-buildpackage tree from `make deb`.
            built = root / "debian" / "xpf" / "usr" / "lib" / "systemd" / "system" / _UNIT_BASENAME
            built.parent.mkdir(parents=True)
            built.write_text("[Unit]\n", encoding="utf-8")

            # Fallback (non-git) walk ignores debian/xpf/ and passes.
            self.assertEqual(
                find_day0_unit_sources(root),
                ["scripts/image/xpf-day0-config.service"],
            )

            # Real git worktree respecting debian/.gitignore ignores debian/xpf/.
            subprocess.run(["git", "-C", str(root), "init", "-q"], check=True)
            subprocess.run(
                ["git", "-C", str(root), "add",
                 "scripts/image/xpf-day0-config.service", "debian/.gitignore"],
                check=True,
            )
            self.assertEqual(
                find_day0_unit_sources(root),
                ["scripts/image/xpf-day0-config.service"],
            )

            # A genuine duplicate source unit must still be caught.
            dup = root / "etc" / "systemd" / "system" / _UNIT_BASENAME
            dup.parent.mkdir(parents=True)
            dup.write_text("[Unit]\n", encoding="utf-8")
            self.assertEqual(
                find_day0_unit_sources(root),
                [
                    "etc/systemd/system/xpf-day0-config.service",
                    "scripts/image/xpf-day0-config.service",
                ],
            )

    def test_validate_scenario_qemu_and_journal_consumers(self):
        src = _VALIDATE.read_text(encoding="utf-8")
        tree = ast.parse(src)
        harness = next(
            n for n in ast.walk(tree)
            if isinstance(n, ast.ClassDef) and n.name == "Harness"
        )
        fn = next(
            n for n in harness.body
            if isinstance(n, ast.FunctionDef) and n.name == "scenario_qemu"
        )

        # Confirm QEMU is launched with `-serial file:{serial}`.
        has_serial_flag = any(
            isinstance(n, ast.Constant) and n.value == "-serial"
            for n in ast.walk(fn)
        )
        has_serial_file = any(
            isinstance(n, ast.JoinedStr)
            and any(isinstance(v, ast.Constant) and v.value == "file:"
                    for v in n.values)
            for n in ast.walk(fn)
        )
        self.assertTrue(has_serial_flag, "scenario_qemu lost -serial flag")
        self.assertTrue(has_serial_file, "scenario_qemu lost file:{serial} arg")

        # Confirm the exact polled literals against `txt`.
        polled = set()
        for node in ast.walk(fn):
            if (isinstance(node, ast.Compare)
                    and len(node.ops) == 1
                    and isinstance(node.ops[0], ast.In)
                    and isinstance(node.left, ast.Constant)
                    and isinstance(node.left.value, str)
                    and isinstance(node.comparators[0], ast.Name)
                    and node.comparators[0].id == "txt"):
                polled.add(node.left.value)
        self.assertEqual(polled, {_ACCEPT_MARKER, _REJECT_MARKER})

        # Confirm Scenarios B/C still consume journald for the same unit.
        self.assertIn("journalctl -u xpf-day0-config", src)

    def _run_loader_try_device(self, xpfd_rc: int, xpfd_msg: str,
                               secret_canary: str) -> subprocess.CompletedProcess:
        with tempfile.TemporaryDirectory(prefix="xpf-day0-19432.") as td:
            root = Path(td)
            bin_dir = root / "bin"
            media_dir = root / "media" / "sr0"
            xpf_dir = root / "etc-xpf"
            run_dir = root / "run"
            mnt_dir = root / "mnt"
            for d in (bin_dir, media_dir, xpf_dir, run_dir, mnt_dir):
                d.mkdir(parents=True, exist_ok=True)

            _write_exec(bin_dir / "mount", _MOCK_MOUNT)
            _write_exec(bin_dir / "umount", _MOCK_UMOUNT)
            _write_exec(bin_dir / "install", _MOCK_INSTALL)
            _write_exec(bin_dir / "mktemp", _MOCK_MKTEMP)
            xpfd = bin_dir / "xpfd"
            _write_exec(
                xpfd,
                "#!/usr/bin/env bash\n"
                f"printf '%s\\n' {xpfd_msg!r}\n"
                f"exit {xpfd_rc}\n",
            )

            (media_dir / "xpf.conf").write_text(
                "system {\n"
                "    host-name xpf-qemu;\n"
                "}\n"
                "chassis {\n"
                "    cluster {\n"
                f'        authentication-key "{secret_canary}";\n'
                "    }\n"
                "}\n",
                encoding="utf-8",
            )

            env = dict(os.environ)
            env.update({
                "XPF_DAY0_SOURCE_ONLY": "1",
                "PATH": f"{bin_dir}:{env.get('PATH', '/usr/bin:/bin')}",
                "MOCK_MEDIA": str(root / "media"),
                "MOCK_RUN": str(run_dir),
            })
            script = (
                f'. "{_LOADER}"\n'
                f'XPF_DIR="{xpf_dir}"\n'
                f'STAMP="$XPF_DIR/.day0-config-applied"\n'
                f'REJECT_MARKER="$XPF_DIR/.day0-config-rejected"\n'
                f'MNT="{mnt_dir}"\n'
                f'XPFD="{xpfd}"\n'
                'try_device /dev/sr0\n'
            )
            return subprocess.run(
                ["bash", "-c", script],
                env=env,
                capture_output=True,
                text=True,
                timeout=30,
            )

    def test_real_loader_accept_emits_marker_on_stdout_without_leaking_secret(self):
        secret = "SUPER-SECRET-DAY0-PSK-CANARY-19432-ACCEPT"
        res = self._run_loader_try_device(
            xpfd_rc=0,
            xpfd_msg="PASS /run/xpf-day0-conf (strict commit-check)",
            secret_canary=secret,
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn(_ACCEPT_MARKER, res.stdout)
        self.assertNotIn(secret, res.stdout)
        self.assertNotIn(secret, res.stderr)

    def test_real_loader_reject_emits_marker_on_stderr_without_leaking_secret(self):
        secret = "SUPER-SECRET-DAY0-PSK-CANARY-19432-REJECT"
        res = self._run_loader_try_device(
            xpfd_rc=2,
            xpfd_msg="FAIL /run/xpf-day0-conf: syntax error at line 1",
            secret_canary=secret,
        )
        self.assertEqual(res.returncode, 1)
        self.assertIn(_REJECT_MARKER, res.stderr)
        self.assertNotIn(secret, res.stdout)
        self.assertNotIn(secret, res.stderr)


if __name__ == "__main__":
    unittest.main()
