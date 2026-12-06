#!/usr/bin/env python3
"""Guard: `run-selftests.sh` (`SH_SCRIPTS`) and `ci_tooling_check.sh`
(`SHELLCHECK_FILES`) cover every shell script under `scripts/image/`
recursively (#6499, #19541).

`scripts/run-selftests.sh` and `scripts/ci_tooling_check.sh` both carry
HAND-ENUMERATED shell-lint lists (`SH_SCRIPTS` and `SHELLCHECK_FILES`).
A hand enumeration drifts silently: a script gets added to the image
surface, nobody remembers the lists, and a shipped production script —
installed into the `.deb` or baked image — never gets so much as a parse
check or `shellcheck` run.

* `#6499` originally caught `scripts/image/xpf-kernel-promote`, but its
  guard globbed only `IMAGE_DIR.glob("xpf-*")` (non-recursive,
  prefix-filtered) and checked only `SH_SCRIPTS`.
* `#19541` caught the residual: `scripts/image/grub.d/09_xpf` (shipped
  to `/etc/grub.d/09_xpf` by both `debian/rules` and `bake.py`, executed
  by every `update-grub`) was absent from BOTH `SH_SCRIPTS` and
  `SHELLCHECK_FILES`, while `scripts/image/incus-agent-setup` was
  covered only by manual listing because neither matched `xpf-*`.

Two directions, because both lists can rot both ways:

  * an image shell script MISSING from `SH_SCRIPTS` or
    `SHELLCHECK_FILES` — no parse-check or shellcheck lint at all;
  * a listed path that no longer EXISTS — `run-selftests.sh` does
    `[ -f "$s" ] || continue`, so a renamed or deleted script makes its
    lint leg silently vanish without a word in the summary line.

SCOPE — SHELL scripts only (recursively under `scripts/image/`,
excluding `__pycache__`, hidden paths, and editor backups). A regular
file counts as a shell script when its suffix is `.sh` or `.bash`, or
its `#!` interpreter basename (resolving `env`, flags, and `KEY=VAL`
prefixes) is in `{"sh", "bash", "dash"}` — the shells supported by both
`run-selftests.sh` and ShellCheck v0.11.0. Python scripts, systemd
units, udev rules, and unsupported shells (`zsh`/`ksh`) are excluded.

This is NOT #7296 (which guards *execution* discovery of shell
self-tests in `run-selftests.sh` §4). This guard covers the shell-lint
lists `SH_SCRIPTS` and `SHELLCHECK_FILES`.
"""

from __future__ import annotations

import re
import shlex
import subprocess
import tempfile
import unittest
from pathlib import Path, PurePosixPath

ROOT = Path(__file__).resolve().parent.parent
RUNNER = ROOT / "scripts" / "run-selftests.sh"
CI_TOOLING = ROOT / "scripts" / "ci_tooling_check.sh"
IMAGE_DIR = ROOT / "scripts" / "image"

_BINPRM_BUF_SIZE = 256
_SUPPORTED_SHELLS = frozenset({"sh", "bash", "dash"})
_SHELL_SUFFIXES = frozenset({".sh", ".bash"})
_IGNORED_SUFFIXES = frozenset({".pyc", ".pyo", ".orig", ".bak"})
_ENV_FLAGS_WITH_ARG = frozenset({"-u", "--unset", "-C", "--chdir", "-P", "-a", "--argv0"})


def _parse_shell_list(path: Path, var_name: str) -> list[str]:
    """Extract whitespace-separated entries from the single `<VAR>=\"\\n...\\n\"` block."""
    text = path.read_text(encoding="utf-8")
    assignments = re.findall(
        rf"^[ \t]*{re.escape(var_name)}=",
        text,
        re.MULTILINE,
    )
    matches = re.findall(
        rf'^{re.escape(var_name)}="\n(.*?)\n"$',
        text,
        re.MULTILINE | re.DOTALL,
    )
    if not assignments or not matches:
        raise ValueError(f"could not locate {var_name} block in {path}")
    if len(assignments) != 1 or len(matches) != 1:
        raise ValueError(
            f"expected exactly 1 {var_name}= assignment in {path}, "
            f"found {len(assignments)} assignment(s) and {len(matches)} block(s)"
        )
    return matches[0].split()


def _sh_scripts(runner: Path = RUNNER) -> list[str]:
    """The paths listed in run-selftests.sh's SH_SCRIPTS block."""
    return _parse_shell_list(runner, "SH_SCRIPTS")


def _ci_shellcheck_files(ci_script: Path = CI_TOOLING) -> list[str]:
    """The paths listed in ci_tooling_check.sh's SHELLCHECK_FILES block."""
    return _parse_shell_list(ci_script, "SHELLCHECK_FILES")


def _shebang_interpreter(first_line: str) -> str | None:
    """Return the resolved interpreter basename from a `#!` line, or None."""
    if not first_line.startswith("#!"):
        return None
    body = first_line[2:].strip()
    if not body:
        return None
    try:
        tokens = shlex.split(body, comments=False)
    except ValueError:
        tokens = body.split()
    if not tokens:
        return None
    interp = PurePosixPath(tokens[0]).name
    if interp != "env":
        return interp

    # Resolve `/usr/bin/env [flags...] [KEY=VAL...] <cmd> [args...]`.
    i = 1
    parsing_opts = True
    while i < len(tokens):
        tok = tokens[i]
        if parsing_opts:
            if tok == "--":
                parsing_opts = False
                i += 1
                continue
            if tok in ("-S", "--split-string"):
                i += 1
                if i < len(tokens):
                    # Handle `-S "bash -eu"` where shlex kept the quoted string together.
                    split_rest = tokens[i].split()
                    tokens = tokens[:i] + split_rest + tokens[i + 1 :]
                continue
            if tok.startswith("-S") and len(tok) > 2:
                rest = tok[2:].split()
                tokens = tokens[:i] + rest + tokens[i + 1 :]
                continue
            if tok.startswith("--split-string="):
                rest = tok.split("=", 1)[1].split()
                tokens = tokens[:i] + rest + tokens[i + 1 :]
                continue
            if tok in _ENV_FLAGS_WITH_ARG:
                i += 2
                continue
            if tok.startswith("-"):
                i += 1
                continue
            parsing_opts = False
        if "=" in tok and not tok.startswith("="):
            i += 1
            continue
        return PurePosixPath(tok).name
    return None


def _is_shell_script(path: Path) -> bool:
    """True when `path` is a regular `.sh`/`.bash` file or has a supported shell shebang."""
    if not path.is_file():
        return False
    if path.suffix in _SHELL_SUFFIXES:
        return True
    with path.open("rb") as fh:
        first = fh.readline(_BINPRM_BUF_SIZE).decode("utf-8", "replace")
    return _shebang_interpreter(first) in _SUPPORTED_SHELLS


def _image_shell_scripts(
    root: Path = ROOT,
    image_dir: Path | None = None,
) -> list[str]:
    """Every shell script recursively under `scripts/image/` (any prefix/subdir)."""
    target_dir = image_dir if image_dir is not None else (root / "scripts" / "image")
    out: list[str] = []
    for p in sorted(target_dir.rglob("*")):
        rel_parts = p.relative_to(target_dir).parts
        if "__pycache__" in rel_parts or any(part.startswith(".") for part in rel_parts):
            continue
        if p.suffix in _IGNORED_SUFFIXES or p.name.endswith("~"):
            continue
        if not p.is_file():
            continue
        if not _is_shell_script(p):
            continue
        out.append(p.relative_to(root).as_posix())
    return out


def _missing_from_list(discovered: list[str], listed: list[str]) -> list[str]:
    listed_set = set(listed)
    return [p for p in discovered if p not in listed_set]


def _duplicates(items: list[str]) -> list[str]:
    seen: set[str] = set()
    dups: list[str] = []
    for item in items:
        if item in seen and item not in dups:
            dups.append(item)
        seen.add(item)
    return dups


class LintListCoverageTests(unittest.TestCase):
    def test_the_sh_scripts_block_is_parseable_and_unique(self):
        # A guard that cannot find the list would pass vacuously over an empty
        # set — the worst outcome, since it argues against re-examining it.
        listed = _sh_scripts()
        self.assertGreater(
            len(listed),
            5,
            "SH_SCRIPTS parsed to almost nothing — the guard is reading the "
            "wrong thing and would pass vacuously",
        )
        self.assertEqual(
            _duplicates(listed),
            [],
            f"duplicate paths in scripts/run-selftests.sh SH_SCRIPTS: {_duplicates(listed)}",
        )

    def test_the_ci_shellcheck_files_block_is_parseable_and_unique(self):
        listed = _ci_shellcheck_files()
        self.assertGreater(
            len(listed),
            5,
            "SHELLCHECK_FILES parsed to almost nothing — the guard is reading "
            "the wrong thing and would pass vacuously",
        )
        self.assertEqual(
            _duplicates(listed),
            [],
            "duplicate paths in scripts/ci_tooling_check.sh SHELLCHECK_FILES: "
            f"{_duplicates(listed)}",
        )

    def test_the_image_shell_scan_finds_nested_and_non_xpf_scripts(self):
        found = _image_shell_scripts()
        self.assertGreaterEqual(
            len(found),
            7,
            "recursive scripts/image/ shell scan found fewer scripts than "
            f"expected (got {found})",
        )
        # Positive controls preventing regression back to `glob("xpf-*")`:
        # nested subdir (grub.d/09_xpf, #19541), non-xpf- top-level
        # (incus-agent-setup), and original #6499 subject (xpf-kernel-promote).
        for required in (
            "scripts/image/grub.d/09_xpf",
            "scripts/image/incus-agent-setup",
            "scripts/image/xpf-kernel-promote",
        ):
            self.assertIn(
                required,
                found,
                f"positive control {required} missing from recursive image "
                f"shell scan (got {found})",
            )

    def test_every_image_shell_script_is_in_run_selftests_sh_scripts(self):
        missing = _missing_from_list(_image_shell_scripts(), _sh_scripts())
        self.assertEqual(
            missing,
            [],
            "these scripts/image/ shell scripts are NOT in run-selftests.sh's "
            "SH_SCRIPTS lint list, so `make selftest` never parse-checks or "
            f"shellchecks them: {missing}. Add them to SH_SCRIPTS in "
            "scripts/run-selftests.sh.",
        )

    def test_every_image_shell_script_is_in_ci_tooling_shellcheck_files(self):
        missing = _missing_from_list(_image_shell_scripts(), _ci_shellcheck_files())
        self.assertEqual(
            missing,
            [],
            "these scripts/image/ shell scripts are NOT in ci_tooling_check.sh's "
            "SHELLCHECK_FILES list, so CI shellcheck never lints them: "
            f"{missing}. Add them to SHELLCHECK_FILES in "
            "scripts/ci_tooling_check.sh.",
        )

    def test_every_listed_sh_script_still_exists(self):
        # run-selftests.sh skips a missing path silently (`[ -f "$s" ] || continue`),
        # so a rename deletes a lint leg without a single word in the output.
        gone = [p for p in _sh_scripts() if not (ROOT / p).is_file()]
        self.assertEqual(
            gone,
            [],
            "these paths are in SH_SCRIPTS but do not exist, so their lint "
            f"legs silently vanish (`[ -f \"$s\" ] || continue`): {gone}",
        )

    def test_every_listed_ci_shellcheck_file_still_exists(self):
        gone = [p for p in _ci_shellcheck_files() if not (ROOT / p).is_file()]
        self.assertEqual(
            gone,
            [],
            "these paths are in SHELLCHECK_FILES (scripts/ci_tooling_check.sh) "
            f"but do not exist on disk: {gone}",
        )

    def test_shipped_grub_09_xpf_parses_under_posix_sh(self):
        script = ROOT / "scripts" / "image" / "grub.d" / "09_xpf"
        self.assertTrue(script.is_file(), f"expected {script} to exist")
        res = subprocess.run(
            ["sh", "-n", str(script)],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(
            res.returncode,
            0,
            f"sh -n {script} failed (rc={res.returncode}): {res.stderr}",
        )
        self.assertEqual(res.stderr, "", f"unexpected stderr from sh -n: {res.stderr}")

    def test_shebang_parser_accepts_supported_shells_and_rejects_false_positives(self):
        supported = {
            "#!/bin/sh\n": "sh",
            "#!/bin/sh -e\n": "sh",
            "#! /bin/sh\n": "sh",
            "#!/usr/bin/env sh\n": "sh",
            "#!/usr/bin/env bash\n": "bash",
            "#!/usr/bin/env -S bash -eu\n": "bash",
            '#!/usr/bin/env -S "bash -eu"\n': "bash",
            "#!/usr/bin/env -i PATH=/bin bash\n": "bash",
            "#!/usr/bin/env -u FOO -- sh\n": "sh",
            "#!/bin/dash\n": "dash",
        }
        for line, want in supported.items():
            got = _shebang_interpreter(line)
            self.assertEqual(got, want, f"for {line!r}: got {got!r}, want {want!r}")
            self.assertIn(got, _SUPPORTED_SHELLS)

        rejected = [
            "#!/opt/sh/bin/python3\n",
            "#!/usr/bin/env sh-wrapper\n",
            "#!/usr/local/bin/my-sh-tool\n",
            "#!/usr/bin/env python3 # bash helper\n",
            "#!/bin/zsh\n",
            "#!/usr/bin/env ksh\n",
            "#!/usr/bin/env\n",
            "# plain comment mentioning sh\n",
            "",
        ]
        for line in rejected:
            got = _shebang_interpreter(line)
            self.assertNotIn(
                got,
                _SUPPORTED_SHELLS,
                f"non-supported shebang {line!r} unexpectedly resolved to {got!r}",
            )

    def test_discovery_finds_nested_non_xpf_and_dot_sh_and_ignores_non_shell(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            img = root / "scripts" / "image"
            files = {
                "xpf-unit": "#!/bin/sh\necho ok\n",
                "non-xpf-helper": "#!/usr/bin/env bash\necho ok\n",
                "grub.d/99_extra": "#!/bin/sh\necho ok\n",
                "deep/nested/hook": "#!/bin/dash\necho ok\n",
                "no-shebang.sh": "echo ok\n",
                "no-shebang.bash": "echo ok\n",
                "tool.py": "#!/usr/bin/env python3\nprint('ok')\n",
                "sh-in-dir-path": "#!/opt/sh/bin/python3\nprint('ok')\n",
                "sh-wrapper": "#!/usr/bin/env sh-wrapper\necho ok\n",
                "zsh-script": "#!/bin/zsh\necho unsupported\n",
                "unit.service": "[Unit]\nDescription=test\n",
                "99-udev.rules": "# udev rule\n",
                "README": "plain documentation\n",
                "__pycache__/cached.sh": "#!/bin/sh\necho ignored\n",
                ".hidden.sh": "#!/bin/sh\necho ignored\n",
                ".hidden-dir/script.sh": "#!/bin/sh\necho ignored\n",
                "backup.sh~": "#!/bin/sh\necho ignored\n",
                "backup.sh.bak": "#!/bin/sh\necho ignored\n",
                "backup.sh.orig": "#!/bin/sh\necho ignored\n",
            }
            for rel, content in files.items():
                p = img / rel
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text(content, encoding="utf-8")
            # A directory ending in .sh must not be mistaken for a shell file.
            (img / "dir.sh").mkdir()

            found = _image_shell_scripts(root=root, image_dir=img)
            self.assertEqual(
                found,
                [
                    "scripts/image/deep/nested/hook",
                    "scripts/image/grub.d/99_extra",
                    "scripts/image/no-shebang.bash",
                    "scripts/image/no-shebang.sh",
                    "scripts/image/non-xpf-helper",
                    "scripts/image/xpf-unit",
                ],
            )
            self.assertFalse(_is_shell_script(img / "dir.sh"))

    def test_omitting_grub_09_xpf_from_either_list_is_caught(self):
        # Mutate temp copies of the real scripts and re-parse them end-to-end
        # through _sh_scripts / _ci_shellcheck_files so parser + coverage both
        # get falsifiability coverage.
        discovered = _image_shell_scripts()
        target = "scripts/image/grub.d/09_xpf"
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            for name, src, parser in (
                ("SH_SCRIPTS", RUNNER, _sh_scripts),
                ("SHELLCHECK_FILES", CI_TOOLING, _ci_shellcheck_files),
            ):
                orig_lines = src.read_text(encoding="utf-8").splitlines(keepends=True)
                mutated = [ln for ln in orig_lines if ln.strip() != target]
                self.assertEqual(
                    len(mutated),
                    len(orig_lines) - 1,
                    f"expected exactly one {target} line in {src}",
                )
                copy_path = tmp_dir / src.name
                copy_path.write_text("".join(mutated), encoding="utf-8")
                parsed = parser(copy_path)
                self.assertEqual(
                    _missing_from_list(discovered, parsed),
                    [target],
                    f"removing {target} from {name} must fail coverage check",
                )

    def test_parse_shell_list_and_duplicates_edge_cases(self):
        self.assertEqual(_duplicates(["a", "b", "a", "c", "b", "a"]), ["a", "b"])
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)

            # POSIX IFS word-splitting handles multiple entries on a single line.
            multi_per_line = tmp_dir / "multi.sh"
            multi_per_line.write_text('SH_SCRIPTS="\na.sh b.sh\nc.sh\n"\n', encoding="utf-8")
            self.assertEqual(_sh_scripts(multi_per_line), ["a.sh", "b.sh", "c.sh"])

            # Missing block raises ValueError.
            missing = tmp_dir / "missing.sh"
            missing.write_text("#!/bin/sh\necho hi\n", encoding="utf-8")
            with self.assertRaises(ValueError):
                _sh_scripts(missing)

            # Duplicate / appended assignment raises ValueError.
            appended = tmp_dir / "appended.sh"
            appended.write_text(
                'SH_SCRIPTS="\na.sh\n"\nSH_SCRIPTS="$SH_SCRIPTS b.sh"\n',
                encoding="utf-8",
            )
            with self.assertRaises(ValueError):
                _sh_scripts(appended)

            two_blocks = tmp_dir / "two_blocks.sh"
            two_blocks.write_text(
                'SH_SCRIPTS="\na.sh\n"\nSH_SCRIPTS="\nb.sh\n"\n',
                encoding="utf-8",
            )
            with self.assertRaises(ValueError):
                _sh_scripts(two_blocks)


if __name__ == "__main__":
    unittest.main()
