#!/usr/bin/env python3
"""Guard the `#DEBHELPER#` token placement in debian/ maintainer scripts.

debhelper substitutes EVERY occurrence of the literal `#DEBHELPER#` in a
maintainer script with a generated shell snippet. The token therefore has
to sit alone on its own line, at the point where that snippet belongs. A
token that appears mid-line — including inside a prose comment — is still
substituted, so the generated block is spliced into the middle of the
script and whatever followed the token on that line is left behind as a
top-level command.

That is exactly what happened in debian/xpf.postinst (#1964, 723427b1e):

    # Seed the versioned runtime layout BEFORE #DEBHELPER# starts

became the dh_installsystemd block followed by a bare line ` starts`, so
the built package's postinst died on a fresh install with

    /var/lib/dpkg/info/xpf.postinst: 148: starts: not found
    dpkg: error processing package xpf (--configure):
     ... postinst maintainer script subprocess failed with exit status 127

which aborted `apt-get install ./xpf_*.deb` and, with it, every appliance
bake. Found by running a real bake for #1926.

RED on revert: put `#DEBHELPER#` back inside the comment on
debian/xpf.postinst:48 and test_token_is_alone_on_its_line fails.
"""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

_TOKEN = "#DEBHELPER#"
_DEBIAN = Path(__file__).resolve().parents[1] / "debian"
# Maintainer scripts debhelper post-processes. `.debhelper` files are
# debhelper's own generated fragments, not sources — skip them.
_SUFFIXES = (".postinst", ".preinst", ".postrm", ".prerm", ".config")
# Maintainer scripts that rely on dh_installsystemd / debhelper autoscripts
# (#20572: xpf.prerm carries the stop-on-remove hook).
_REQUIRED_TOKEN_SCRIPTS = ("xpf.postinst", "xpf.preinst", "xpf.postrm", "xpf.prerm")


def _maintainer_scripts(debian_dir: Path = _DEBIAN) -> list[Path]:
    return sorted(
        p for p in debian_dir.iterdir()
        if p.is_file()
        and p.suffix in _SUFFIXES
        and not p.name.endswith(".debhelper")
    )


def _find_missing_required_tokens(
    debian_dir: Path = _DEBIAN,
    required: tuple[str, ...] = _REQUIRED_TOKEN_SCRIPTS,
) -> list[str]:
    problems: list[str] = []
    for name in required:
        path = debian_dir / name
        if not path.is_file():
            problems.append(f"{name} is missing under {debian_dir}")
            continue
        n = path.read_text(encoding="utf-8").count(_TOKEN)
        if n != 1:
            problems.append(f"{name} has {n} {_TOKEN} tokens, want 1")
    return problems


class DebhelperTokenPlacementTests(unittest.TestCase):
    def test_scripts_found(self):
        """Fail loudly rather than pass vacuously if the layout moves."""
        scripts = _maintainer_scripts()
        self.assertTrue(scripts, f"no maintainer scripts found under {_DEBIAN}")
        names = {p.name for p in scripts}
        self.assertIn("xpf.postinst", names,
                      f"xpf.postinst missing from {sorted(names)}")

    def test_token_is_alone_on_its_line(self):
        """Every `#DEBHELPER#` must be the entire (stripped) line.

        Anything else — a prose mention, a trailing word, a leading
        comment marker — gets substituted in place and corrupts the script.
        """
        for path in _maintainer_scripts():
            for lineno, line in enumerate(path.read_text().splitlines(), 1):
                if _TOKEN not in line:
                    continue
                self.assertEqual(
                    line.strip(), _TOKEN,
                    f"{path.name}:{lineno} has {_TOKEN} embedded in a line; "
                    f"debhelper substitutes it in place and leaves the rest "
                    f"of the line as executable shell. Line: {line!r}")

    def test_token_present_where_required(self):
        """postinst/preinst/postrm/prerm must each carry exactly one token.

        Guards the inverse mistake: deleting the token to satisfy the
        placement rule would silently drop the generated systemd handling
        (including the dh_installsystemd stop-on-remove hook in prerm).
        """
        problems = _find_missing_required_tokens(_DEBIAN)
        self.assertEqual(problems, [], "; ".join(problems))

    def test_deleting_required_token_fails_guard(self):
        """Counterfactual check (#20572): deleting any required token fails."""
        for victim in _REQUIRED_TOKEN_SCRIPTS:
            with tempfile.TemporaryDirectory(prefix="xpf-debhelper-20572.") as td:
                tmp_debian = Path(td)
                for name in _REQUIRED_TOKEN_SCRIPTS:
                    text = (_DEBIAN / name).read_text(encoding="utf-8")
                    if name == victim:
                        text = text.replace(_TOKEN, "")
                    (tmp_debian / name).write_text(text, encoding="utf-8")
                problems = _find_missing_required_tokens(tmp_debian)
                self.assertEqual(
                    len(problems), 1,
                    f"expected 1 failure when stripping {victim}, got {problems}",
                )
                self.assertIn(victim, problems[0])
                self.assertIn("has 0 #DEBHELPER# tokens", problems[0])


if __name__ == "__main__":
    unittest.main()
