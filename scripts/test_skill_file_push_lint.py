#!/usr/bin/env python3
"""Regression tests for the Claude and Codex skill binary-push lint."""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent / "lib"))
from load_subject import load_subject  # noqa: E402

_LINT = Path(__file__).resolve().parent / "skill_file_push_lint.py"
_MOD = load_subject("skill_file_push_lint", _LINT)
findings = _MOD.findings


def _seed_clean_skills(root: Path) -> None:
    for rel in (".claude/skills/clean/SKILL.md", ".codex/skills/clean/SKILL.md"):
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text("# Clean skill\n./test/incus/cluster-setup.sh deploy all\n", encoding="utf-8")


class SkillFilePushLintTest(unittest.TestCase):
    def test_flags_manual_binary_push_in_claude_skill(self):
        with tempfile.TemporaryDirectory(prefix="skill-file-push-lint-") as directory:
            root = Path(directory)
            _seed_clean_skills(root)
            skill = root / ".claude" / "skills" / "unsafe" / "SKILL.md"
            skill.parent.mkdir(parents=True)
            skill.write_text(
                "# Unsafe steps\nincus file push binary target\n", encoding="utf-8"
            )

            self.assertEqual(
                findings(root),
                [".claude/skills/unsafe/SKILL.md:2: incus file push binary target"],
            )

    def test_flags_manual_binary_push_in_codex_skill_and_helper_scripts(self):
        with tempfile.TemporaryDirectory(prefix="skill-file-push-lint-") as directory:
            root = Path(directory)
            _seed_clean_skills(root)
            md_skill = root / ".codex" / "skills" / "unsafe" / "SKILL.md"
            md_skill.parent.mkdir(parents=True)
            md_skill.write_text(
                "# Unsafe Codex steps\nincus file push xpfd loss:xpf-userspace-fw0/tmp/\n",
                encoding="utf-8",
            )
            sh_helper = root / ".codex" / "skills" / "unsafe" / "scripts" / "push.sh"
            sh_helper.parent.mkdir(parents=True)
            sh_helper.write_text(
                "#!/usr/bin/env bash\nincus file push ./xpfd loss:xpf-userspace-fw0/usr/local/sbin/xpfd\n",
                encoding="utf-8",
            )

            self.assertEqual(
                findings(root),
                [
                    ".codex/skills/unsafe/SKILL.md:2: incus file push xpfd loss:xpf-userspace-fw0/tmp/",
                    ".codex/skills/unsafe/scripts/push.sh:2: incus file push ./xpfd loss:xpf-userspace-fw0/usr/local/sbin/xpfd",
                ],
            )

    def test_flags_global_flags_and_multiline_continuations(self):
        with tempfile.TemporaryDirectory(prefix="skill-file-push-lint-") as directory:
            root = Path(directory)
            _seed_clean_skills(root)
            script = root / ".codex" / "skills" / "evasion" / "scripts" / "deploy.sh"
            script.parent.mkdir(parents=True)
            script.write_text(
                "#!/usr/bin/env bash\n"
                "echo ok\n"
                "incus --project loss file push ./xpfd fw0/tmp/\n"
                "incus -q --project=loss file push ./xpfd fw1/tmp/\n"
                "incus \\\n"
                "  --project loss \\\n"
                "  file push ./xpfd fw0/tmp/\n",
                encoding="utf-8",
            )

            self.assertEqual(
                findings(root),
                [
                    ".codex/skills/evasion/scripts/deploy.sh:3: incus --project loss file push ./xpfd fw0/tmp/",
                    ".codex/skills/evasion/scripts/deploy.sh:4: incus -q --project=loss file push ./xpfd fw1/tmp/",
                    ".codex/skills/evasion/scripts/deploy.sh:5: incus  --project loss  file push ./xpfd fw0/tmp/",
                ],
            )

    def test_flags_missing_and_empty_skill_directories(self):
        with tempfile.TemporaryDirectory(prefix="skill-file-push-lint-") as directory:
            root = Path(directory)
            self.assertEqual(
                findings(root),
                [
                    ".claude/skills: skills directory is missing",
                    ".codex/skills: skills directory is missing",
                ],
            )

            # Only .claude/skills present, and empty -> flags empty .claude + missing .codex
            (root / ".claude" / "skills").mkdir(parents=True)
            self.assertEqual(
                findings(root),
                [
                    ".claude/skills: no skill files found",
                    ".codex/skills: skills directory is missing",
                ],
            )

            # Only .codex/skills populated, .claude/skills missing -> flags missing .claude only
            (root / ".claude" / "skills").rmdir()
            codex_file = root / ".codex" / "skills" / "ok" / "SKILL.md"
            codex_file.parent.mkdir(parents=True)
            codex_file.write_text("# clean\n", encoding="utf-8")
            self.assertEqual(
                findings(root),
                [".claude/skills: skills directory is missing"],
            )

            # Both exist, .claude populated, .codex empty -> flags empty .codex
            claude_file = root / ".claude" / "skills" / "ok" / "SKILL.md"
            claude_file.parent.mkdir(parents=True)
            claude_file.write_text("# clean\n", encoding="utf-8")
            codex_file.unlink()
            self.assertEqual(
                findings(root),
                [".codex/skills: no skill files found"],
            )

    def test_all_shipped_skill_files_are_clean(self):
        self.assertEqual(findings(), [])


if __name__ == "__main__":
    unittest.main()
