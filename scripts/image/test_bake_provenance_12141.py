#!/usr/bin/env python3
"""#12141/#12158: package and bake identities cover the complete build input."""

from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "lib"))
from load_subject import load_subject  # noqa: E402

_HERE = Path(__file__).resolve().parent
_REPO = _HERE.parent.parent
bake = load_subject("xpf_bake_provenance", _HERE / "bake.py")


class BuildProvenanceTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="xpf-provenance-12141-")
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        (self.root / "cmd/xpfd").mkdir(parents=True)
        (self.root / "cmd/cli").mkdir(parents=True)
        (self.root / "cmd/xpf-cni").mkdir(parents=True)
        (self.root / "pkg/dataplane").mkdir(parents=True)
        (self.root / "scripts/image").mkdir(parents=True)
        (self.root / "docs").mkdir()
        (self.root / "debian").mkdir()
        (self.root / "go.mod").write_text("module fixture.local/xpf\n\ngo 1.24\n")
        (self.root / ".gitignore").write_bytes(
            (_REPO / ".gitignore").read_bytes() + b"\n/pkg/generated/\n")
        (self.root / "debian/.gitignore").write_bytes(
            (_REPO / "debian/.gitignore").read_bytes())
        (self.root / "pkg/app.go").write_text(
            'package pkg\nimport _ "fixture.local/xpf/pkg/dataplane"\nvar Value = 1\n')
        (self.root / "pkg/dataplane/base.go").write_text(
            "package dataplane\nvar Base = 1\n")
        (self.root / "cmd/xpfd/main.go").write_text(
            'package main\nimport "fixture.local/xpf/pkg"\nfunc main() { _ = pkg.Value }\n')
        (self.root / "cmd/cli/main.go").write_text(
            'package main\nimport "fmt"\nvar injected = "clean"\n'
            'func main() { fmt.Print(injected) }\n')
        (self.root / "cmd/xpf-cni/main.go").write_text(
            'package main\nimport "fmt"\nvar cniTag = "clean"\n'
            'func main() { fmt.Print(cniTag) }\n')
        (self.root / "scripts/image/build_provenance.py").write_bytes(
            (_HERE / "build_provenance.py").read_bytes())
        (self.root / "scripts/image/validate-build-metadata.py").write_bytes(
            (_HERE / "validate-build-metadata.py").read_bytes())
        (self.root / "scripts/check-changelog-18178.sh").write_bytes(
            (_REPO / "scripts/check-changelog-18178.sh").read_bytes())
        (self.root / "debian/changelog").write_bytes(
            (_REPO / "debian/changelog").read_bytes())
        makefile = (_REPO / "Makefile").read_text(encoding="utf-8")
        makefile += (
            "\n.PHONY: provenance-test-dirty\n"
            "provenance-test-dirty:\n"
            "\t@printf '%s' '$(DEB_GIT_DIRTY)'\n"
        )
        (self.root / "Makefile").write_text(makefile)
        self.git("init", "-q")
        self.git("config", "user.name", "Provenance Test")
        self.git("config", "user.email", "provenance@example.invalid")
        self.git("add", ".")
        self.git("commit", "-qm", "fixture base")

    def git(self, *args, check=True):
        return subprocess.run(
            ["git", "-C", str(self.root), *args], check=check,
            capture_output=True, text=True)

    def probe_env(self):
        return {
            **os.environ,
            "GOFLAGS": "",
            "GOWORK": "off",
            "GOCACHE": str(self.root / ".gocache"),
        }

    def make_suffix(self):
        return subprocess.check_output(
            ["make", "-s", "--no-print-directory", "-C", str(self.root),
             "provenance-test-dirty"], text=True, env=self.probe_env())

    def make_test_deb(self, version):
        package_tmp = tempfile.TemporaryDirectory(prefix="xpf-deb-fixture-")
        self.addCleanup(package_tmp.cleanup)
        package = Path(package_tmp.name)
        control = package / "DEBIAN"
        control.mkdir()
        control.chmod(0o755)
        commit = self.git("rev-parse", "HEAD").stdout.strip()
        describe = self.git("describe", "--tags", "--always", "HEAD").stdout.strip()
        staged = package / "usr/local/share/xpf/staged"
        staged.mkdir(parents=True)
        xpfd = staged / "xpfd"
        xpfd.write_text(
            f"#!/bin/sh\necho 'xpfd {describe} (commit {commit[:7]}, built fixture)'\n")
        xpfd.chmod(0o755)
        (control / "control").write_text(
            f"Package: xpf\nVersion: {version}\nArchitecture: amd64\n"
            "Maintainer: fixture\nDescription: fixture package\n")
        deb_dir = self.root / "dist-deb"
        deb_dir.mkdir(exist_ok=True)
        deb = deb_dir / f"xpf_{version}_amd64.deb"
        subprocess.run(["dpkg-deb", "-b", str(package), str(deb)],
                       check=True, capture_output=True)
        return deb

    def run_bake_main(self, argv, *, mutate_on_build=False, keyring_text=None,
                      keyring_error=False, signing=False,
                      allow_placeholder=False):
        root = self.root
        here = root / "scripts/image"
        copied = []

        def fake_run(command, **kwargs):
            if command[0] == "dpkg-deb":
                return subprocess.run(command, check=True, **kwargs)
            if command[0] == "make":
                if mutate_on_build:
                    with (root / "pkg/app.go").open("a") as source:
                        source.write("\nvar BuildMutation = 12141\n")
                return subprocess.CompletedProcess(command, 0)
            if command[0] == "qemu-img":
                Path(command[-2]).write_bytes(b"work disk")
            elif command[0] == "virt-resize":
                Path(command[-1]).write_bytes(b"resized disk")
            elif command[0] == "virt-customize":
                copied.extend(command)
            elif command[0] == "virt-sparsify":
                Path(command[-1]).write_bytes(b"qcow data")
            elif command[0] == "tar":
                return subprocess.run(command, check=True, **kwargs)
            elif command[0] != "virt-sysprep":
                raise AssertionError(f"unexpected bake command: {command}")
            return subprocess.CompletedProcess(command, 0)

        if keyring_text is None:
            keyring_text = ("-----BEGIN PGP PUBLIC KEY BLOCK-----\n"
                            "fixture archive key\n"
                            "-----END PGP PUBLIC KEY BLOCK-----\n")

        def fake_out_text(command):
            if command[0] == "virt-filesystems":
                return "/dev/sda1 1 ext4\n"
            if command[0] == "virt-cat":
                if command[-1] == bake.sign.ARCHIVE_KEYRING_GUEST_PATH:
                    if keyring_error:
                        raise subprocess.CalledProcessError(
                            1, command, stderr="keyring file is missing")
                    return keyring_text
                return ("# xpf appliance image inventory\n"
                        "guest_kernel: 6.18.0-fixture\npackages:\n"
                        + "".join(f"p{i}=1\n" for i in range(60)))
            return subprocess.run(
                command, check=True, capture_output=True, text=True).stdout

        cache = root / "cache"
        environment = self.probe_env()
        environment.update({
            "XDG_CACHE_HOME": str(cache),
            "XPF_SIGN_SECKEY": "/tmp/fixture.seckey" if signing else "",
            "XPF_ALLOW_PLACEHOLDER_KEYRING": (
                "1" if allow_placeholder else ""),
        })
        with (
            mock.patch.object(bake, "ROOT", str(root)),
            mock.patch.object(bake, "HERE", str(here)),
            mock.patch.object(bake, "fetch_base", return_value=(
                "26.04", "https://example.invalid", "ubuntu.img",
                str(root / "base.img"), "0" * 64, True)),
            mock.patch.object(bake, "out_text", side_effect=fake_out_text),
            mock.patch.object(bake, "run", side_effect=fake_run),
            mock.patch.object(bake, "require", return_value=None),
            mock.patch.object(bake, "ensure_memlock", return_value=None),
            mock.patch.object(bake, "validation_gate_step", return_value=True),
            mock.patch.dict(os.environ, environment, clear=True),
            mock.patch.object(bake.sys, "argv", argv),
        ):
            result = bake.main()
        return result, copied

    def assert_dirty_parity(self, dirty):
        commit = self.git(
            "rev-parse", "--short=12", "HEAD").stdout.strip()
        expected = f"0.0.1+g{commit}"
        if dirty:
            expected += ".dirty"
        with mock.patch.dict(os.environ, self.probe_env(), clear=True):
            self.assertEqual(bake.deb_version_for_head(str(self.root)), expected)
            self.assertEqual(self.make_suffix(), ".dirty" if dirty else "")

    def test_build_ctl_pins_go_flags_ldflags_12546(self):
        def build_ctl(goflags):
            env = self.probe_env()
            env["GOENV"] = "off"
            env["GOFLAGS"] = goflags
            build = subprocess.run(
                ["make", "-s", "--no-print-directory", "-C",
                 str(self.root), "build-ctl"],
                env=env, capture_output=True, text=True, check=False)
            self.assertEqual(build.returncode, 0, build.stderr)
            binary = subprocess.run(
                [str(self.root / "cli")], capture_output=True, text=True,
                check=False)
            self.assertEqual(binary.returncode, 0, binary.stderr)
            self.assertEqual(binary.stdout, "clean")
            return hashlib.sha256((self.root / "cli").read_bytes()).hexdigest()

        # -ldflags=-s still prints "clean": it strips the binary and records
        # -ldflags=-s in its build info. Only byte identity with the
        # GOFLAGS-free build proves the inherited linker flags were dropped.
        reference = build_ctl("")
        for goflags in (
                "-ldflags=-X=main.injected=pwned",
                "-ldflags=-s"):
            with self.subTest(goflags=goflags):
                self.assertEqual(build_ctl(goflags), reference)

    def test_clean_source_is_clean_in_bake_and_make(self):
        self.assert_dirty_parity(False)

    def test_deb_generated_unit_copies_do_not_dirty_clean_source(self):
        for name in (
                "xpf.xpf-uefi-slots.service",
                "xpf.xpf-kernel-promote.service",
                "xpf.xpf-kernel-promote-failed.service"):
            (self.root / "debian" / name).write_text("# generated by debhelper\n")
        self.assert_dirty_parity(False)

    def test_staged_tracked_edit_is_dirty_in_bake_and_make(self):
        with (self.root / "pkg/app.go").open("a") as source:
            source.write("var Staged = 2\n")
        self.git("add", "pkg/app.go")
        self.assertEqual(self.git("diff", "--quiet", check=False).returncode, 0)
        self.assert_dirty_parity(True)

    def test_consumed_untracked_go_source_is_dirty_in_bake_and_make(self):
        (self.root / "pkg/new.go").write_text("package pkg\nvar New = 3\n")
        self.assertEqual(self.git("diff", "--quiet", check=False).returncode, 0)
        self.assert_dirty_parity(True)

    def test_ignored_but_compiled_bpf_go_source_is_dirty(self):
        dataplane = self.root / "pkg/dataplane"
        dataplane.mkdir(exist_ok=True)
        source = dataplane / "zz_bpfel.go"
        source.write_text("package dataplane\nvar ignoredBuildInput = 1\n")
        self.git("check-ignore", "pkg/dataplane/zz_bpfel.go")
        self.assert_dirty_parity(True)

    def test_unstaged_tracked_edit_is_dirty_in_bake_and_make(self):
        with (self.root / "pkg/app.go").open("a") as source:
            source.write("var Unstaged = 4\n")
        self.assert_dirty_parity(True)

    def test_unrelated_or_ignored_untracked_files_do_not_dirty_build(self):
        (self.root / "docs/unconsumed.txt").write_text("notes\n")
        (self.root / "pkg/generated").mkdir()
        (self.root / "pkg/generated/ignored.go").write_text("package pkg\n")
        deploy_tools = self.root / "scripts/deploy"
        deploy_tools.mkdir()
        (deploy_tools / "unconsumed.py").write_text("# not used by package/bake\n")
        self.assert_dirty_parity(False)

    def test_make_rejects_dirty_source_when_suffix_override_hides_it(self):
        with (self.root / "pkg/app.go").open("a") as source:
            source.write("var Dirty = 5\n")
        clean_version = (
            "0.0.1+g" + self.git("rev-parse", "--short=12", "HEAD").stdout.strip())
        result = subprocess.run(
            ["make", "-s", "--no-print-directory", "-C", str(self.root),
             "deb", "DEB_GIT_DIRTY=", f"DEB_VERSION={clean_version}"],
            capture_output=True, text=True, check=False, env=self.probe_env())
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(
            "FATAL: DEB_VERSION dirty suffix disagrees with source inputs",
            result.stderr)

    def test_explicit_clean_version_cannot_name_dirty_source(self):
        with mock.patch.dict(os.environ, self.probe_env(), clear=True):
            clean_version = bake.deb_version_for_head(str(self.root))
            (self.root / "pkg/new.go").write_text(
                "package pkg\nvar New = 3\n")
            dirty_version = bake.deb_version_for_head(str(self.root))
        with self.assertRaises(SystemExit) as caught:
            bake.require_current_build_version(clean_version, dirty_version)
        self.assertIn("does not match current build provenance", str(caught.exception))

    def test_main_rejects_explicit_clean_version_before_building_dirty_source(self):
        args = SimpleNamespace(
            version="0.0.1+gabcdef012345", skip_build=False, hugepages=None)
        with (
            mock.patch.object(
                bake.argparse.ArgumentParser, "parse_args", return_value=args),
            mock.patch.object(
                bake, "deb_version_for_head",
                return_value="0.0.1+gabcdef012345.dirty"),
            mock.patch.dict(os.environ, {}, clear=True),
        ):
            with self.assertRaises(SystemExit) as caught:
                bake.main()
        self.assertIn("does not match current build provenance",
                      str(caught.exception))

    def test_info_exclude_ignored_compiled_go_input_is_dirty(self):
        source = self.root / "pkg/local_override.go"
        source.write_text("package pkg\nvar CompiledIgnored = 12141\n")
        exclude = self.root / ".git/info/exclude"
        with exclude.open("a") as rules:
            rules.write("/pkg/local_override.go\n")
        self.assertIn("local_override.go",
                      self.git("check-ignore", "-v",
                               "pkg/local_override.go").stdout)
        archive = self.root.parent / f"{self.root.name}-ignored.a"
        result = subprocess.run(
            ["go", "build", "-o", str(archive), "./pkg"],
            cwd=self.root, env=self.probe_env(), capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        symbols = subprocess.run(
            ["go", "tool", "nm", str(archive)], env=self.probe_env(),
            capture_output=True, text=True, check=True).stdout
        self.assertIn("pkg.CompiledIgnored", symbols)
        self.assert_dirty_parity(True)
        archive.unlink(missing_ok=True)

    def test_global_ignore_rule_for_compiled_go_input_is_dirty(self):
        source = self.root / "pkg/global_override.go"
        source.write_text("package pkg\nvar CompiledGlobalIgnored = 12141\n")
        global_ignore = self.root.parent / f"{self.root.name}-global-ignore"
        global_ignore.write_text("/pkg/global_override.go\n")
        self.addCleanup(global_ignore.unlink, missing_ok=True)
        self.git("config", "core.excludesFile", str(global_ignore))
        self.assertIn("global_override.go",
                      self.git("check-ignore", "-v",
                               "pkg/global_override.go").stdout)
        archive = self.root.parent / f"{self.root.name}-global-ignored.a"
        result = subprocess.run(
            ["go", "build", "-o", str(archive), "./pkg"],
            cwd=self.root, env=self.probe_env(), capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        symbols = subprocess.run(
            ["go", "tool", "nm", str(archive)], env=self.probe_env(),
            capture_output=True, text=True, check=True).stdout
        self.assertIn("pkg.CompiledGlobalIgnored", symbols)
        self.assert_dirty_parity(True)
        archive.unlink(missing_ok=True)

    def test_go_overlay_is_refused_with_clear_provenance_error(self):
        replacement = self.root.parent / f"{self.root.name}-replacement.go"
        replacement.write_text("package pkg\nvar OverlayOnly = 12141\n")
        self.addCleanup(replacement.unlink, missing_ok=True)
        overlay = self.root.parent / f"{self.root.name}-overlay.json"
        overlay.write_text(json.dumps({
            "Replace": {str(self.root / "pkg/app.go"): str(replacement)}}))
        self.addCleanup(overlay.unlink, missing_ok=True)
        env = self.probe_env()
        env["GOFLAGS"] = f"-overlay={overlay}"
        result = subprocess.run(
            [sys.executable, str(_HERE / "build_provenance.py"),
             "--dirty-suffix", "--root", str(self.root)],
            env=env, capture_output=True, text=True, check=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("GOFLAGS -overlay redirects build inputs", result.stderr)

        clean_version = (
            "0.0.1+g" + self.git("rev-parse", "--short=12", "HEAD").stdout.strip())
        refused_build = subprocess.run(
            ["make", "-s", "--no-print-directory", "-C", str(self.root),
             "deb", f"DEB_VERSION={clean_version}"],
            env=env, capture_output=True, text=True, check=False)
        self.assertNotEqual(refused_build.returncode, 0)
        self.assertIn("GOFLAGS -overlay redirects build inputs",
                      refused_build.stderr)
        self.assertIn("FATAL: provenance probe refused the build",
                      refused_build.stderr)

    def test_go_overlay_double_dash_spelling_is_refused(self):
        # Go accepts --flag identically to -flag: the refusal must match
        # both spellings (GLM F1-F5 confirmation defect).
        overlay = self.root.parent / f"{self.root.name}-overlay-dd.json"
        overlay.write_text(json.dumps({"Replace": {}}))
        self.addCleanup(overlay.unlink, missing_ok=True)
        env = self.probe_env()
        env["GOFLAGS"] = f"--overlay={overlay}"
        result = subprocess.run(
            [sys.executable, str(_HERE / "build_provenance.py"),
             "--dirty-suffix", "--root", str(self.root)],
            env=env, capture_output=True, text=True, check=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("GOFLAGS -overlay redirects build inputs", result.stderr)

    def test_go_env_file_goflags_are_refused(self):
        # `go env -w` persisted GOFLAGS are honored by every go subprocess
        # but invisible to os.environ: read the effective flags (GLM defect).
        overlay = self.root.parent / f"{self.root.name}-overlay-env.json"
        overlay.write_text(json.dumps({"Replace": {}}))
        self.addCleanup(overlay.unlink, missing_ok=True)
        goenv = self.root.parent / f"{self.root.name}-goenv"
        env = self.probe_env()
        env["GOENV"] = str(goenv)
        env.pop("GOFLAGS", None)
        self.addCleanup(goenv.unlink, missing_ok=True)
        persist = subprocess.run(
            ["go", "env", "-w", f"GOFLAGS=-overlay={overlay}"],
            env=env, capture_output=True, text=True, check=False)
        self.assertEqual(persist.returncode, 0, persist.stderr)
        result = subprocess.run(
            [sys.executable, str(_HERE / "build_provenance.py"),
             "--dirty-suffix", "--root", str(self.root)],
            env=env, capture_output=True, text=True, check=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("GOFLAGS -overlay redirects build inputs", result.stderr)

    def test_go_env_failure_refuses_rather_than_certifying_clean(self):
        # Astra F1: a failing `go env` discovery must refuse, never fall
        # back to os.environ. A fake go that always fails breaks BOTH
        # queries, so on pre-fold code this shape exits 0 with .dirty
        # (false-dirty, not false-clean); the test still catches any
        # return of a fallback arm. The env-only false-clean shape (go
        # env fails while go list succeeds) is reviewer-proven (F1b).
        overlay = self.root.parent / f"{self.root.name}-overlay-f1.json"
        overlay.write_text(json.dumps({"Replace": {}}))
        self.addCleanup(overlay.unlink, missing_ok=True)
        fakego = self.root.parent / f"{self.root.name}-fakego"
        fakego.mkdir(exist_ok=True)
        self.addCleanup(shutil.rmtree, fakego, ignore_errors=True)
        (fakego / "go").write_text("#!/bin/sh\necho 'go: fake toolchain failure' >&2\nexit 1\n")
        os.chmod(fakego / "go", 0o755)
        goenv = self.root.parent / f"{self.root.name}-goenv-f1"
        env = self.probe_env()
        env["GOENV"] = str(goenv)
        env.pop("GOFLAGS", None)
        self.addCleanup(goenv.unlink, missing_ok=True)
        persist = subprocess.run(
            ["go", "env", "-w", f"GOFLAGS=-overlay={overlay}"],
            env=env, capture_output=True, text=True, check=False)
        self.assertEqual(persist.returncode, 0, persist.stderr)
        env["PATH"] = f"{fakego}{os.pathsep}{env.get('PATH', '')}"
        result = subprocess.run(
            [sys.executable, str(_HERE / "build_provenance.py"),
             "--dirty-suffix", "--root", str(self.root)],
            env=env, capture_output=True, text=True, check=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("cannot discover effective GOFLAGS", result.stderr)

    def test_relative_goenv_is_resolved_from_probed_root(self):
        # Astra F2: relative GOENV must resolve from --root, not the caller
        # CWD — else a successful query inspects the wrong env file.
        overlay = self.root.parent / f"{self.root.name}-overlay-rel.json"
        overlay.write_text(json.dumps({"Replace": {}}))
        self.addCleanup(overlay.unlink, missing_ok=True)
        rel_goenv = ".git/review-goenv-f2"
        env = self.probe_env()
        env["GOENV"] = rel_goenv
        env.pop("GOFLAGS", None)
        persist = subprocess.run(
            ["go", "env", "-w", f"GOFLAGS=-overlay={overlay}"],
            cwd=self.root, env=env, capture_output=True, text=True, check=False)
        self.assertEqual(persist.returncode, 0, persist.stderr)
        self.addCleanup(os.unlink, str(self.root / rel_goenv))
        # Sanity: from elsewhere the same env sees no flags (wrong file).
        elsewhere = subprocess.run(
            ["go", "env", "GOFLAGS"], cwd="/tmp",
            env=env, capture_output=True, text=True, check=False)
        self.assertEqual(elsewhere.stdout.strip(), "")
        result = subprocess.run(
            [sys.executable, str(_HERE / "build_provenance.py"),
             "--dirty-suffix", "--root", str(self.root)],
            cwd="/tmp", env=env, capture_output=True, text=True, check=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("GOFLAGS -overlay redirects build inputs", result.stderr)

    def test_adjacent_quoted_goflags_cannot_hide_overlay(self):
        # Astra F3: Go splits adjacent quoted fields separately (shlex
        # concatenates) — `"-tags=x""--overlay=A"` must still refuse.
        overlay = self.root.parent / f"{self.root.name}-overlay-adj.json"
        overlay.write_text(json.dumps({"Replace": {}}))
        self.addCleanup(overlay.unlink, missing_ok=True)
        env = self.probe_env()
        env["GOENV"] = "off"
        env["GOFLAGS"] = f'"-tags=review""--overlay={overlay}"'
        result = subprocess.run(
            [sys.executable, str(_HERE / "build_provenance.py"),
             "--dirty-suffix", "--root", str(self.root)],
            env=env, capture_output=True, text=True, check=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("GOFLAGS -overlay redirects build inputs", result.stderr)

    def test_go_flags_splitter_matches_go_quoted_split(self):
        # Opus F3 confirmation: the splitter must match Go quoted.Split on
        # every B-class (post-close content, backslash-space, mid-field
        # quote, in-quote backslash, single-quote backslash, VT). Ground
        # truth verified against /usr/lib/go-1.26 quoted.go via a go-run
        # driver (11 table cells + unterminated + 2 empty-input shapes).
        _prov = load_subject(
            "xpf_build_provenance_head", _HERE / "build_provenance.py")
        _split_go_flags = _prov._split_go_flags
        DQ, SQ, BS, VT, NB = chr(34), chr(39), chr(92), chr(11), chr(160)
        A = "/tmp/x.json"
        cases = [
            ('"-tags=review""--overlay=' + A + '"',
             ["-tags=review", "--overlay=" + A]),
            ('"-mod=mod"-overlay=' + A,
             ["-mod=mod", "-overlay=" + A]),
            ("-tags=x" + BS + " -overlay=" + A,
             ["-tags=x" + BS, "-overlay=" + A]),
            ("-tags=a" + SQ + " -overlay=" + A + " -tags=b" + SQ,
             ["-tags=a" + SQ, "-overlay=" + A, "-tags=b" + SQ]),
            ("-tags=v" + VT + "y -overlay=" + A + " -tags=z",
             ["-tags=v" + VT + "y", "-overlay=" + A, "-tags=z"]),
            ("plain -overlay=" + A + " tail",
             ["plain", "-overlay=" + A, "tail"]),
            ("-flag=x" + NB + "-overlay=" + A,
             ["-flag=x" + NB + "-overlay=" + A]),
            ('"a"b"c"d', ["a", 'b"c"d']),
            ("x" + DQ + "y", ["x" + DQ + "y"]),
            # B5: backslash inside double quotes is literal in Go (no
            # unescaping) — the quote after the backslash still closes.
            (DQ + "-tags=x" + BS + DQ + " -overlay=" + A +
             " -tags=" + BS + DQ + "y" + DQ,
             ["-tags=x" + BS, "-overlay=" + A,
              "-tags=" + BS + DQ + "y" + DQ]),
            # SQBS: same shape in single quotes (the bypass the prior
            # fold introduced by unescaping inside single quotes).
            (SQ + "-tags=x" + BS + SQ + " -overlay=" + A +
             " -tags=" + BS + SQ + "y" + SQ,
             ["-tags=x" + BS, "-overlay=" + A,
              "-tags=" + BS + SQ + "y" + SQ]),
        ]
        for raw, want in cases:
            with self.subTest(raw=raw):
                self.assertEqual(_split_go_flags(raw), want)
        with self.subTest(raw="unterminated-quote"):
            with self.assertRaisesRegex(
                    _prov.ProvenanceError, 'unterminated " string'):
                _split_go_flags(DQ + "unterminated")
        self.assertEqual(_split_go_flags(""), [])
        self.assertEqual(_split_go_flags("   "), [])

    def test_non_ascii_ignored_bpf_source_is_dirty_and_compiled(self):
        source = self.root / "pkg/dataplane/é_bpfel.go"
        source.write_text("package dataplane\nvar QuotedBPFInput = 12141\n")
        self.git("check-ignore", "pkg/dataplane/é_bpfel.go")
        archive = self.root.parent / f"{self.root.name}-quoted.a"
        result = subprocess.run(
            ["go", "build", "-o", str(archive), "./pkg/dataplane"],
            cwd=self.root, env=self.probe_env(), capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        symbols = subprocess.run(
            ["go", "tool", "nm", str(archive)], env=self.probe_env(),
            capture_output=True, text=True, check=True).stdout
        self.assertIn("pkg/dataplane.QuotedBPFInput", symbols)
        self.assert_dirty_parity(True)
        archive.unlink(missing_ok=True)

    def test_ls_files_warning_on_unreadable_build_dir_is_dirty(self):
        blocked = self.root / "pkg/unreadable"
        blocked.mkdir()
        (blocked / "live.go").write_text(
            "package ignored\nvar Unenumerated = 12141\n")
        blocked.chmod(0)
        try:
            scan = self.git(
                "ls-files", "--others", "--exclude-standard", "--", "pkg",
                check=False)
            self.assertEqual(scan.returncode, 0)
            self.assertEqual(scan.stdout, "")
            self.assertIn("warning: could not open directory", scan.stderr)
            with mock.patch.dict(os.environ, self.probe_env(), clear=True):
                self.assertTrue(
                    bake.build_provenance.source_tree_dirty(str(self.root)))
            self.assert_dirty_parity(True)
        finally:
            blocked.chmod(0o755)

    def test_skip_build_sidecar_attests_dirty_current_image_inputs(self):
        with mock.patch.dict(os.environ, self.probe_env(), clear=True):
            package_version = bake.deb_version_for_head(str(self.root))
        self.make_test_deb(package_version)
        image_input = self.root / "scripts/image/xpf-input-closed.service"
        image_input.write_text(
            "[Service]\nExecStart=/bin/echo local-image-input\n")
        out = self.root / "bake-out"
        result, copied = self.run_bake_main([
            "bake.py", "--skip-build", "--skip-validate",
            "--version", package_version, "--out", str(out)])
        self.assertEqual(result, 0)
        self.assertIn(
            f"{image_input}:/usr/lib/systemd/system", copied)
        manifest = out / f"xpf-{package_version}.manifest"
        self.assertIn(f"version: {package_version}\n", manifest.read_text())
        self.assertIn("source_dirty: true\n", manifest.read_text())

    def test_unsigned_override_placeholder_bake_exports_image(self):
        with mock.patch.dict(os.environ, self.probe_env(), clear=True):
            version = bake.deb_version_for_head(str(self.root))
        self.make_test_deb(version)
        out = self.root / "dev-bake"
        placeholder = (
            "-----BEGIN PGP PUBLIC KEY BLOCK-----\n"
            "PLACEHOLDER-xpf-archive-keyring-not-yet-issued\n"
            "-----END PGP PUBLIC KEY BLOCK-----\n")
        result, _ = self.run_bake_main([
            "bake.py", "--skip-build", "--skip-validate",
            "--version", version, "--out", str(out)],
            keyring_text=placeholder, allow_placeholder=True)
        self.assertEqual(result, 0)
        self.assertTrue((out / f"xpf-{version}.qcow2").is_file())

    def test_signed_bake_main_refuses_placeholder_archive_keyring(self):
        with mock.patch.dict(os.environ, self.probe_env(), clear=True):
            version = bake.deb_version_for_head(str(self.root))
        self.make_test_deb(version)
        out = self.root / "signed-placeholder"
        placeholder = (
            "-----BEGIN PGP PUBLIC KEY BLOCK-----\n"
            "PLACEHOLDER-xpf-archive-keyring-not-yet-issued\n"
            "-----END PGP PUBLIC KEY BLOCK-----\n")
        with self.assertRaises(SystemExit) as caught:
            self.run_bake_main([
                "bake.py", "--skip-build", "--skip-validate",
                "--version", version, "--out", str(out)],
                keyring_text=placeholder, signing=True)
        self.assertIn("refusing to sign this image", str(caught.exception))
        self.assertFalse((out / f"xpf-{version}.qcow2").exists())

    def test_signed_bake_main_refuses_missing_archive_keyring(self):
        with mock.patch.dict(os.environ, self.probe_env(), clear=True):
            version = bake.deb_version_for_head(str(self.root))
        self.make_test_deb(version)
        out = self.root / "signed-missing"
        with self.assertRaises(SystemExit) as caught:
            self.run_bake_main([
                "bake.py", "--skip-build", "--skip-validate",
                "--version", version, "--out", str(out)],
                keyring_error=True, signing=True)
        self.assertIn("cannot read the baked image archive keyring",
                      str(caught.exception))
        self.assertFalse((out / f"xpf-{version}.qcow2").exists())

    def test_exported_deb_version_cannot_hide_post_build_source_drift(self):
        with mock.patch.dict(os.environ, self.probe_env(), clear=True):
            clean_version = bake.deb_version_for_head(str(self.root))
        self.make_test_deb(clean_version)
        args = [
            "bake.py", "--skip-validate", "--out", str(self.root / "f2-clean"),
        ]

        class ReachedPackageSelection(Exception):
            pass

        with mock.patch.dict(os.environ, {"DEB_VERSION": clean_version}, clear=False):
            with mock.patch.object(
                    bake, "select_xpf_deb",
                    side_effect=ReachedPackageSelection):
                with self.assertRaises(ReachedPackageSelection):
                    self.run_bake_main(args)

            args[-1] = str(self.root / "f2-dirty")
            with mock.patch.object(
                    bake, "select_xpf_deb",
                    side_effect=ReachedPackageSelection):
                with self.assertRaises(SystemExit) as caught:
                    self.run_bake_main(args, mutate_on_build=True)
        self.assertIn("does not match current build provenance",
                      str(caught.exception))
        self.assertIn(".dirty", str(caught.exception))

    def test_ignored_compiled_cni_go_input_is_dirty_19677(self):
        # An ignored Go file compiled exclusively into ./cmd/xpf-cni must mark
        # package and bake provenance dirty, while unrelated ignored Go files
        # outside the compiled build graphs remain clean.
        cni_override = self.root / "cmd/xpf-cni/local_cni_override.go"
        cni_override.write_text('package main\nfunc init() { cniTag = "ignored-19677" }\n')
        exclude = self.root / ".git/info/exclude"
        with exclude.open("a") as rules:
            rules.write("/cmd/xpf-cni/local_cni_override.go\n/cmd/unused/\n")
        self.assertIn(
            "local_cni_override.go",
            self.git("check-ignore", "-v", "cmd/xpf-cni/local_cni_override.go").stdout,
        )
        cni_bin = self.root.parent / f"{self.root.name}-xpf-cni"
        self.addCleanup(cni_bin.unlink, missing_ok=True)
        build = subprocess.run(
            ["go", "build", "-o", str(cni_bin), "./cmd/xpf-cni"],
            cwd=self.root, env=self.probe_env(), capture_output=True, text=True,
        )
        self.assertEqual(build.returncode, 0, build.stderr)
        ran = subprocess.run(
            [str(cni_bin)], capture_output=True, text=True, check=True,
        )
        self.assertEqual(ran.stdout, "ignored-19677")
        self.assert_dirty_parity(True)

        # Remove CNI ignored file; unrelated ignored Go source must stay clean.
        cni_override.unlink()
        unused_dir = self.root / "cmd/unused"
        unused_dir.mkdir(parents=True, exist_ok=True)
        (unused_dir / "ignored.go").write_text("package main\nfunc main() {}\n")
        self.assert_dirty_parity(False)

    def test_go_build_targets_match_packaged_go_targets_19677(self):
        # Pin GO_BUILD_TARGETS against every Go package built in debian/rules
        # override_dh_auto_build via Makefile so packaged Go binaries never drift.
        rules_text = (_REPO / "debian/rules").read_text(encoding="utf-8")
        m = re.search(
            r"^override_dh_auto_build:\n((?:\t.*\n)+)", rules_text, flags=re.M
        )
        self.assertIsNotNone(m, "override_dh_auto_build recipe not found")
        make_line = re.search(r"^\t\$\(MAKE\)\s+(.+)$", m.group(1), flags=re.M)
        self.assertIsNotNone(make_line, "$(MAKE) build line not found in debian/rules")
        make_targets = make_line.group(1).split()

        makefile_text = (_REPO / "Makefile").read_text(encoding="utf-8")
        packaged_go_pkgs = set()
        for target in make_targets:
            tm = re.search(
                rf"^{re.escape(target)}:[ \t]*[^\n]*\n((?:\t.*\n)+)",
                makefile_text,
                flags=re.M,
            )
            if not tm:
                continue
            for pkg in re.findall(r"\$\(GO\)\s+build\b[^\n]*?\s(\./cmd/\S+)", tm.group(1)):
                packaged_go_pkgs.add(pkg)

        self.assertEqual(
            set(bake.build_provenance.GO_BUILD_TARGETS),
            packaged_go_pkgs,
            f"GO_BUILD_TARGETS {bake.build_provenance.GO_BUILD_TARGETS} drifted from "
            f"debian/rules packaged Go targets {sorted(packaged_go_pkgs)}",
        )

    def test_parent_and_explicit_gowork_are_refused_20482(self):
        """Regression for #20482: parent go.work and explicit GOWORK must refuse."""
        ws_root = Path(tempfile.mkdtemp(prefix="xpf-gowork-20482."))
        self.addCleanup(shutil.rmtree, ws_root, ignore_errors=True)
        # Create a sibling repo + out-of-root dependency module under ws_root.
        repo = ws_root / "repo"
        shutil.copytree(self.root, repo)
        dep = ws_root / "depfork"
        dep.mkdir()
        (dep / "go.mod").write_text("module example.invalid/depfork\n\ngo 1.24\n")
        (dep / "dep.go").write_text("package depfork\nvar Value = 42\n")
        go_work = ws_root / "go.work"
        go_work.write_text("go 1.24\n\nuse (\n\t./repo\n\t./depfork\n)\n")

        # 1. Parent-discovered go.work (GOWORK unset / auto): must refuse.
        env_auto = self.probe_env()
        env_auto.pop("GOWORK", None)
        env_auto["GOENV"] = "off"
        res_auto = subprocess.run(
            [sys.executable, str(_HERE / "build_provenance.py"),
             "--dirty-suffix", "--root", str(repo)],
            cwd=str(repo), env=env_auto, capture_output=True, text=True, check=False,
        )
        self.assertNotEqual(res_auto.returncode, 0,
                            f"parent go.work should refuse, got stdout={res_auto.stdout!r}")
        self.assertIn("active Go workspace", res_auto.stderr)

        # 2. Explicit GOWORK env var pointing outside root: must refuse.
        env_explicit = self.probe_env()
        env_explicit["GOWORK"] = str(go_work)
        env_explicit["GOENV"] = "off"
        res_explicit = subprocess.run(
            [sys.executable, str(_HERE / "build_provenance.py"),
             "--dirty-suffix", "--root", str(self.root)],
            cwd=str(self.root), env=env_explicit, capture_output=True, text=True, check=False,
        )
        self.assertNotEqual(res_explicit.returncode, 0)
        self.assertIn("active Go workspace", res_explicit.stderr)

        # 3. GOENV file setting GOWORK=... discovered from root: must refuse.
        goenv = ws_root / "goenv"
        goenv.write_text(f"GOWORK={go_work}\n")
        env_persist = self.probe_env()
        env_persist.pop("GOWORK", None)
        env_persist["GOENV"] = str(goenv)
        res_persist = subprocess.run(
            [sys.executable, str(_HERE / "build_provenance.py"),
             "--dirty-suffix", "--root", str(self.root)],
            cwd=str(self.root), env=env_persist, capture_output=True, text=True, check=False,
        )
        self.assertNotEqual(res_persist.returncode, 0)
        self.assertIn("active Go workspace", res_persist.stderr)

        # 4. With GOWORK=off, the clean module build succeeds as clean.
        env_off = self.probe_env()
        env_off["GOWORK"] = "off"
        env_off["GOENV"] = "off"
        res_off = subprocess.run(
            [sys.executable, str(_HERE / "build_provenance.py"),
             "--dirty-suffix", "--root", str(repo)],
            cwd=str(repo), env=env_off, capture_output=True, text=True, check=False,
        )
        self.assertEqual(res_off.returncode, 0, res_off.stderr)
        self.assertEqual(res_off.stdout.strip(), "")

    def test_out_of_root_compiled_replace_source_is_refused_20482(self):
        """Regression for #20482: out-of-root local replace cannot score clean."""
        dep = self.root.parent / f"{self.root.name}-localdep"
        dep.mkdir()
        self.addCleanup(shutil.rmtree, dep, ignore_errors=True)
        (dep / "go.mod").write_text("module example.invalid/localdep\n\ngo 1.24\n")
        (dep / "dep.go").write_text("package localdep\nvar Tag = \"external\"\n")

        (self.root / "go.mod").write_text(
            "module fixture.local/xpf\n\n"
            "go 1.24\n\n"
            "require example.invalid/localdep v0.0.0\n\n"
            f"replace example.invalid/localdep => {dep}\n"
        )
        (self.root / "pkg/app.go").write_text(
            "package pkg\n"
            'import _ "fixture.local/xpf/pkg/dataplane"\n'
            'import "example.invalid/localdep"\n'
            "var Value = localdep.Tag\n"
        )
        self.git("add", "go.mod", "pkg/app.go")
        self.git("commit", "-qm", "add out-of-root local replace")

        env = self.probe_env()
        env["GOENV"] = "off"
        res = subprocess.run(
            [sys.executable, str(_HERE / "build_provenance.py"),
             "--dirty-suffix", "--root", str(self.root)],
            cwd=str(self.root), env=env, capture_output=True, text=True, check=False,
        )
        self.assertNotEqual(res.returncode, 0,
                            f"out-of-root replace should refuse, got stdout={res.stdout!r}")
        self.assertIn("lies outside repository root", res.stderr)


if __name__ == "__main__":
    unittest.main()
