"""Failure-direction tests for scripts/host-mutation-census.py."""

import importlib.util
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

REPO = Path(__file__).resolve().parents[2]
CENSUS = REPO / "scripts/host-mutation-census.py"


def _load_census_module():
    spec = importlib.util.spec_from_file_location("host_mutation_census", CENSUS)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


# Derive the guarded package list directly from scripts/host-mutation-census.py
# (#20511) so the fixture can never drift behind the census table again.
PACKAGES = tuple(_load_census_module().PACKAGES)


class HostMutationCensusTest(unittest.TestCase):
    def setUp(self):
        scratch = os.environ.get("TMPDIR", "/var/worktrees/.cache/tmpdir")
        Path(scratch).mkdir(parents=True, exist_ok=True)
        self.temp = tempfile.TemporaryDirectory(prefix="host-mutation-census-", dir=scratch)
        self.root = Path(self.temp.name)
        for package in PACKAGES:
            directory = self.root / package
            directory.mkdir(parents=True)
            (directory / "guard_test.go").write_text(
                "package fixture\n"
                "func TestMain(m *testing.M) {\n"
                "\ttestguard.ExitIfUnsafe()\n"
                "\tos.Exit(m.Run())\n"
                "}\n",
                encoding="utf-8",
            )
        (self.root / "scripts").mkdir()
        (self.root / "test").mkdir()
        self.rows = [
            "pkg/daemon/netlink_test.go\tnetlink\tprivate-net+mount\t"
            "package-TestMain:testguard.ExitIfUnsafe;testguard-run",
            "pkg/dataplane/nft_test.go\tnft\tprivate-net+mount\t"
            "package-TestMain:testguard.ExitIfUnsafe;testguard-run",
            "pkg/dataplane/userspace/bpf_test.go\tbpf\tprivate-net+mount\t"
            "package-TestMain:testguard.ExitIfUnsafe;testguard-run;vm-test-root-for-privileged-map-cells",
        ]
        (self.root / "pkg/daemon/netlink_test.go").write_text(
            "package fixture\nfunc test() { netlink.LinkAdd(link) }\n", encoding="utf-8"
        )
        (self.root / "pkg/dataplane/nft_test.go").write_text(
            "package fixture\nfunc test() { xnft.NewNetlinkInstaller() }\n", encoding="utf-8"
        )
        (self.root / "pkg/dataplane/userspace/bpf_test.go").write_text(
            "package fixture\nfunc test() { ebpf.NewMap(spec) }\n", encoding="utf-8"
        )
        self.write_registry()
        (self.root / "scripts/host-mutation-census.floors").write_text(
            "netlink\t1\nnft\t1\nbpf\t1\n", encoding="utf-8"
        )

    def tearDown(self):
        self.temp.cleanup()

    def write_registry(self, rows=None):
        rows = self.rows if rows is None else rows
        (self.root / "test/host-mutation-census.tsv").write_text(
            "# source\tclass\tisolation\tproof\n" + "\n".join(rows) + "\n",
            encoding="utf-8",
        )

    def run_census(self):
        return subprocess.run(
            [sys.executable, str(CENSUS), "--root", str(self.root)],
            cwd=REPO,
            text=True,
            capture_output=True,
            check=False,
        )

    def assertFailsOnlyWith(self, result, *expected_substrings):
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn("missing guarded package directory", result.stderr)
        fail_lines = [line for line in result.stderr.splitlines() if line.startswith("FAIL:")]
        self.assertEqual(len(fail_lines), 1, result.stderr)
        for substring in expected_substrings:
            self.assertIn(substring, fail_lines[0])

    def test_complete_registry_passes(self):
        result = self.run_census()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("bidirectional floors PASS", result.stdout)

    def test_new_candidate_requires_registry_row(self):
        (self.root / "pkg/flowexport/new_mutation_test.go").write_text(
            "package fixture\nfunc test() { netlink.RouteAdd(route) }\n", encoding="utf-8"
        )
        result = self.run_census()
        self.assertFailsOnlyWith(result, "unregistered host-mutation test source")

    def test_stale_registry_row_is_rejected(self):
        self.write_registry(self.rows + [
            "pkg/ra/stale_test.go\tnetlink\tprivate-net+mount\t"
            "package-TestMain:testguard.ExitIfUnsafe;testguard-run"
        ])
        result = self.run_census()
        self.assertFailsOnlyWith(result, "stale/non-mutating registry row")

    def test_class_floor_cannot_shrink(self):
        (self.root / "scripts/host-mutation-census.floors").write_text(
            "netlink\t2\nnft\t1\nbpf\t1\n", encoding="utf-8"
        )
        result = self.run_census()
        self.assertFailsOnlyWith(result, "netlink census below floor")

    def test_ip_helper_form_requires_registry_row(self):
        (self.root / "pkg/routing/ip_helper_test.go").write_text(
            "package fixture\n"
            "func run(args ...string) { exec.Command(args[0], args[1:]...) }\n"
            "func test() { run(\"ip\", \"link\", \"add\") }\n",
            encoding="utf-8",
        )
        result = self.run_census()
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn("missing guarded package directory", result.stderr)
        self.assertIn("unregistered host-mutation test source", result.stderr)
        self.assertIn("pkg/routing/ip_helper_test.go", result.stderr)

    def test_embedded_shell_ip_form_requires_registry_row(self):
        (self.root / "pkg/routing/embedded_shell_test.go").write_text(
            "package fixture\n"
            "func test() {\n"
            "\tscript := `set -e\n"
            "ip link add dum0 type dummy\n"
            "`\n"
            "\t_ = exec.Command(\"unshare\", \"-rn\", \"bash\", \"-c\", script)\n"
            "}\n",
            encoding="utf-8",
        )
        result = self.run_census()
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn("missing guarded package directory", result.stderr)
        self.assertIn("unregistered host-mutation test source", result.stderr)
        self.assertIn("pkg/routing/embedded_shell_test.go", result.stderr)

    def test_guard_outside_testmain_is_rejected(self):
        guard = self.root / "pkg/nftables/guard_test.go"
        guard.write_text(
            "package fixture\n"
            "func TestMain(m *testing.M) {\n"
            "\tos.Exit(m.Run())\n"
            "}\n"
            "func helper() { testguard.ExitIfUnsafe() }\n",
            encoding="utf-8",
        )
        result = self.run_census()
        self.assertFailsOnlyWith(result, "TestMain must begin with testguard.ExitIfUnsafe()")

    def test_missing_guarded_package_directory_fails_closed(self):
        import shutil
        shutil.rmtree(self.root / "pkg/cluster")
        result = self.run_census()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("missing guarded package directory: pkg/cluster", result.stderr)

    def test_unlisted_package_mutation_requires_registry_row(self):
        unlisted = self.root / "pkg/unlisted"
        unlisted.mkdir(parents=True)
        (unlisted / "netlink_test.go").write_text(
            'package unlisted\nfunc test() { _ = exec.Command("unshare", "-rn"); netlink.LinkAdd(link) }\n',
            encoding="utf-8",
        )
        result = self.run_census()
        self.assertFailsOnlyWith(
            result,
            "unregistered host-mutation test source",
            "pkg/unlisted/netlink_test.go",
        )

    def test_unlisted_package_without_isolation_fails_closed(self):
        unlisted = self.root / "pkg/unguarded"
        unlisted.mkdir(parents=True)
        (unlisted / "netlink_test.go").write_text(
            "package unguarded\n"
            "func TestMain(m *testing.M) {\n"
            "\t/* testguard.Run(m) */\n"
            "\tos.Exit(m.Run())\n"
            "}\n"
            "func test() { netlink.LinkAdd(link) }\n",
            encoding="utf-8",
        )
        self.write_registry(self.rows + [
            "pkg/unguarded/netlink_test.go\tnetlink\tper-test-netns\t"
            "per-test-netns-primitive;testguard-run"
        ])
        (self.root / "scripts/host-mutation-census.floors").write_text(
            "netlink\t2\nnft\t1\nbpf\t1\n", encoding="utf-8"
        )
        result = self.run_census()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("unguarded host-mutation test outside PACKAGES", result.stderr)

    def test_interpreted_string_escaped_tab_embedded_shell_ip_detected(self):
        (self.root / "pkg/routing/escaped_tab_shell_test.go").write_text(
            'package fixture\n'
            'func test() {\n'
            '\tscript := "set\\t-e\\nip link add dum0 type dummy\\n"\n'
            '\t_ = script\n'
            '}\n',
            encoding="utf-8",
        )
        result = self.run_census()
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn("missing guarded package directory", result.stderr)
        self.assertIn("unregistered host-mutation test source", result.stderr)
        self.assertIn("pkg/routing/escaped_tab_shell_test.go", result.stderr)

    def test_nested_package_mutation_requires_registry_row(self):
        nested = self.root / "pkg/daemon/nested/deep"
        nested.mkdir(parents=True)
        (nested / "nested_netlink_test.go").write_text(
            'package deep\nfunc test() { _ = exec.Command("unshare", "-rn"); netlink.RouteAdd(route) }\n',
            encoding="utf-8",
        )
        result = self.run_census()
        self.assertFailsOnlyWith(
            result,
            "unregistered host-mutation test source",
            "pkg/daemon/nested/deep/nested_netlink_test.go",
        )

    def test_cmd_package_mutation_requires_registry_row(self):
        cmd_pkg = self.root / "cmd/example"
        cmd_pkg.mkdir(parents=True)
        (cmd_pkg / "cni_test.go").write_text(
            'package main\nfunc test() { _ = exec.Command("unshare", "-rn"); netlink.LinkSetUp(link) }\n',
            encoding="utf-8",
        )
        result = self.run_census()
        self.assertFailsOnlyWith(
            result,
            "unregistered host-mutation test source",
            "cmd/example/cni_test.go",
        )

    def test_registered_unlisted_package_passes(self):
        unlisted = self.root / "pkg/unlisted"
        unlisted.mkdir(parents=True)
        (unlisted / "netlink_test.go").write_text(
            'package unlisted\nfunc test() { _ = exec.Command("unshare", "-rn"); netlink.LinkAdd(link) }\n',
            encoding="utf-8",
        )
        self.write_registry(self.rows + [
            "pkg/unlisted/netlink_test.go\tnetlink\tper-test-netns\t"
            "per-test-netns-primitive;testguard-run"
        ])
        (self.root / "scripts/host-mutation-census.floors").write_text(
            "netlink\t2\nnft\t1\nbpf\t1\n", encoding="utf-8"
        )
        result = self.run_census()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("bidirectional floors PASS", result.stdout)


if __name__ == "__main__":
    unittest.main()
