#!/usr/bin/env python3
"""Focused hermetic tests for test/incus/compare-gate.sh (#20157, #20405, #20586, #20588)."""

from __future__ import annotations

import hashlib
import json
import os
import pathlib
import subprocess
import tempfile
import unittest


SCRIPT_DIR = pathlib.Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parent.parent
COMPARE_GATE = SCRIPT_DIR / "compare-gate.sh"

PR_SHA = "1111111111111111111111111111111111111111"
CTRL_SHA = "2222222222222222222222222222222222222222"
PR_VERSION = f"9.9.0+g{PR_SHA[:12]}"
CTRL_VERSION = f"9.9.0+g{CTRL_SHA[:12]}"
PR_RUNTIME = f"working-{PR_VERSION}"
CTRL_RUNTIME = f"working-{CTRL_VERSION}"
CLI_SHA = "a" * 64
NODE0_REF = "loss:xpf-userspace-fw0"
NODE1_REF = "loss:xpf-userspace-fw1"


def _build_deb(root: pathlib.Path, name: str, version: str, tag: str) -> tuple[pathlib.Path, str, str]:
    pkg = root / f"pkg-{name}"
    debian = pkg / "DEBIAN"
    staged = pkg / "usr" / "local" / "share" / "xpf" / "staged"
    debian.mkdir(parents=True)
    staged.mkdir(parents=True)
    debian.chmod(0o755)
    (debian / "control").write_text(
        f"Package: xpf\nVersion: {version}\nArchitecture: amd64\n"
        f"Maintainer: test <noreply@example.invalid>\nDescription: {name}\n",
        encoding="utf-8",
    )
    xpfd_bytes = f"xpfd-{tag}\n".encode("utf-8")
    helper_bytes = f"helper-{tag}\n".encode("utf-8")
    (staged / "xpfd").write_bytes(xpfd_bytes)
    (staged / "xpf-userspace-dp").write_bytes(helper_bytes)
    deb_path = root / f"{name}.deb"
    subprocess.run(
        ["dpkg-deb", "--build", str(pkg), str(deb_path)],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    return (
        deb_path,
        hashlib.sha256(xpfd_bytes).hexdigest(),
        hashlib.sha256(helper_bytes).hexdigest(),
    )


def _write_summary(
    path: pathlib.Path, *, no_flow_cell: str | None = None, no_flow_rc: int = 1
) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    rows = ["cell\tcommand_rc\treceiver_bps\treceiver_bytes\tretransmits"]
    for v in (4, 6):
        for direction in ("push", "reverse"):
            cell = f"single-v{v}-{direction}"
            if cell == no_flow_cell:
                rows.append(f"{cell}\t{no_flow_rc}\t0\t0\t0")
            else:
                rows.append(f"{cell}\t0\t1000000000\t100000000\t1")
    for v in (4, 6):
        for i in range(1, 6):
            cell = f"multi-v{v}-r{i}"
            if cell == no_flow_cell:
                rows.append(f"{cell}\t{no_flow_rc}\t0\t0\t0")
            else:
                rows.append(f"{cell}\t0\t1000000000\t100000000\t2")
    path.write_text("\n".join(rows) + "\n", encoding="utf-8")


def _write_connectivity(path: pathlib.Path, fail_lines: list[str] | None = None) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fails = fail_lines or []
    fail_prefixes = {f.split(" (", 1)[0] for f in fails}
    passes = [
        p
        for p in (
            "cluster: xpfd service active on fw0",
            "cluster: xpfd service active on fw1",
            "cluster: fw0 → WAN gateway (172.16.50.1)",
            "cluster: LAN host → internet (1.1.1.1)",
        )
        if p.split(" (", 1)[0] not in fail_prefixes
    ]
    lines = [
        "==> Standalone firewall (xpf-fw)",
        "  SKIP  xpf-fw not running — skipping standalone tests",
        "",
        f"==> Cluster HA ({NODE0_REF} + {NODE1_REF})",
    ]
    for p in passes:
        lines.append(f"  PASS  {p}")
    for f in fails:
        lines.append(f"  FAIL  {f}")
    lines.append("")
    lines.append(f"  Results: {len(passes)} passed, {len(fails)} failed, 1 skipped")
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def _write_identity(
    path: pathlib.Path,
    *,
    source_sha: str,
    xpfd_sha: str,
    helper_sha: str,
    deb_version: str,
    runtime_version: str,
) -> None:
    lines = [
        f"node0={NODE0_REF} source_sha={source_sha} manifest_sha={xpfd_sha} "
        f"running_sha={xpfd_sha} cli_sha={CLI_SHA} helper_sha={helper_sha} "
        f"deb_version={deb_version} xpfd_version={runtime_version}",
        f"node1={NODE1_REF} source_sha={source_sha} manifest_sha={xpfd_sha} "
        f"running_sha={xpfd_sha} cli_sha={CLI_SHA} helper_sha={helper_sha} "
        f"deb_version={deb_version} xpfd_version={runtime_version}",
    ]
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


class CompareGateBase(unittest.TestCase):
    def _make_window(self, tmp: pathlib.Path) -> dict[str, pathlib.Path | str]:
        pr_deb, pr_xpfd, pr_helper = _build_deb(tmp, "pr", PR_VERSION, "pr")
        ctrl_deb, ctrl_xpfd, ctrl_helper = _build_deb(tmp, "ctrl", CTRL_VERSION, "ctrl")
        base = tmp / "baseline"
        pr = tmp / "pr"
        ctrl = tmp / "control"
        out = tmp / "out"
        ledger = tmp / "ledger"
        for d in (base, pr, ctrl):
            _write_summary(d / "throughput" / "summary.tsv")
            (d / "throughput-result.txt").write_text("throughput_rc=0\n", encoding="utf-8")
            (d / "post-health-result.txt").write_text("post_health_rc=0\n", encoding="utf-8")
            _write_connectivity(d / "connectivity" / "connectivity.log")
        (pr / "connectivity-comparison.txt").write_text("verdict=PASS\n", encoding="utf-8")
        _write_identity(
            pr / "deployed-identity.txt",
            source_sha=PR_SHA,
            xpfd_sha=pr_xpfd,
            helper_sha=pr_helper,
            deb_version=PR_VERSION,
            runtime_version=PR_RUNTIME,
        )
        _write_identity(
            ctrl / "deployed-identity.txt",
            source_sha=CTRL_SHA,
            xpfd_sha=ctrl_xpfd,
            helper_sha=ctrl_helper,
            deb_version=CTRL_VERSION,
            runtime_version=CTRL_RUNTIME,
        )
        out.mkdir()
        ledger.mkdir()
        return {
            "pr_deb": pr_deb,
            "ctrl_deb": ctrl_deb,
            "pr_xpfd": pr_xpfd,
            "pr_helper": pr_helper,
            "ctrl_xpfd": ctrl_xpfd,
            "ctrl_helper": ctrl_helper,
            "base": base,
            "pr": pr,
            "ctrl": ctrl,
            "out": out,
            "ledger": ledger,
        }

    def _run_gate(
        self,
        win: dict[str, pathlib.Path | str],
        *,
        extra_env: dict[str, str] | None = None,
        extra_args: list[str] | None = None,
    ) -> tuple[subprocess.CompletedProcess[str], list[dict]]:
        env = dict(os.environ)
        env.update(
            {
                "XPF_LEDGER": str(win["ledger"]),
                "XPF_GATE_ID": "test-compare-gate",
                "BPFRX_CLUSTER_ENV": "test/incus/loss-userspace-cluster.env",
            }
        )
        if extra_env:
            env.update(extra_env)
        cmd = [
            "bash",
            str(COMPARE_GATE),
            str(REPO_ROOT),
            str(win["pr_deb"]),
            PR_VERSION,
            PR_SHA,
            PR_RUNTIME,
            str(win["base"]),
            str(win["pr"]),
            str(win["ctrl"]),
            str(win["out"]),
            *(extra_args or []),
        ]
        proc = subprocess.run(cmd, env=env, capture_output=True, text=True, check=False, timeout=20)
        shards = sorted(
            (
                json.loads(p.read_text(encoding="utf-8"))
                for p in pathlib.Path(win["ledger"]).glob("*.json")
            ),
            key=lambda r: (r.get("ts", ""), r.get("run_id", "")),
        )
        return proc, shards


class ConnectivityExceptionTests20157(CompareGateBase):
    def test_identical_untracked_baseline_pr_fail_voids_instead_of_pass(self) -> None:
        """#20157: identical untracked FAIL on baseline and PR must VOID, never PASS/MATCH."""
        with tempfile.TemporaryDirectory() as td:
            win = self._make_window(pathlib.Path(td))
            fail_line = "cluster: fw0 → fw1 fabric (10.99.13.2)"
            for key in ("base", "pr", "ctrl"):
                _write_connectivity(pathlib.Path(win[key]) / "connectivity" / "connectivity.log", [fail_line])
            proc, shards = self._run_gate(win)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertIn("verdict=VOID", proc.stdout)
            self.assertIn("baseline has untracked connectivity FAIL cell(s)", proc.stdout)
            self.assertEqual(len(shards), 1)
            self.assertEqual(shards[0]["verdict"], "VOID")

    def test_explicit_tracked_allowlist_permits_unchanged_and_rejects_unlisted_cell(self) -> None:
        """#20157: explicit allowlist excuses only the listed tracked key; unlisted PR FAIL blocks."""
        with tempfile.TemporaryDirectory() as td:
            tmp = pathlib.Path(td)
            win = self._make_window(tmp)
            tracked = tmp / "tracked.txt"
            tracked.write_text("cluster: fw0 → fw1 fabric\n", encoding="utf-8")
            fail_a = "cluster: fw0 → fw1 fabric (10.99.13.2)"
            for key in ("base", "pr", "ctrl"):
                _write_connectivity(pathlib.Path(win[key]) / "connectivity" / "connectivity.log", [fail_a])
            proc, shards = self._run_gate(win, extra_env={"XPF_TRACKED_CONNECTIVITY_FAILS": str(tracked)})
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertIn("verdict=PASS", proc.stdout)
            self.assertEqual(shards[-1]["verdict"], "PASS")

            # Adding an unlisted PR FAIL must FAIL even with the allowlist active.
            fail_b = "cluster: LAN host → DNS (8.8.8.8)"
            _write_connectivity(pathlib.Path(win["pr"]) / "connectivity" / "connectivity.log", [fail_a, fail_b])
            proc2, shards2 = self._run_gate(win, extra_env={"XPF_TRACKED_CONNECTIVITY_FAILS": str(tracked)})
            self.assertEqual(proc2.returncode, 0, proc2.stderr)
            self.assertIn("verdict=FAIL", proc2.stdout)
            self.assertEqual(shards2[-1]["verdict"], "FAIL")

    def test_offpath_control_fail_excuses_env_row_while_offpath_pass_blocks(self) -> None:
        """#20157: same-run off-path control FAIL excuses environment cell; OFFPATH_PASS blocks."""
        with tempfile.TemporaryDirectory() as td:
            tmp = pathlib.Path(td)
            win = self._make_window(tmp)
            fail_env = "cluster: LAN host → internet (1.1.1.1)"
            for key in ("base", "pr", "ctrl"):
                _write_connectivity(pathlib.Path(win[key]) / "connectivity" / "connectivity.log", [fail_env])
            offpath = pathlib.Path(win["pr"]) / "offpath-control.txt"
            offpath.write_text("OFFPATH_FAIL cluster: LAN host → internet\n", encoding="utf-8")
            proc, shards = self._run_gate(win)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertIn("verdict=PASS", proc.stdout)
            self.assertEqual(shards[-1]["verdict"], "PASS")

            # If off-path control PASSes, it is a product failure — NOT excused!
            offpath.write_text("OFFPATH_PASS cluster: LAN host → internet\n", encoding="utf-8")
            proc2, shards2 = self._run_gate(win)
            self.assertEqual(proc2.returncode, 0, proc2.stderr)
            self.assertIn("verdict=VOID", proc2.stdout)
            self.assertEqual(shards2[-1]["verdict"], "VOID")

    def test_non_regular_waiver_or_offpath_paths_are_rejected(self) -> None:
        """#20157: directory paths passed as tracked-fail or off-path files must fail closed."""
        with tempfile.TemporaryDirectory() as td:
            tmp = pathlib.Path(td)
            win = self._make_window(tmp)
            a_dir = tmp / "not-a-file"
            a_dir.mkdir()

            proc1, shards1 = self._run_gate(
                win, extra_env={"XPF_TRACKED_CONNECTIVITY_FAILS": str(a_dir)}
            )
            self.assertEqual(proc1.returncode, 77)
            self.assertIn("must be a readable regular file", proc1.stderr)
            self.assertEqual(shards1, [])

            proc2, shards2 = self._run_gate(
                win, extra_env={"XPF_OFFPATH_CONTROL_FILE": str(a_dir)}
            )
            self.assertEqual(proc2.returncode, 77)
            self.assertIn("must be a readable regular file", proc2.stderr)
            self.assertEqual(shards2, [])

            # A directory at default <pr>/offpath-control.txt must VOID, not silently skip.
            (pathlib.Path(win["pr"]) / "offpath-control.txt").mkdir()
            proc3, shards3 = self._run_gate(win)
            self.assertEqual(proc3.returncode, 0, proc3.stderr)
            self.assertIn("verdict=VOID", proc3.stdout)
            self.assertIn("not a regular file", proc3.stdout)
            self.assertEqual(shards3[-1]["verdict"], "VOID")


class StickyConnectivityFailOverPrNoFlowTests20405(CompareGateBase):
    def test_pr_throughput_noflow_preserves_new_pr_cluster_connectivity_fail(self) -> None:
        """#20405: PR no-flow + new PR cluster FAIL must emit FAIL with no-flow demoted to note."""
        with tempfile.TemporaryDirectory() as td:
            win = self._make_window(pathlib.Path(td))
            _write_summary(
                pathlib.Path(win["pr"]) / "throughput" / "summary.tsv",
                no_flow_cell="multi-v4-r1",
            )
            (pathlib.Path(win["pr"]) / "throughput-result.txt").write_text(
                "throughput_rc=1\n", encoding="utf-8"
            )
            _write_connectivity(
                pathlib.Path(win["pr"]) / "connectivity" / "connectivity.log",
                ["cluster: LAN host → internet (1.1.1.1)"],
            )
            proc, shards = self._run_gate(win)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertIn("verdict=FAIL", proc.stdout)
            self.assertIn("FAIL: connectivity failures worsened vs baseline:", proc.stdout)
            self.assertIn("throughput_pr_ordinary_void=PR: invalid/no-flow multi-v4-r1", proc.stdout)
            self.assertEqual(shards[-1]["verdict"], "FAIL")

    def test_pr_noflow_without_connectivity_fail_remains_void(self) -> None:
        """#20405: PR no-flow with clean connectivity still emits VOID."""
        with tempfile.TemporaryDirectory() as td:
            win = self._make_window(pathlib.Path(td))
            _write_summary(
                pathlib.Path(win["pr"]) / "throughput" / "summary.tsv",
                no_flow_cell="multi-v4-r1",
            )
            proc, shards = self._run_gate(win)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertIn("verdict=VOID", proc.stdout)
            self.assertEqual(shards[-1]["verdict"], "VOID")

    def test_control_noflow_still_voids_even_with_new_pr_connectivity_fail(self) -> None:
        """#20405: control invalidation stays global VOID (Precedence rule 2)."""
        with tempfile.TemporaryDirectory() as td:
            win = self._make_window(pathlib.Path(td))
            _write_summary(
                pathlib.Path(win["ctrl"]) / "throughput" / "summary.tsv",
                no_flow_cell="multi-v4-r1",
            )
            _write_connectivity(
                pathlib.Path(win["pr"]) / "connectivity" / "connectivity.log",
                ["cluster: LAN host → internet (1.1.1.1)"],
            )
            proc, shards = self._run_gate(win)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertIn("verdict=VOID", proc.stdout)
            self.assertEqual(shards[-1]["verdict"], "VOID")

    def test_pr_throughput_rc77_f158_remains_global_void_over_connectivity_fail(self) -> None:
        """#20405: F-158 rc=77 (throughput_rc=77 or command_rc=77) is global VOID (Precedence rule 2)."""
        with tempfile.TemporaryDirectory() as td:
            win = self._make_window(pathlib.Path(td))
            (pathlib.Path(win["pr"]) / "throughput-result.txt").write_text(
                "throughput_rc=77\n", encoding="utf-8"
            )
            _write_connectivity(
                pathlib.Path(win["pr"]) / "connectivity" / "connectivity.log",
                ["cluster: LAN host → internet (1.1.1.1)"],
            )
            proc, shards = self._run_gate(win)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertIn("verdict=VOID", proc.stdout)
            self.assertIn("F-158", proc.stdout)
            self.assertNotIn("FAIL:", proc.stdout)
            self.assertEqual(shards[-1]["verdict"], "VOID")

            # command_rc=77 inside summary.tsv also stays global VOID even with connectivity FAIL.
            (pathlib.Path(win["pr"]) / "throughput-result.txt").write_text(
                "throughput_rc=1\n", encoding="utf-8"
            )
            _write_summary(
                pathlib.Path(win["pr"]) / "throughput" / "summary.tsv",
                no_flow_cell="multi-v4-r1",
                no_flow_rc=77,
            )
            proc2, shards2 = self._run_gate(win)
            self.assertEqual(proc2.returncode, 0, proc2.stderr)
            self.assertIn("verdict=VOID", proc2.stdout)
            self.assertIn("F-158", proc2.stdout)
            self.assertNotIn("FAIL:", proc2.stdout)
            self.assertEqual(shards2[-1]["verdict"], "VOID")


if __name__ == "__main__":
    unittest.main()
