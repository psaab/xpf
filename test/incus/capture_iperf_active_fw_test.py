#!/usr/bin/env python3
"""#19560 (residual of #579/#13069): capture_iperf.sh active-firewall detection.

``.codex/skills/iperf-grpc-tcpdump/scripts/capture_iperf.sh`` previously parsed
``show chassis cluster status`` with an unscoped
``$1 == node && $3 == "primary"`` check and short-circuited on ``fw0``.
Because control RG0 is rendered in the exact same ``node<id> <prio> primary``
format as data RGs (RG1/RG2), whenever ``fw0`` held RG0 while ``fw1`` owned
RG1/RG2 (the default left behind by ``userspace-native-gre-validation.sh``),
``capture_iperf.sh`` selected standby ``xpf-userspace-fw0`` as
``active_firewall``, collected ``fw-stats-before/after`` and LAN/WAN tcpdumps
on the standby, and reported ``active_firewall=xpf-userspace-fw0``.

Every end-to-end test here runs the REAL ``capture_iperf.sh`` against fake
``incus`` / ``iperf3`` / ``grpcurl`` binaries in an allowlisted environment, so
reverting ``capture_iperf.sh`` reproduces the exact standby-selection,
fail-open, stdin-drain, and timeout defects.
"""

from __future__ import annotations

import dataclasses
import os
import pathlib
import subprocess
import tempfile
import textwrap
import time
import unittest


ROOT = pathlib.Path(__file__).resolve().parents[2]
CAPTURE_IPERF = (
    ROOT / ".codex" / "skills" / "iperf-grpc-tcpdump" / "scripts" / "capture_iperf.sh"
)

_FAKE_IPERF_JSON = (
    '{"end":{"sum_sent":{"bits_per_second":12500000000.0,"retransmits":0}},'
    '"intervals":[{"sum":{"bits_per_second":12500000000.0}}]}'
)


@dataclasses.dataclass(frozen=True)
class CaptureResult:
    proc: subprocess.CompletedProcess[str]
    incus_lines: list[str]
    grpcurl_lines: list[str]
    artifact_dir_created: bool
    summary: str
    stdin_leaks: list[str]


def _status(
    local: str,
    rgs: list[tuple[int, list[tuple[str, int, str]]]],
    *,
    header_extra: str = "",
    per_rg_extra: str = "",
) -> str:
    """Build realistic `show chassis cluster status` output (pkg/cluster/status.go)."""
    lines = [
        "Monitor Failure codes:",
        "    CS  Cold Sync monitoring        FL  Fabric Connection monitoring",
        "    IF  Interface monitoring        IP  IP monitoring",
        "    CF  Config Sync monitoring",
        "",
        "Cluster ID: 1",
        f"Node name: {local}",
    ]
    if header_extra:
        lines.append(header_extra.rstrip("\n"))
    lines.extend(
        [
            "",
            "Software version: 0.0.0-dev",
            "HA protocol version: 3",
            "",
            "Node   Priority Status         Preempt  Manual   Monitor-failures",
            "",
        ]
    )
    for rg_id, rows in rgs:
        lines.append(f"Redundancy group: {rg_id} , Failover count: 1")
        for idx, (node, prio, state) in enumerate(rows):
            lines.append(f"{node:<6} {prio:<8} {state:<14} no       no       None")
            if idx == 0:
                lines.append("  Takeover ready: yes")
                lines.append("  Transfer ready: yes")
                if per_rg_extra:
                    lines.append(per_rg_extra.rstrip("\n"))
        lines.append("")
    return "\n".join(lines)


def _write_exec(path: pathlib.Path, body: str) -> None:
    path.write_text(body, encoding="utf-8")
    path.chmod(0o755)


class CaptureIperfActiveFwTests(unittest.TestCase):
    maxDiff = None

    def _run_capture(
        self,
        *,
        fw0_status: str | None,
        fw1_status: str | None,
        fw0_rc: int = 0,
        fw1_rc: int = 0,
        fw0_sleep: int = 0,
        fw1_sleep: int = 0,
        status_probe_timeout: int | None = None,
        family: str = "6",
        tcpdump_banner_mode: str = "text",
        cluster_env: str | None = None,
        extra_args: list[str] | None = None,
        stdin_text: str | None = None,
        check_stdin: bool = False,
        run_timeout: int = 15,
    ) -> CaptureResult:
        """Run the real capture_iperf.sh with hermetic fake binaries and minimal env."""
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = pathlib.Path(tmp)
            bin_dir = tmp_path / "bin"
            bin_dir.mkdir()
            artifact_dir = tmp_path / "artifacts"
            incus_log = tmp_path / "incus.log"
            grpcurl_log = tmp_path / "grpcurl.log"
            stdin_leak_log = tmp_path / "stdin-leaks.log"

            fw0_file = tmp_path / "fw0-status.txt"
            fw1_file = tmp_path / "fw1-status.txt"
            fw0_file.write_text(fw0_status or "", encoding="utf-8")
            fw1_file.write_text(fw1_status or "", encoding="utf-8")

            _write_exec(bin_dir / "iperf3", "#!/usr/bin/env bash\nexit 0\n")
            _write_exec(
                bin_dir / "grpcurl",
                textwrap.dedent(
                    """\
                    #!/usr/bin/env bash
                    args="$*"
                    printf '%s\\n' "${args//$'\\n'/ }" >> "$GRPCURL_LOG"
                    printf 'grpc capture ok\\n'
                    """
                ),
            )
            _write_exec(
                bin_dir / "incus",
                textwrap.dedent(
                    f"""\
                    #!/usr/bin/env bash
                    printf '%s\\n' "$*" >> "$INCUS_LOG"
                    if [[ "${{CHECK_STDIN:-0}}" == "1" ]]; then
                      if IFS= read -r -t 0.1 leaked; then
                        printf '%s :: %s\\n' "$*" "$leaked" >> "$STDIN_LEAK_LOG"
                      fi
                    fi
                    vm="${{2:-}}"
                    case "$*" in
                      *"show chassis cluster status"*)
                        case "$vm" in
                          *fw0)
                            if [[ "${{FW0_SLEEP_SEC:-0}}" -gt 0 ]]; then
                              exec sleep "$FW0_SLEEP_SEC"
                            fi
                            cat "$FW0_STATUS_FILE"
                            exit "$FW0_STATUS_RC"
                            ;;
                          *fw1)
                            if [[ "${{FW1_SLEEP_SEC:-0}}" -gt 0 ]]; then
                              exec sleep "$FW1_SLEEP_SEC"
                            fi
                            cat "$FW1_STATUS_FILE"
                            exit "$FW1_STATUS_RC"
                            ;;
                          *)
                            exit 1
                            ;;
                        esac
                        ;;
                      *"show chassis cluster data-plane statistics"*)
                        printf 'Userspace dataplane helper:\\n  Enabled: true\\n  RX packets: 42\\n'
                        exit 0
                        ;;
                      *"command -v tcpdump"*)
                        exit 0
                        ;;
                      *"tcpdump -ni "*)
                        case "${{TCPDUMP_BANNER_MODE:-text}}" in
                          text)
                            printf 'tcpdump: verbose output suppressed, use -v[v]... for full protocol decode\\n'
                            printf 'listening on eth0, link-type EN10MB (Ethernet), snapshot length 262144 bytes\\n'
                            exit 0
                            ;;
                          prefixed)
                            printf 'tcpdump: listening on eth0, link-type EN10MB\\n'
                            exit 0
                            ;;
                          dead)
                            printf 'tcpdump: eth0: No such device exists\\n'
                            exit 1
                            ;;
                          *)
                            exit 1
                            ;;
                        esac
                        ;;
                      *"iperf3 "*)
                        printf '%s\\n' '{_FAKE_IPERF_JSON}'
                        exit 0
                        ;;
                      *)
                        exit 0
                        ;;
                    esac
                    """
                ),
            )

            # Allowlisted minimal env so ambient MOUSE_TARGET_NAME, BASH_ENV,
            # BPFRX_CLUSTER_ENV, etc. cannot leak into hermetic tests.
            env: dict[str, str] = {
                "PATH": f"{bin_dir}:{os.environ.get('PATH', '/usr/bin:/bin')}",
                "HOME": str(tmp_path),
                "LC_ALL": "C",
                "INCUS_LOG": str(incus_log),
                "GRPCURL_LOG": str(grpcurl_log),
                "STDIN_LEAK_LOG": str(stdin_leak_log),
                "CHECK_STDIN": "1" if check_stdin else "0",
                "FW0_STATUS_FILE": str(fw0_file),
                "FW1_STATUS_FILE": str(fw1_file),
                "FW0_STATUS_RC": str(fw0_rc),
                "FW1_STATUS_RC": str(fw1_rc),
                "FW0_SLEEP_SEC": str(fw0_sleep),
                "FW1_SLEEP_SEC": str(fw1_sleep),
                "TCPDUMP_BANNER_MODE": tcpdump_banner_mode,
            }
            if "TMPDIR" in os.environ:
                env["TMPDIR"] = os.environ["TMPDIR"]
            if status_probe_timeout is not None:
                env["STATUS_PROBE_TIMEOUT"] = str(status_probe_timeout)
            if cluster_env is not None:
                env["BPFRX_CLUSTER_ENV"] = cluster_env

            cmd = [
                str(CAPTURE_IPERF),
                "--family",
                family,
                "--duration",
                "1",
                "--artifact-dir",
                str(artifact_dir),
            ]
            if extra_args:
                cmd.extend(extra_args)

            proc = subprocess.run(
                cmd,
                env=env,
                input=stdin_text,
                capture_output=True,
                text=True,
                check=False,
                timeout=run_timeout,
            )
            incus_lines = (
                incus_log.read_text(encoding="utf-8").splitlines()
                if incus_log.exists()
                else []
            )
            grpcurl_lines = (
                grpcurl_log.read_text(encoding="utf-8").splitlines()
                if grpcurl_log.exists()
                else []
            )
            stdin_leaks = (
                stdin_leak_log.read_text(encoding="utf-8").splitlines()
                if stdin_leak_log.exists()
                else []
            )
            artifact_dir_created = artifact_dir.exists()
            summary_path = artifact_dir / "summary.txt"
            summary = (
                summary_path.read_text(encoding="utf-8")
                if summary_path.exists()
                else ""
            )
            return CaptureResult(
                proc=proc,
                incus_lines=incus_lines,
                grpcurl_lines=grpcurl_lines,
                artifact_dir_created=artifact_dir_created,
                summary=summary,
                stdin_leaks=stdin_leaks,
            )

    def _assert_no_capture_side_effects(self, res: CaptureResult) -> None:
        self.assertFalse(
            res.artifact_dir_created,
            "ARTIFACT_DIR was created despite failed active-firewall detection",
        )
        self.assertEqual(
            res.grpcurl_lines,
            [],
            f"grpcurl ran despite failed detection: {res.grpcurl_lines}",
        )
        for line in res.incus_lines:
            self.assertNotIn(
                "data-plane statistics",
                line,
                f"stats capture ran despite failed detection: {res.incus_lines}",
            )
            self.assertNotIn(
                "tcpdump",
                line,
                f"tcpdump ran despite failed detection: {res.incus_lines}",
            )
            self.assertNotIn(
                "iperf3",
                line,
                f"iperf3 ran despite failed detection: {res.incus_lines}",
            )

    def _assert_captured_only_on(
        self,
        res: CaptureResult,
        *,
        active_vm: str,
        standby_vm: str,
        lan_if: str,
        wan_if: str,
        family: str = "6",
    ) -> None:
        self.assertTrue(
            res.artifact_dir_created,
            "ARTIFACT_DIR was not created on successful capture",
        )
        self.assertIn(
            "exec loss:xpf-userspace-fw0 -- cli -c show chassis cluster status",
            res.incus_lines,
        )
        self.assertIn(
            "exec loss:xpf-userspace-fw1 -- cli -c show chassis cluster status",
            res.incus_lines,
        )
        if family == "6":
            self.assertEqual(
                len(res.grpcurl_lines),
                1,
                f"expected 1 grpcurl call for family 6: {res.grpcurl_lines}",
            )
        else:
            self.assertEqual(
                res.grpcurl_lines,
                [],
                f"grpcurl should not run for family 4: {res.grpcurl_lines}",
            )
            self.assertIn("family=4\n", res.summary)
            self.assertTrue(
                any(
                    "loss:xpf-mouse-target" in ln and "tcpdump" in ln
                    for ln in res.incus_lines
                ),
                f"expected IPv4 target tcpdump on loss:xpf-mouse-target: {res.incus_lines}",
            )

        stats_calls = [
            ln
            for ln in res.incus_lines
            if "show chassis cluster data-plane statistics" in ln
        ]
        self.assertEqual(
            len(stats_calls),
            2,
            f"expected before/after stats calls on {active_vm}: {stats_calls}",
        )
        for ln in stats_calls:
            self.assertIn(f"loss:{active_vm}", ln)
            self.assertNotIn(f"loss:{standby_vm}", ln)

        fw_tcpdump_calls = [
            ln for ln in res.incus_lines if "tcpdump -ni " in ln and ("ge-" in ln)
        ]
        self.assertEqual(
            len(fw_tcpdump_calls),
            2,
            f"expected LAN/WAN tcpdump calls on {active_vm}: {fw_tcpdump_calls}",
        )
        self.assertTrue(
            any(f"loss:{active_vm}" in ln and lan_if in ln for ln in fw_tcpdump_calls),
            f"missing LAN tcpdump on {active_vm} ({lan_if}): {fw_tcpdump_calls}",
        )
        self.assertTrue(
            any(f"loss:{active_vm}" in ln and wan_if in ln for ln in fw_tcpdump_calls),
            f"missing WAN tcpdump on {active_vm} ({wan_if}): {fw_tcpdump_calls}",
        )
        self.assertFalse(
            any(f"loss:{standby_vm}" in ln for ln in fw_tcpdump_calls),
            f"standby {standby_vm} ran tcpdump: {fw_tcpdump_calls}",
        )

    # ---- headline #19560 defect: RG0 on fw0, data RGs (RG1/RG2) on fw1 ---

    def test_split_rg0_on_fw0_data_rgs_on_fw1_selects_fw1(self) -> None:
        fw0 = _status(
            "node0",
            [
                (0, [("node0", 200, "primary"), ("node1", 100, "secondary")]),
                (1, [("node0", 100, "secondary"), ("node1", 200, "primary")]),
                (2, [("node0", 100, "secondary"), ("node1", 200, "primary")]),
            ],
        )
        fw1 = _status(
            "node1",
            [
                (0, [("node1", 100, "secondary"), ("node0", 200, "primary")]),
                (1, [("node1", 200, "primary"), ("node0", 100, "secondary")]),
                (2, [("node1", 200, "primary"), ("node0", 100, "secondary")]),
            ],
        )
        res = self._run_capture(fw0_status=fw0, fw1_status=fw1)
        self.assertEqual(res.proc.returncode, 0, res.proc.stderr)
        self.assertIn("active_firewall=xpf-userspace-fw1\n", res.summary)
        self.assertIn("firewall_lan_if=ge-7-0-1\n", res.summary)
        self.assertIn("firewall_wan_if=ge-7-0-2\n", res.summary)
        self.assertNotIn("active_firewall=xpf-userspace-fw0", res.summary)
        self._assert_captured_only_on(
            res,
            active_vm="xpf-userspace-fw1",
            standby_vm="xpf-userspace-fw0",
            lan_if="ge-7-0-1",
            wan_if="ge-7-0-2",
            family="6",
        )

    def test_split_rg0_on_fw0_data_rgs_on_fw1_family4_selects_fw1(self) -> None:
        fw0 = _status(
            "node0",
            [
                (0, [("node0", 200, "primary"), ("node1", 100, "secondary")]),
                (1, [("node0", 100, "secondary"), ("node1", 200, "primary")]),
                (2, [("node0", 100, "secondary"), ("node1", 200, "primary")]),
            ],
        )
        fw1 = _status(
            "node1",
            [
                (0, [("node1", 100, "secondary"), ("node0", 200, "primary")]),
                (1, [("node1", 200, "primary"), ("node0", 100, "secondary")]),
                (2, [("node1", 200, "primary"), ("node0", 100, "secondary")]),
            ],
        )
        res = self._run_capture(fw0_status=fw0, fw1_status=fw1, family="4")
        self.assertEqual(res.proc.returncode, 0, res.proc.stderr)
        self.assertIn("active_firewall=xpf-userspace-fw1\n", res.summary)
        self.assertIn("firewall_lan_if=ge-7-0-1\n", res.summary)
        self.assertIn("firewall_wan_if=ge-7-0-2\n", res.summary)
        self._assert_captured_only_on(
            res,
            active_vm="xpf-userspace-fw1",
            standby_vm="xpf-userspace-fw0",
            lan_if="ge-7-0-1",
            wan_if="ge-7-0-2",
            family="4",
        )

    # ---- normal single-owner states (controls) ---------------------------

    def test_normal_fw0_primary_selects_fw0(self) -> None:
        fw0 = _status(
            "node0",
            [
                (0, [("node0", 200, "primary"), ("node1", 100, "secondary")]),
                (1, [("node0", 200, "primary"), ("node1", 100, "secondary")]),
                (2, [("node0", 200, "primary"), ("node1", 100, "secondary")]),
            ],
        )
        fw1 = _status(
            "node1",
            [
                (0, [("node1", 100, "secondary"), ("node0", 200, "primary")]),
                (1, [("node1", 100, "secondary"), ("node0", 200, "primary")]),
                (2, [("node1", 100, "secondary"), ("node0", 200, "primary")]),
            ],
        )
        res = self._run_capture(fw0_status=fw0, fw1_status=fw1)
        self.assertEqual(res.proc.returncode, 0, res.proc.stderr)
        self.assertIn("active_firewall=xpf-userspace-fw0\n", res.summary)
        self.assertIn("firewall_lan_if=ge-0-0-1\n", res.summary)
        self.assertIn("firewall_wan_if=ge-0-0-2\n", res.summary)
        self._assert_captured_only_on(
            res,
            active_vm="xpf-userspace-fw0",
            standby_vm="xpf-userspace-fw1",
            lan_if="ge-0-0-1",
            wan_if="ge-0-0-2",
        )

    def test_normal_fw1_primary_selects_fw1(self) -> None:
        fw0 = _status(
            "node0",
            [
                (0, [("node0", 100, "secondary"), ("node1", 200, "primary")]),
                (1, [("node0", 100, "secondary"), ("node1", 200, "primary")]),
                (2, [("node0", 100, "secondary"), ("node1", 200, "primary")]),
            ],
        )
        fw1 = _status(
            "node1",
            [
                (0, [("node1", 200, "primary"), ("node0", 100, "secondary")]),
                (1, [("node1", 200, "primary"), ("node0", 100, "secondary")]),
                (2, [("node1", 200, "primary"), ("node0", 100, "secondary")]),
            ],
        )
        res = self._run_capture(fw0_status=fw0, fw1_status=fw1)
        self.assertEqual(res.proc.returncode, 0, res.proc.stderr)
        self.assertIn("active_firewall=xpf-userspace-fw1\n", res.summary)
        self._assert_captured_only_on(
            res,
            active_vm="xpf-userspace-fw1",
            standby_vm="xpf-userspace-fw0",
            lan_if="ge-7-0-1",
            wan_if="ge-7-0-2",
        )

    def test_peer_unreachable_fw1_primary_selects_fw1(self) -> None:
        fw1 = _status(
            "node1",
            [
                (0, [("node1", 200, "primary")]),
                (1, [("node1", 200, "primary")]),
                (2, [("node1", 200, "primary")]),
            ],
        )
        res = self._run_capture(fw0_status="", fw0_rc=1, fw1_status=fw1)
        self.assertEqual(res.proc.returncode, 0, res.proc.stderr)
        self.assertIn("active_firewall=xpf-userspace-fw1\n", res.summary)
        self._assert_captured_only_on(
            res,
            active_vm="xpf-userspace-fw1",
            standby_vm="xpf-userspace-fw0",
            lan_if="ge-7-0-1",
            wan_if="ge-7-0-2",
        )

    def test_hung_peer_times_out_to_unreachable_and_selects_healthy_primary(
        self,
    ) -> None:
        fw1 = _status(
            "node1",
            [
                (0, [("node1", 200, "primary")]),
                (1, [("node1", 200, "primary")]),
                (2, [("node1", 200, "primary")]),
            ],
        )
        t0 = time.monotonic()
        res = self._run_capture(
            fw0_status="",
            fw0_sleep=30,
            fw1_status=fw1,
            status_probe_timeout=1,
            run_timeout=10,
        )
        elapsed = time.monotonic() - t0
        self.assertEqual(res.proc.returncode, 0, res.proc.stderr)
        self.assertLess(elapsed, 8.0, f"hung peer was not timed out promptly ({elapsed:.1f}s)")
        self.assertIn("active_firewall=xpf-userspace-fw1\n", res.summary)
        self._assert_captured_only_on(
            res,
            active_vm="xpf-userspace-fw1",
            standby_vm="xpf-userspace-fw0",
            lan_if="ge-7-0-1",
            wan_if="ge-7-0-2",
        )

    def test_incus_exec_receives_dev_null_not_caller_stdin(self) -> None:
        fw0 = _status(
            "node0",
            [
                (0, [("node0", 200, "primary"), ("node1", 100, "secondary")]),
                (1, [("node0", 100, "secondary"), ("node1", 200, "primary")]),
                (2, [("node0", 100, "secondary"), ("node1", 200, "primary")]),
            ],
        )
        fw1 = _status(
            "node1",
            [
                (0, [("node1", 100, "secondary"), ("node0", 200, "primary")]),
                (1, [("node1", 200, "primary"), ("node0", 100, "secondary")]),
                (2, [("node1", 200, "primary"), ("node0", 100, "secondary")]),
            ],
        )
        res = self._run_capture(
            fw0_status=fw0,
            fw1_status=fw1,
            family="4",
            stdin_text="STALE_STDIN_SENTINEL_19560\n",
            check_stdin=True,
        )
        self.assertEqual(res.proc.returncode, 0, res.proc.stderr)
        self.assertEqual(
            res.stdin_leaks,
            [],
            f"incus exec consumed caller stdin instead of /dev/null: {res.stdin_leaks}",
        )
        self.assertIn("active_firewall=xpf-userspace-fw1\n", res.summary)

    def test_held_secondary_and_readiness_text_do_not_confuse_parser(self) -> None:
        fw0 = _status(
            "node0",
            [
                (0, [("node0", 200, "primary"), ("node1", 100, "secondary")]),
                (1, [("node0", 100, "secondary"), ("node1", 200, "primary")]),
                (2, [("node0", 100, "secondary"), ("node1", 200, "primary")]),
            ],
            header_extra=(
                "Held secondary: kernel upgrade candidate armed; primary promotion held\n"
                "Warning: node0 primary state is informational only"
            ),
            per_rg_extra=(
                "  Transfer ready: no (peer secondary not ready to become primary)\n"
                "  Forwarding: standby (not primary)"
            ),
        )
        fw1 = _status(
            "node1",
            [
                (0, [("node1", 100, "secondary"), ("node0", 200, "primary")]),
                (1, [("node1", 200, "primary"), ("node0", 100, "secondary")]),
                (2, [("node1", 200, "primary"), ("node0", 100, "secondary")]),
            ],
            per_rg_extra="  Forwarding: active",
        )
        res = self._run_capture(fw0_status=fw0, fw1_status=fw1)
        self.assertEqual(res.proc.returncode, 0, res.proc.stderr)
        self.assertIn("active_firewall=xpf-userspace-fw1\n", res.summary)
        self._assert_captured_only_on(
            res,
            active_vm="xpf-userspace-fw1",
            standby_vm="xpf-userspace-fw0",
            lan_if="ge-7-0-1",
            wan_if="ge-7-0-2",
        )

    def test_node_token_exact_match_no_prefix_collision(self) -> None:
        # node1 row first, node10 primary row second: a prefix match would
        # misread node10 as node1 and wrongly select fw0.
        fw0 = _status(
            "node1",
            [
                (1, [("node1", 100, "secondary"), ("node10", 200, "primary")]),
            ],
        )
        fw1 = _status(
            "node10",
            [
                (1, [("node10", 200, "primary"), ("node1", 100, "secondary")]),
            ],
        )
        res = self._run_capture(fw0_status=fw0, fw1_status=fw1)
        self.assertEqual(res.proc.returncode, 0, res.proc.stderr)
        self.assertIn("active_firewall=xpf-userspace-fw1\n", res.summary)
        self._assert_captured_only_on(
            res,
            active_vm="xpf-userspace-fw1",
            standby_vm="xpf-userspace-fw0",
            lan_if="ge-7-0-1",
            wan_if="ge-7-0-2",
        )

    # ---- error & ambiguous states: must fail closed before side effects --

    def test_rg0_only_primary_on_fw0_no_data_rgs_fails_closed(self) -> None:
        fw0 = _status(
            "node0",
            [(0, [("node0", 200, "primary"), ("node1", 100, "secondary")])],
        )
        res = self._run_capture(fw0_status=fw0, fw1_status="", fw1_rc=1)
        self.assertEqual(res.proc.returncode, 1)
        self.assertIn("no data redundancy groups", res.proc.stderr)
        self._assert_no_capture_side_effects(res)

    def test_split_data_rgs_rg1_on_fw0_rg2_on_fw1_fails_closed(self) -> None:
        fw0 = _status(
            "node0",
            [
                (0, [("node0", 200, "primary"), ("node1", 100, "secondary")]),
                (1, [("node0", 200, "primary"), ("node1", 100, "secondary")]),
                (2, [("node0", 100, "secondary"), ("node1", 200, "primary")]),
            ],
        )
        fw1 = _status(
            "node1",
            [
                (0, [("node1", 100, "secondary"), ("node0", 200, "primary")]),
                (1, [("node1", 100, "secondary"), ("node0", 200, "primary")]),
                (2, [("node1", 200, "primary"), ("node0", 100, "secondary")]),
            ],
        )
        res = self._run_capture(fw0_status=fw0, fw1_status=fw1)
        self.assertEqual(res.proc.returncode, 1)
        self.assertIn("split data-RG ownership", res.proc.stderr)
        self.assertIn("xpf-userspace-fw0", res.proc.stderr)
        self.assertIn("xpf-userspace-fw1", res.proc.stderr)
        self._assert_no_capture_side_effects(res)

    def test_split_brain_both_nodes_primary_fails_closed(self) -> None:
        fw0 = _status(
            "node0",
            [
                (0, [("node0", 200, "primary")]),
                (1, [("node0", 200, "primary")]),
                (2, [("node0", 200, "primary")]),
            ],
        )
        fw1 = _status(
            "node1",
            [
                (0, [("node1", 200, "primary")]),
                (1, [("node1", 200, "primary")]),
                (2, [("node1", 200, "primary")]),
            ],
        )
        res = self._run_capture(fw0_status=fw0, fw1_status=fw1)
        self.assertEqual(res.proc.returncode, 1)
        self.assertIn("split-brain", res.proc.stderr)
        self.assertIn("xpf-userspace-fw0", res.proc.stderr)
        self.assertIn("xpf-userspace-fw1", res.proc.stderr)
        self._assert_no_capture_side_effects(res)

    def test_partial_split_brain_fw0_all_data_fw1_rg1_primary_fails_closed(
        self,
    ) -> None:
        fw0 = _status(
            "node0",
            [
                (1, [("node0", 200, "primary")]),
                (2, [("node0", 200, "primary")]),
            ],
        )
        fw1 = _status(
            "node1",
            [
                (1, [("node1", 200, "primary")]),
                (2, [("node1", 100, "secondary")]),
            ],
        )
        res = self._run_capture(fw0_status=fw0, fw1_status=fw1)
        self.assertEqual(res.proc.returncode, 1)
        self.assertIn("partial split-brain", res.proc.stderr)
        self.assertIn("xpf-userspace-fw0", res.proc.stderr)
        self.assertIn("xpf-userspace-fw1", res.proc.stderr)
        self._assert_no_capture_side_effects(res)

    def test_both_standby_with_rg0_primary_on_fw0_fails_closed(self) -> None:
        fw0 = _status(
            "node0",
            [
                (0, [("node0", 200, "primary"), ("node1", 100, "secondary")]),
                (1, [("node0", 100, "secondary-hold"), ("node1", 100, "secondary")]),
                (2, [("node0", 100, "secondary"), ("node1", 100, "secondary-hold")]),
            ],
        )
        fw1 = _status(
            "node1",
            [
                (0, [("node1", 100, "secondary"), ("node0", 200, "primary")]),
                (1, [("node1", 100, "secondary"), ("node0", 100, "secondary-hold")]),
                (2, [("node1", 100, "secondary-hold"), ("node0", 100, "secondary")]),
            ],
        )
        res = self._run_capture(fw0_status=fw0, fw1_status=fw1)
        self.assertEqual(res.proc.returncode, 1)
        self.assertIn("no active data-RG primary", res.proc.stderr)
        self._assert_no_capture_side_effects(res)

    def test_both_unreachable_fails_closed(self) -> None:
        res = self._run_capture(fw0_status="", fw0_rc=1, fw1_status="", fw1_rc=1)
        self.assertEqual(res.proc.returncode, 1)
        self.assertIn("failed to detect active firewall", res.proc.stderr)
        self._assert_no_capture_side_effects(res)

    def test_malformed_rg_header_fails_closed(self) -> None:
        fw0 = textwrap.dedent(
            """\
            Node name: node0

            Redundancy group: 1 , Failover count: 0
            node0   200      primary        no       no       None

            Redundancy group: <corrupt> , Failover count: 0
            node0   200      primary        no       no       None
            """
        )
        fw1 = _status(
            "node1",
            [
                (1, [("node1", 100, "secondary"), ("node0", 200, "primary")]),
            ],
        )
        res = self._run_capture(fw0_status=fw0, fw1_status=fw1)
        self.assertEqual(res.proc.returncode, 1)
        self.assertIn("malformed", res.proc.stderr)
        self._assert_no_capture_side_effects(res)

    def test_stray_row_outside_rg_block_fails_closed(self) -> None:
        fw0 = textwrap.dedent(
            """\
            Node name: node0
            node0   200      primary        no       no       None

            Redundancy group: 1 , Failover count: 0
            node0   100      secondary      no       no       None
            """
        )
        fw1 = _status(
            "node1",
            [
                (1, [("node1", 100, "secondary")]),
            ],
        )
        res = self._run_capture(fw0_status=fw0, fw1_status=fw1)
        self.assertEqual(res.proc.returncode, 1)
        self.assertIn("outside any Redundancy group block", res.proc.stderr)
        self._assert_no_capture_side_effects(res)

    def test_missing_local_row_in_one_data_rg_fails_closed(self) -> None:
        fw0 = _status(
            "node0",
            [
                (1, [("node0", 200, "primary"), ("node1", 100, "secondary")]),
                (2, [("node1", 200, "primary")]),
            ],
        )
        fw1 = _status(
            "node1",
            [
                (1, [("node1", 100, "secondary")]),
                (2, [("node1", 100, "secondary")]),
            ],
        )
        res = self._run_capture(fw0_status=fw0, fw1_status=fw1)
        self.assertEqual(res.proc.returncode, 1)
        self.assertIn("missing local row", res.proc.stderr)
        self._assert_no_capture_side_effects(res)

    def test_duplicate_rg_block_fails_closed(self) -> None:
        fw0 = textwrap.dedent(
            """\
            Node name: node0

            Redundancy group: 1 , Failover count: 0
            node0   200      primary        no       no       None

            Redundancy group: 1 , Failover count: 0
            node0   200      primary        no       no       None
            """
        )
        fw1 = _status("node1", [(1, [("node1", 100, "secondary")])])
        res = self._run_capture(fw0_status=fw0, fw1_status=fw1)
        self.assertEqual(res.proc.returncode, 1)
        self.assertIn("duplicate Redundancy group", res.proc.stderr)
        self._assert_no_capture_side_effects(res)

    def test_cli_error_exit_with_primary_text_on_stdout_fails_closed(self) -> None:
        fw0 = _status("node0", [(1, [("node0", 200, "primary")])])
        fw1 = _status("node1", [(1, [("node1", 100, "secondary")])])
        res = self._run_capture(fw0_status=fw0, fw0_rc=1, fw1_status=fw1)
        self.assertEqual(res.proc.returncode, 1)
        self.assertIn("failed to query cluster status", res.proc.stderr)
        self._assert_no_capture_side_effects(res)

    # ---- INVALID reachable peer paired with PRIMARY fw1: MUST fail closed --

    def _primary_fw1_status(self) -> str:
        return _status(
            "node1",
            [
                (0, [("node1", 100, "secondary"), ("node0", 200, "primary")]),
                (1, [("node1", 200, "primary"), ("node0", 100, "secondary")]),
                (2, [("node1", 200, "primary"), ("node0", 100, "secondary")]),
            ],
        )

    def test_invalid_empty_rc0_fw0_with_primary_fw1_fails_closed(self) -> None:
        res = self._run_capture(
            fw0_status="", fw0_rc=0, fw1_status=self._primary_fw1_status()
        )
        self.assertEqual(res.proc.returncode, 1)
        self.assertIn("INVALID", res.proc.stderr)
        self._assert_no_capture_side_effects(res)

    def test_invalid_missing_row_standby_fw0_with_primary_fw1_fails_closed(
        self,
    ) -> None:
        # Incomplete status where primary_count == 0 (rg1=secondary, rg2 missing
        # local row) MUST emit INVALID, not STANDBY, so it fails closed even
        # when fw1 reports PRIMARY.
        fw0 = _status(
            "node0",
            [
                (1, [("node0", 100, "secondary"), ("node1", 200, "primary")]),
                (2, [("node1", 200, "primary")]),
            ],
        )
        res = self._run_capture(fw0_status=fw0, fw1_status=self._primary_fw1_status())
        self.assertEqual(res.proc.returncode, 1)
        self.assertIn("INVALID", res.proc.stderr)
        self.assertIn("missing local row", res.proc.stderr)
        self._assert_no_capture_side_effects(res)

    def test_invalid_malformed_rg_header_fw0_with_primary_fw1_fails_closed(
        self,
    ) -> None:
        fw0 = textwrap.dedent(
            """\
            Node name: node0

            Redundancy group: 1 , Failover count: 0
            node0   100      secondary      no       no       None

            Redundancy group: <corrupt> , Failover count: 0
            """
        )
        res = self._run_capture(fw0_status=fw0, fw1_status=self._primary_fw1_status())
        self.assertEqual(res.proc.returncode, 1)
        self.assertIn("INVALID", res.proc.stderr)
        self._assert_no_capture_side_effects(res)

    def test_invalid_rg0_only_fw0_with_primary_fw1_fails_closed(self) -> None:
        fw0 = _status(
            "node0",
            [(0, [("node0", 200, "primary"), ("node1", 100, "secondary")])],
        )
        res = self._run_capture(fw0_status=fw0, fw1_status=self._primary_fw1_status())
        self.assertEqual(res.proc.returncode, 1)
        self.assertIn("INVALID", res.proc.stderr)
        self.assertIn("no data redundancy groups", res.proc.stderr)
        self._assert_no_capture_side_effects(res)

    def test_invalid_duplicate_rg_fw0_with_primary_fw1_fails_closed(self) -> None:
        fw0 = textwrap.dedent(
            """\
            Node name: node0

            Redundancy group: 1 , Failover count: 0
            node0   100      secondary      no       no       None

            Redundancy group: 1 , Failover count: 0
            node0   100      secondary      no       no       None
            """
        )
        res = self._run_capture(fw0_status=fw0, fw1_status=self._primary_fw1_status())
        self.assertEqual(res.proc.returncode, 1)
        self.assertIn("INVALID", res.proc.stderr)
        self._assert_no_capture_side_effects(res)

    def test_invalid_stray_row_fw0_with_primary_fw1_fails_closed(self) -> None:
        fw0 = textwrap.dedent(
            """\
            Node name: node0
            node0   100      secondary      no       no       None

            Redundancy group: 1 , Failover count: 0
            node0   100      secondary      no       no       None
            """
        )
        res = self._run_capture(fw0_status=fw0, fw1_status=self._primary_fw1_status())
        self.assertEqual(res.proc.returncode, 1)
        self.assertIn("INVALID", res.proc.stderr)
        self._assert_no_capture_side_effects(res)

    def test_invalid_state_token_fw0_with_primary_fw1_fails_closed(self) -> None:
        fw0 = _status(
            "node0",
            [
                (1, [("node0", 100, "unknown(99)"), ("node1", 200, "primary")]),
                (2, [("node0", 100, "secondary"), ("node1", 200, "primary")]),
            ],
        )
        res = self._run_capture(fw0_status=fw0, fw1_status=self._primary_fw1_status())
        self.assertEqual(res.proc.returncode, 1)
        self.assertIn("INVALID", res.proc.stderr)
        self.assertIn("invalid cluster state token", res.proc.stderr)
        self._assert_no_capture_side_effects(res)

    def test_sole_reachable_dual_primary_peer_row_fails_closed(self) -> None:
        # Even when fw0 is UNREACHABLE, if fw1's own status reports both node1
        # and node0 as primary in RG1, fw1 MUST classify INVALID and fail closed.
        fw1 = _status(
            "node1",
            [
                (0, [("node1", 100, "secondary"), ("node0", 200, "primary")]),
                (1, [("node1", 200, "primary"), ("node0", 200, "primary")]),
                (2, [("node1", 200, "primary"), ("node0", 100, "secondary")]),
            ],
        )
        res = self._run_capture(fw0_status="", fw0_rc=1, fw1_status=fw1)
        self.assertEqual(res.proc.returncode, 1)
        self.assertIn("INVALID", res.proc.stderr)
        self.assertIn("dual-primary", res.proc.stderr)
        self._assert_no_capture_side_effects(res)

    # ---- sourcing hygiene: side-effect-free import -----------------------

    def test_sourcing_script_preserves_caller_vars_and_shell_opts(self) -> None:
        cmd = textwrap.dedent(
            f"""\
            set +e +u +o pipefail
            SCRIPT_DIR=/keep/script/dir
            PROJECT_ROOT=/keep/project/root
            source "{CAPTURE_IPERF}"
            printf 'SCRIPT_DIR=%s\\n' "$SCRIPT_DIR"
            printf 'PROJECT_ROOT=%s\\n' "$PROJECT_ROOT"
            case "$-" in *e*) echo "ERR_E_SET" ;; *) echo "NO_E" ;; esac
            case "$-" in *u*) echo "ERR_U_SET" ;; *) echo "NO_U" ;; esac
            if shopt -qo pipefail; then echo "ERR_PIPEFAIL_SET"; else echo "NO_PIPEFAIL"; fi
            data_rg_primary_verdict ""
            """
        )
        proc = subprocess.run(
            ["bash", "-c", cmd],
            capture_output=True,
            text=True,
            check=False,
            timeout=5,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        lines = proc.stdout.splitlines()
        self.assertEqual(lines[0], "SCRIPT_DIR=/keep/script/dir")
        self.assertEqual(lines[1], "PROJECT_ROOT=/keep/project/root")
        self.assertEqual(lines[2], "NO_E")
        self.assertEqual(lines[3], "NO_U")
        self.assertEqual(lines[4], "NO_PIPEFAIL")
        self.assertTrue(lines[5].startswith("INVALID "), lines[5])

    # ---- family 4 tcpdump readiness banner (#20409) ----------------------

    def test_family4_accepts_real_non_verbose_tcpdump_banner(self) -> None:
        fw0 = _status(
            "node0",
            [
                (0, [("node0", 200, "primary"), ("node1", 100, "secondary")]),
                (1, [("node0", 200, "primary"), ("node1", 100, "secondary")]),
                (2, [("node0", 200, "primary"), ("node1", 100, "secondary")]),
            ],
        )
        fw1 = _status(
            "node1",
            [
                (0, [("node1", 100, "secondary"), ("node0", 200, "primary")]),
                (1, [("node1", 100, "secondary"), ("node0", 200, "primary")]),
                (2, [("node1", 100, "secondary"), ("node0", 200, "primary")]),
            ],
        )
        res = self._run_capture(
            fw0_status=fw0,
            fw1_status=fw1,
            family="4",
            tcpdump_banner_mode="text",
        )
        self.assertEqual(res.proc.returncode, 0, res.proc.stderr)
        self._assert_captured_only_on(
            res,
            active_vm="xpf-userspace-fw0",
            standby_vm="xpf-userspace-fw1",
            lan_if="ge-0-0-1",
            wan_if="ge-0-0-2",
            family="4",
        )

    def test_family4_accepts_prefixed_tcpdump_banner(self) -> None:
        fw0 = _status("node0", [(1, [("node0", 200, "primary")])])
        fw1 = _status("node1", [(1, [("node1", 100, "secondary")])])
        res = self._run_capture(
            fw0_status=fw0,
            fw1_status=fw1,
            family="4",
            tcpdump_banner_mode="prefixed",
        )
        self.assertEqual(res.proc.returncode, 0, res.proc.stderr)
        self.assertTrue(
            any("iperf3 " in line for line in res.incus_lines),
            f"expected iperf3 to run after prefixed banner: {res.incus_lines}",
        )

    def test_family4_dead_tcpdump_fails_closed_before_iperf(self) -> None:
        fw0 = _status("node0", [(1, [("node0", 200, "primary")])])
        fw1 = _status("node1", [(1, [("node1", 100, "secondary")])])
        res = self._run_capture(
            fw0_status=fw0,
            fw1_status=fw1,
            family="4",
            tcpdump_banner_mode="dead",
        )
        self.assertEqual(res.proc.returncode, 1)
        self.assertIn("did not confirm capture readiness", res.proc.stderr)
        self.assertFalse(
            any("iperf3 " in line for line in res.incus_lines),
            f"iperf3 must not run when target tcpdump fails: {res.incus_lines}",
        )

    # ---- BPFRX_CLUSTER_ENV identity consistency (#20410) -----------------

    def test_tcp_cluster_env_family4_derives_consistent_tcp_identities(self) -> None:
        fw0 = _status(
            "node0",
            [
                (0, [("node0", 200, "primary"), ("node1", 100, "secondary")]),
                (1, [("node0", 200, "primary"), ("node1", 100, "secondary")]),
            ],
        )
        fw1 = _status(
            "node1",
            [
                (0, [("node1", 100, "secondary"), ("node0", 200, "primary")]),
                (1, [("node1", 100, "secondary"), ("node0", 200, "primary")]),
            ],
        )
        res = self._run_capture(
            fw0_status=fw0,
            fw1_status=fw1,
            family="4",
            cluster_env="test/incus/tcp-userspace-cluster.env",
        )
        self.assertEqual(res.proc.returncode, 0, res.proc.stderr)
        self.assertTrue(res.incus_lines)
        for line in res.incus_lines:
            self.assertNotIn("loss:", line, f"cross-cluster loss ref leaked: {line}")
            self.assertNotIn("xpf-userspace-", line, f"loss fw leaked: {line}")
            self.assertNotIn("cluster-userspace-host", line, f"loss client leaked: {line}")
        self.assertIn("exec tcp:xpf-tcp-fw0 -- cli -c show chassis cluster status", res.incus_lines)
        self.assertIn("exec tcp:xpf-tcp-fw1 -- cli -c show chassis cluster status", res.incus_lines)
        self.assertTrue(
            any("exec tcp:cluster-tcp-host -- iperf3 -c 172.16.80.210" in l for l in res.incus_lines),
            f"expected tcp client targeting tcp v4 IP: {res.incus_lines}",
        )
        self.assertTrue(
            any("exec tcp:xpf-tcp-target -- timeout " in l for l in res.incus_lines),
            f"expected target capture on tcp:xpf-tcp-target: {res.incus_lines}",
        )
        self.assertEqual(res.grpcurl_lines, [])
        self.assertIn("project=tcp\n", res.summary)
        self.assertIn("active_firewall=xpf-tcp-fw0\n", res.summary)
        self.assertIn("active_firewall_ref=tcp:xpf-tcp-fw0\n", res.summary)
        self.assertIn("client=tcp:cluster-tcp-host\n", res.summary)
        self.assertIn("target_instance=tcp:xpf-tcp-target\n", res.summary)
        self.assertIn("target=172.16.80.210\n", res.summary)

    def test_tcp_cluster_env_family6_avoids_loss_grpc_server_and_uses_tcp_target(
        self,
    ) -> None:
        fw0 = _status("node0", [(1, [("node0", 100, "secondary")])])
        fw1 = _status("node1", [(1, [("node1", 200, "primary")])])
        res = self._run_capture(
            fw0_status=fw0,
            fw1_status=fw1,
            family="6",
            cluster_env="test/incus/tcp-userspace-cluster.env",
        )
        self.assertEqual(res.proc.returncode, 0, res.proc.stderr)
        self.assertEqual(
            res.grpcurl_lines,
            [],
            f"tcp family 6 must not call loss gRPC capture server: {res.grpcurl_lines}",
        )
        for line in res.incus_lines:
            self.assertNotIn("loss:", line, f"cross-cluster loss ref leaked: {line}")
        self.assertTrue(
            any(
                "exec tcp:cluster-tcp-host -- iperf3 -6 -c 2001:559:8585:80::210" in l
                for l in res.incus_lines
            ),
            f"expected tcp client targeting tcp v6 IP: {res.incus_lines}",
        )
        self.assertTrue(
            any("exec tcp:xpf-tcp-target -- timeout " in l for l in res.incus_lines),
            f"expected target-side tcpdump on tcp:xpf-tcp-target: {res.incus_lines}",
        )
        self.assertIn("project=tcp\n", res.summary)
        self.assertIn("active_firewall_ref=tcp:xpf-tcp-fw1\n", res.summary)
        self.assertIn("client=tcp:cluster-tcp-host\n", res.summary)
        self.assertIn("target_instance=tcp:xpf-tcp-target\n", res.summary)
        self.assertIn("target=2001:559:8585:80::210\n", res.summary)
        self.assertNotIn("172.16.80.200:50051", res.summary)

    def test_conflicting_project_flag_with_tcp_env_fails_closed_before_incus(self) -> None:
        fw0 = _status("node0", [(1, [("node0", 200, "primary")])])
        fw1 = _status("node1", [(1, [("node1", 100, "secondary")])])
        res = self._run_capture(
            fw0_status=fw0,
            fw1_status=fw1,
            family="4",
            cluster_env="test/incus/tcp-userspace-cluster.env",
            extra_args=["--project", "loss"],
        )
        self.assertEqual(res.proc.returncode, 2)
        self.assertIn("conflicting --project 'loss'", res.proc.stderr)
        self.assertEqual(res.incus_lines, [], "must not run incus on project/env conflict")
        self._assert_no_capture_side_effects(res)


if __name__ == "__main__":
    unittest.main()
