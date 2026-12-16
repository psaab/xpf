#!/usr/bin/env python3
"""Regression tests for test/incus/capture-cold-stall.sh (#20496)."""

from __future__ import annotations

import ipaddress
import pathlib
import shutil
import struct
import subprocess
import tempfile
import unittest


SCRIPT = pathlib.Path(__file__).resolve().parent / "capture-cold-stall.sh"


def _tcp_header(sport: int, dport: int, flags: int, seq: int = 1) -> bytes:
    return struct.pack(
        "!HHIIBBHHH",
        sport,
        dport,
        seq,
        0,
        (5 << 4),  # data offset = 20 bytes
        flags,
        65535,
        0,
        0,
    )


def _eth_ipv4_tcp(src: str, dst: str, sport: int, dport: int, flags: int, vlan: int | None = None) -> bytes:
    tcp = _tcp_header(sport, dport, flags)
    ip = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        20 + len(tcp),
        1,
        0,
        64,
        6,
        0,
        ipaddress.IPv4Address(src).packed,
        ipaddress.IPv4Address(dst).packed,
    )
    dst_mac = b"\x00\x11\x22\x33\x44\x55"
    src_mac = b"\x66\x77\x88\x99\xaa\xbb"
    if vlan is not None:
        eth = dst_mac + src_mac + struct.pack("!HHH", 0x8100, vlan, 0x0800)
    else:
        eth = dst_mac + src_mac + struct.pack("!H", 0x0800)
    return eth + ip + tcp


def _eth_ipv6_tcp(src: str, dst: str, sport: int, dport: int, flags: int, vlan: int | None = None) -> bytes:
    tcp = _tcp_header(sport, dport, flags)
    ip6 = struct.pack(
        "!IHBB16s16s",
        6 << 28,
        len(tcp),
        6,  # Next Header = TCP
        64,
        ipaddress.IPv6Address(src).packed,
        ipaddress.IPv6Address(dst).packed,
    )
    dst_mac = b"\x00\x11\x22\x33\x44\x55"
    src_mac = b"\x66\x77\x88\x99\xaa\xbb"
    if vlan is not None:
        eth = dst_mac + src_mac + struct.pack("!HHH", 0x8100, vlan, 0x86DD)
    else:
        eth = dst_mac + src_mac + struct.pack("!H", 0x86DD)
    return eth + ip6 + tcp


def _write_pcap(path: pathlib.Path, frames: list[bytes]) -> None:
    # Standard libpcap little-endian header, DLT_EN10MB (1)
    header = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    out = bytearray(header)
    for idx, frame in enumerate(frames, start=1):
        out.extend(struct.pack("<IIII", 1700000000 + idx, 0, len(frame), len(frame)))
        out.extend(frame)
    path.write_bytes(bytes(out))


class CaptureColdStallSynFilterTest(unittest.TestCase):
    TARGET_V4 = "172.16.80.202"
    TARGET_V6 = "2001:559:8585:80::200"

    def _build_filter(self) -> str:
        proc = subprocess.run(
            [
                "bash",
                "-c",
                f'source "{SCRIPT}" && build_syn_capture_filter "{self.TARGET_V4}" "{self.TARGET_V6}"',
            ],
            capture_output=True,
            text=True,
            check=True,
        )
        return proc.stdout.strip()

    def test_syn_filter_captures_ipv4_and_ipv6_syns_and_excludes_bulk_acks(self) -> None:
        tcpdump = shutil.which("tcpdump")
        self.assertIsNotNone(tcpdump, "tcpdump is required to verify BPF filter matching")
        bpf_filter = self._build_filter()

        SYN = 0x02
        SYN_ACK = 0x12
        ACK = 0x10

        frames = [
            # 1: IPv4 SYN to TARGET_V4 (MATCH)
            _eth_ipv4_tcp("172.16.80.8", self.TARGET_V4, 40001, 5201, SYN),
            # 2: IPv4 bulk ACK to TARGET_V4 (DROP)
            _eth_ipv4_tcp("172.16.80.8", self.TARGET_V4, 40002, 5201, ACK),
            # 3: IPv6 SYN to TARGET_V6 (MATCH)
            _eth_ipv6_tcp("2001:559:8585:80::8", self.TARGET_V6, 40003, 5201, SYN),
            # 4: IPv6 SYN-ACK from TARGET_V6 (MATCH)
            _eth_ipv6_tcp(self.TARGET_V6, "2001:559:8585:80::8", 5201, 40003, SYN_ACK),
            # 5: IPv6 SYN retransmit to TARGET_V6 (MATCH)
            _eth_ipv6_tcp("2001:559:8585:80::8", self.TARGET_V6, 40004, 5202, SYN),
            # 6: IPv6 bulk ACK to TARGET_V6 (DROP)
            _eth_ipv6_tcp("2001:559:8585:80::8", self.TARGET_V6, 40005, 5201, ACK),
            # 7: VLAN 80 IPv6 SYN to TARGET_V6 (MATCH)
            _eth_ipv6_tcp("2001:559:8585:80::8", self.TARGET_V6, 40006, 5203, SYN, vlan=80),
            # 8: IPv6 SYN to unrelated host (DROP)
            _eth_ipv6_tcp("2001:559:8585:80::8", "2001:559:8585:80::999", 40007, 5201, SYN),
        ]

        with tempfile.TemporaryDirectory(prefix="cold-stall-pcap-") as td:
            pcap_path = pathlib.Path(td) / "synthetic.pcap"
            _write_pcap(pcap_path, frames)

            proc = subprocess.run(
                [tcpdump, "-nn", "-r", str(pcap_path), bpf_filter],
                capture_output=True,
                text=True,
                check=True,
            )
            lines = [ln for ln in proc.stdout.splitlines() if ln.strip()]
            joined = "\n".join(lines)
            self.assertEqual(len(lines), 5, f"unexpected matched packets:\n{joined}")
            self.assertIn("40001", joined)
            self.assertNotIn("40002", joined)
            self.assertIn("40003", joined)
            self.assertIn("40004", joined)
            self.assertNotIn("40005", joined)
            self.assertIn("40006", joined)
            self.assertNotIn("40007", joined)


class CaptureColdStallMembershipTest(unittest.TestCase):
    NEXTHOP_V4 = "172.16.80.202"
    NEXTHOP_V6 = "2001:559:8585:80::200"

    def _run_render(
        self,
        metrics_body: str,
        *,
        scrape_rc: int = 0,
        dpidx: str = "6",
    ) -> str:
        with tempfile.TemporaryDirectory(prefix="cold-stall-member-") as td:
            sample_dir = pathlib.Path(td) / "t0prime"
            sample_dir.mkdir()
            (sample_dir / "metrics.prom").write_text(metrics_body, encoding="utf-8")
            cmd = (
                f'set -euo pipefail; '
                f'source "{SCRIPT}"; '
                f'DP_IFACE="ge-0-0-2"; '
                f'NEXTHOP_V4="{self.NEXTHOP_V4}"; '
                f'NEXTHOP_V6="{self.NEXTHOP_V6}"; '
                f'render_membership_report "t0prime" "{sample_dir}" "{scrape_rc}" "{dpidx}"'
            )
            proc = subprocess.run(
                ["bash", "-c", cmd],
                capture_output=True,
                text=True,
                check=True,
            )
            return (sample_dir / "membership.txt").read_text(encoding="utf-8")

    def test_missing_family_reports_dump_disabled_never_absent_or_h2(self) -> None:
        metrics = (
            "# HELP xpf_daemon_up daemon up\n"
            "# TYPE xpf_daemon_up gauge\n"
            "xpf_daemon_up 1\n"
        )
        out = self._run_render(metrics, scrape_rc=0, dpidx="6")
        self.assertIn("UNKNOWN", out)
        self.assertIn("DUMP DISABLED", out)
        self.assertNotIn("ABSENT", out)
        self.assertNotIn("H2 candidate", out)

    def test_scrape_failure_reports_unknown_never_absent_or_h2(self) -> None:
        out = self._run_render("401 Unauthorized\n", scrape_rc=22, dpidx="6")
        self.assertIn("UNKNOWN", out)
        self.assertIn("metrics scrape failed (rc=22)", out)
        self.assertNotIn("ABSENT", out)
        self.assertNotIn("H2 candidate", out)

    def test_empty_dpidx_reports_unknown_never_absent_or_h2(self) -> None:
        metrics = (
            'xpf_userspace_dynamic_neighbor_present{ifindex="6",ip="172.16.80.1"} 1\n'
        )
        out = self._run_render(metrics, scrape_rc=0, dpidx="")
        self.assertIn("UNKNOWN", out)
        self.assertIn("DPIDX unavailable", out)
        self.assertNotIn("ABSENT", out)
        self.assertNotIn("H2 candidate", out)

    def test_family_present_distinguishes_present_from_genuine_absent_h2(self) -> None:
        metrics = (
            "# HELP xpf_userspace_dynamic_neighbor_present debug dump\n"
            "# TYPE xpf_userspace_dynamic_neighbor_present gauge\n"
            f'xpf_userspace_dynamic_neighbor_present{{ifindex="6",ip="{self.NEXTHOP_V4}"}} 1\n'
            f'xpf_userspace_dynamic_neighbor_present{{ifindex="9",ip="{self.NEXTHOP_V6}"}} 1\n'
        )
        out = self._run_render(metrics, scrape_rc=0, dpidx="6")
        self.assertIn(f"PRESENT  {self.NEXTHOP_V4}   (ifindex 6)", out)
        self.assertIn(
            f"ABSENT   {self.NEXTHOP_V6}   (ifindex 6)  <-- H2 candidate",
            out,
        )


if __name__ == "__main__":
    unittest.main()
