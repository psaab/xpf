#!/usr/bin/env python3
"""Regression tests for persistent-nat-failover session parsing (#20250)."""

from __future__ import annotations

import pathlib
import subprocess
import unittest


PNAT_LIB = pathlib.Path(__file__).resolve().parent / "pnat-lib.sh"
FAILOVER_SCRIPT = pathlib.Path(__file__).resolve().parent / "persistent-nat-failover.sh"


def _session_block(sid: int, src_ip: str, sport: int, dst_ip: str, dport: int, nat_ip: str, nat_port: int) -> str:
    return (
        f"Session ID: {sid}, Policy name: trust-to-untrust/1, Timeout: 1790, Valid\n"
        f"  In: {src_ip}/{sport} --> {dst_ip}/{dport};tcp, Conn Tag: 0x0, If: reth1.0, Pkts: 4, Bytes: 240\n"
        f"  Out: {dst_ip}/{dport} --> {nat_ip}/{nat_port};tcp, Conn Tag: 0x0, If: reth0.80, Pkts: 3, Bytes: 180\n"
    )


class PersistentNatFailoverOracleTest(unittest.TestCase):
    SRC_IP = "10.0.61.102"
    SPORT = 50001
    DST_IP = "172.16.80.202"
    DPORT = 5201
    NAT_IP = "172.16.80.7"

    def _run_parse(self, node: str, cli_text: str) -> str:
        cmd = (
            f'set -euo pipefail; source "{PNAT_LIB}"; '
            f'pnat_parse_session_rows_for_tuple "{node}" "{self.SRC_IP}" "{self.SPORT}" "{self.DST_IP}" "{self.DPORT}"'
        )
        proc = subprocess.run(
            ["bash", "-c", cmd],
            input=cli_text,
            capture_output=True,
            text=True,
            check=True,
        )
        return proc.stdout.strip()

    def test_query_cmd_filters_full_five_tuple(self) -> None:
        cmd = (
            f'set -euo pipefail; source "{PNAT_LIB}"; '
            f'pnat_session_query_cmd "{self.SRC_IP}" "{self.SPORT}" "{self.DST_IP}" "{self.DPORT}"'
        )
        proc = subprocess.run(["bash", "-c", cmd], capture_output=True, text=True, check=True)
        self.assertEqual(
            proc.stdout.strip(),
            f"show security flow session protocol tcp source-prefix {self.SRC_IP}/32 "
            f"source-port {self.SPORT} destination-prefix {self.DST_IP}/32 destination-port {self.DPORT}",
        )
        # Ensure persistent-nat-failover.sh delegates to the filtered helper (not unfiltered list).
        src = FAILOVER_SCRIPT.read_text(encoding="utf-8")
        self.assertIn("pnat_session_query_cmd", src)
        self.assertIn("pnat_parse_session_rows_for_tuple", src)

    def test_rejoined_peer_local_header_first_returns_only_local_rows(self) -> None:
        cli_out = (
            "node1:\n"
            "--------------------------------------------------------------------------\n"
            + _session_block(2001, self.SRC_IP, self.SPORT, self.DST_IP, self.DPORT, self.NAT_IP, 34567)
            + "\nnode0:\n"
            "--------------------------------------------------------------------------\n"
            + _session_block(9999, self.SRC_IP, self.SPORT, self.DST_IP, self.DPORT, self.NAT_IP, 44444)
        )
        out = self._run_parse("loss:xpf-userspace-fw1", cli_out)
        self.assertEqual(out, "2001 34567")

    def test_peer_unavailable_headerless_output_returns_local_rows(self) -> None:
        cli_out = _session_block(2002, self.SRC_IP, self.SPORT, self.DST_IP, self.DPORT, self.NAT_IP, 34568)
        out = self._run_parse("loss:xpf-userspace-fw1", cli_out)
        self.assertEqual(out, "2002 34568")

    def test_peer_only_session_is_excluded(self) -> None:
        cli_out = (
            "node1:\n"
            "--------------------------------------------------------------------------\n"
            "Total sessions: 0\n"
            "\nnode0:\n"
            "--------------------------------------------------------------------------\n"
            + _session_block(9999, self.SRC_IP, self.SPORT, self.DST_IP, self.DPORT, self.NAT_IP, 44444)
        )
        out = self._run_parse("loss:xpf-userspace-fw1", cli_out)
        self.assertEqual(out, "")

    def test_more_than_100_unrelated_sessions_still_yields_canary(self) -> None:
        blocks = [
            "node1:\n",
            "--------------------------------------------------------------------------\n",
        ]
        for idx in range(1, 121):
            blocks.append(
                _session_block(idx, "10.0.61.50", 20000 + idx, self.DST_IP, 5201, self.NAT_IP, 20000 + idx)
            )
        blocks.append(
            _session_block(5555, self.SRC_IP, self.SPORT, self.DST_IP, self.DPORT, self.NAT_IP, 39123)
        )
        out = self._run_parse("loss:xpf-userspace-fw1", "".join(blocks))
        self.assertEqual(out, "5555 39123")

    def test_select_fresh_session_excludes_multiple_stale_ids(self) -> None:
        cmd = (
            f'set -euo pipefail; source "{PNAT_LIB}"; '
            'pre=$(printf "101\\n102"); '
            'post=$(printf "101 34567\\n102 34567\\n103 34567"); '
            'pnat_select_fresh_session_row "$pre" "$post"'
        )
        proc = subprocess.run(["bash", "-c", cmd], capture_output=True, text=True, check=True)
        self.assertEqual(proc.stdout.strip(), "103 34567")

        # When only stale IDs appear, fresh selection must be empty.
        cmd_stale = (
            f'set -euo pipefail; source "{PNAT_LIB}"; '
            'pre=$(printf "101\\n102"); '
            'post=$(printf "101 34567\\n102 34567"); '
            'pnat_select_fresh_session_row "$pre" "$post"'
        )
        proc_stale = subprocess.run(["bash", "-c", cmd_stale], capture_output=True, text=True, check=True)
        self.assertEqual(proc_stale.stdout.strip(), "")


if __name__ == "__main__":
    unittest.main()
