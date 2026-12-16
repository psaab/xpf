#!/usr/bin/env python3
"""Regression tests for test/incus/analyze-userspace-traces.sh (#20583)."""

from __future__ import annotations

import os
from pathlib import Path
import stat
import subprocess
import tempfile
import unittest


SCRIPT = Path(__file__).resolve().parent / "analyze-userspace-traces.sh"


class AnalyzeUserspaceTracesTest(unittest.TestCase):
    def _run_with_journal(self, journal_text: str) -> subprocess.CompletedProcess[str]:
        with tempfile.TemporaryDirectory(prefix="analyze-traces-test-") as td:
            td_path = Path(td)
            journal_file = td_path / "journal.log"
            journal_file.write_text(journal_text, encoding="utf-8")

            bin_dir = td_path / "bin"
            bin_dir.mkdir()
            fake_incus = bin_dir / "incus"
            fake_incus.write_text(
                "#!/usr/bin/env bash\n"
                "set -euo pipefail\n"
                'if [[ "$*" == *"journalctl"* ]]; then\n'
                f'  cat "{journal_file}"\n'
                "  exit 0\n"
                "fi\n"
                'if [[ "$*" == *"which bpftool"* ]]; then\n'
                "  exit 1\n"
                "fi\n"
                "exit 0\n",
                encoding="utf-8",
            )
            fake_incus.chmod(fake_incus.stat().st_mode | stat.S_IXUSR)

            env = os.environ.copy()
            env["PATH"] = f"{bin_dir}:{env.get('PATH', '')}"
            env["TMPDIR"] = str(td_path)
            return subprocess.run(
                ["bash", str(SCRIPT), "xpf-userspace-fw0", "5 minutes ago"],
                capture_output=True,
                text=True,
                env=env,
                check=False,
            )

    def test_non_debug_journal_completes_with_zero_counts(self) -> None:
        journal = (
            "Dec 16 01:00:00 fw0 xpfd[1234]: starting userspace dataplane helper\n"
            "Dec 16 01:00:01 fw0 xpfd[1234]: helper ready on 4 workers\n"
        )
        res = self._run_with_journal(journal)
        self.assertEqual(res.returncode, 0, f"stderr:\n{res.stderr}\nstdout:\n{res.stdout}")
        self.assertIn("No worker stat lines found.", res.stdout)
        self.assertIn("No RST packets detected", res.stdout)
        self.assertIn("No stalls detected", res.stdout)
        self.assertIn("No oversized frames", res.stdout)
        self.assertIn("No frame build debug entries", res.stdout)
        self.assertIn("No poisoned frames detected", res.stdout)
        self.assertIn("No TX pipeline errors", res.stdout)
        self.assertIn("No zero-window TCP events", res.stdout)
        self.assertIn("Analysis complete. 2 journal lines", res.stdout)
        self.assertNotIn("integer expression expected", res.stderr)
        self.assertNotIn("0\n0", res.stdout)

    def test_debug_journal_without_rst_completes_without_arithmetic_abort(self) -> None:
        journal = (
            "Dec 16 01:00:01 fw0 xpfd[1234]: DBG w0: 1.0s rx=100 tx=100 fwd=100 "
            "local=0 sess_hit=90 no_route=0 miss_neigh=0 pol_deny=0 ha_inact=0 "
            "no_egress=0 build_fail=0 tx_err=0 meta_err=0 other=0 "
            "DIR:trust_rx=50/wan_rx=50/t2w=50/w2t=50 "
            "TCP_RX:fin=1/synack=2/zwin=0 TCP_FWD:fin=1/rst=0/zwin=0 "
            "CSUM:verified=100 bad_ip=0 bad_l4=0 "
            "SESS_BPF:verify_ok=10 verify_fail=0 bpf_entries=5\n"
        )
        res = self._run_with_journal(journal)
        self.assertEqual(res.returncode, 0, f"stderr:\n{res.stderr}\nstdout:\n{res.stdout}")
        self.assertIn("Worker 0: peak rx=100/s", res.stdout)
        self.assertIn("No RST packets detected", res.stdout)
        self.assertIn("No errors detected across 1 stat intervals", res.stdout)
        self.assertIn("Analysis complete. 1 journal lines", res.stdout)

    def test_partial_rst_and_positive_counts_are_accurate(self) -> None:
        journal = (
            "Dec 16 01:00:01 fw0 xpfd[1234]: DBG w0: 1.0s rx=200 tx=198 fwd=198 "
            "TCP_FWD:fin=0/rst=0/zwin=0\n"
            "Dec 16 01:00:02 fw0 xpfd[1234]: RST_DETECT TX[1] if=6 q=0 sport=1234\n"
            "Dec 16 01:00:03 fw0 xpfd[1234]: RST_DETECT TX[2] if=6 q=0 sport=1235\n"
            "Dec 16 01:00:04 fw0 xpfd[1234]: STALL_DETECTED: worker 0 stalled\n"
            "Dec 16 01:00:05 fw0 xpfd[1234]: OVERSIZED_RX[1] len=1600\n"
            "Dec 16 01:00:06 fw0 xpfd[1234]: DBG BUILT_ETH[1] len=64\n"
            "Dec 16 01:00:07 fw0 xpfd[1234]: POISON_DETECTED: desc=42\n"
            "Dec 16 01:00:08 fw0 xpfd[1234]: TX_ENOBUFS: if=6 q=0\n"
            "Dec 16 01:00:09 fw0 xpfd[1234]: RX_TCP_ZERO_WIN[1] win=0\n"
        )
        res = self._run_with_journal(journal)
        self.assertEqual(res.returncode, 0, f"stderr:\n{res.stderr}\nstdout:\n{res.stdout}")
        self.assertIn("TX RSTs: 2 (TX=2, PREP_TX=0)", res.stdout)
        self.assertIn("1 stall event(s) detected", res.stdout)
        self.assertIn("1 oversized frame log entries", res.stdout)
        self.assertIn("1 BUILT_ETH log entries", res.stdout)
        self.assertIn("1 poisoned frame(s) detected", res.stdout)
        self.assertIn("1 ENOBUFS events", res.stdout)
        self.assertIn("1 zero-window TCP events", res.stdout)
        self.assertIn("Analysis complete. 9 journal lines", res.stdout)


if __name__ == "__main__":
    unittest.main()
