#!/usr/bin/env python3
"""Regression tests for appliance transit sysctl ownership (#10765 F7, #20483)."""

from __future__ import annotations

import re
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "lib"))
from load_subject import load_subject  # noqa: E402

bake = load_subject("bake", Path(__file__).with_name("bake.py"))

# Canonicalized (dot-separated) sysctl keys that control IPv4/IPv6 transit
# forwarding. systemd-sysctl accepts both `.` and `/` as separators and
# optional leading `-` (ignore-error) prefix on keys.
_FORWARDING_KEY_RE = re.compile(
    r"^(?:net\.ipv4\.ip_forward|net\.ipv[46]\.conf\..+\.forwarding)$"
)


def parse_sysctl_assignments(conf_text: str) -> list[tuple[str, str]]:
    """Parse active sysctl.d(5) key=value assignments into canonical dot form."""
    entries: list[tuple[str, str]] = []
    for raw in conf_text.splitlines():
        line = raw.strip()
        if not line or line.startswith(("#", ";")):
            continue
        if "=" not in line:
            continue
        raw_key, _, raw_val = line.partition("=")
        key = raw_key.strip().lstrip("-").strip().lstrip("./")
        key = re.sub(r"[/.]+", ".", key)
        val = raw_val.strip()
        entries.append((key, val))
    return entries


def find_transit_forwarding_enablers(conf_text: str) -> list[tuple[str, str]]:
    """Return active assignments that enable IPv4/IPv6 transit forwarding."""
    return [
        (key, val)
        for key, val in parse_sysctl_assignments(conf_text)
        if _FORWARDING_KEY_RE.match(key) and val != "0"
    ]


class ApplianceTransitSysctlTests(unittest.TestCase):
    def test_bake_sysctl_dropin_does_not_enable_transit_forwarding(self):
        calls = []
        with patch.object(bake, "run", side_effect=lambda argv: calls.append(argv)):
            bake.virt_customize("appliance.qcow2", "xpf.deb")

        argv = calls[0]
        conf_path = "/etc/sysctl.d/99-xpf.conf:"
        sysctl_arg = next(
            value for flag, value in zip(argv, argv[1:])
            if flag == "--write" and value.startswith(conf_path)
        )
        sysctl_conf = sysctl_arg[len(conf_path):]
        parsed = dict(parse_sysctl_assignments(sysctl_conf))
        self.assertEqual(parsed.get("net.core.bpf_jit_enable"), "1")
        self.assertEqual(parsed.get("net.ipv6.conf.all.accept_ra"), "0")
        self.assertEqual(parsed.get("net.ipv6.conf.default.accept_ra"), "0")
        self.assertEqual(parsed.get("net.netfilter.nf_conntrack_tcp_loose"), "0")
        self.assertEqual(find_transit_forwarding_enablers(sysctl_conf), [])

    def test_forwarding_guard_catches_spaced_slash_and_alias_spellings(self):
        """Counterfactual mutations (#20483): every equivalent spelling fails."""
        mutants = [
            "net.ipv4.ip_forward = 1\n",
            "net/ipv4/ip_forward=1\n",
            "  -net/ipv4/ip_forward = 1\n",
            "net.ipv4.conf.all.forwarding=1\n",
            "net/ipv4/conf/default/forwarding = 1\n",
            "net.ipv4.conf.eth0.forwarding = 1\n",
            "net/ipv4/conf/eth0.100/forwarding = 1\n",
            "net.ipv4.conf.eth0/100.forwarding = 1\n",
            "net.ipv6.conf.all.forwarding = 1\n",
            "net/ipv6/conf/all/forwarding=1\n",
            "-net.ipv6.conf.default.forwarding = 1\n",
            "net.ipv6.conf.*.forwarding=1\n",
            "net/ipv6/conf/vlan.200/forwarding=1\n",
            "net.ipv6.conf.all.forwarding = 2\n",
        ]
        for mutant in mutants:
            with self.subTest(mutant=mutant.strip()):
                found = find_transit_forwarding_enablers(bake.SYSCTL_CONF + mutant)
                self.assertTrue(
                    found,
                    f"expected forwarding mutant to be rejected: {mutant!r}",
                )

    def test_forwarding_guard_allows_comments_and_explicit_zero(self):
        """Comments and explicit forwarding=0 entries remain accepted."""
        benign = (
            "# net.ipv4.ip_forward = 1\n"
            "; net/ipv6/conf/all/forwarding = 1\n"
            "net.ipv4.ip_forward = 0\n"
            "net/ipv4/conf/all/forwarding=0\n"
            "net.ipv6.conf.all.forwarding = 0\n"
            "-net/ipv6/conf/default/forwarding = 0\n"
        )
        self.assertEqual(
            find_transit_forwarding_enablers(bake.SYSCTL_CONF + benign),
            [],
        )


if __name__ == "__main__":
    unittest.main()
