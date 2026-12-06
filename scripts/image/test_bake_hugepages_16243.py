#!/usr/bin/env python3
"""Regression tests for the UMEM hugepage provisioning path (#16243/#16455).

#16243: UMEM tries MAP_HUGETLB first and sizes the pool at 80 x 2 MiB
pages per binding at ring-entries 16384, but NO provisioning path
installed etc/sysctl.d/99-xpf-hugepages.conf, so a ring-16384 rig
booted with HugePages_Total=0. The fix shipped the 1440-page pool on
every path.

#16455: that shipped default was itself the defect. 1440 pages is
2.8 GiB, withheld at boot on every baked image regardless of the
committed ring-entries (the default 1024 needs ~10 MiB per binding, no
large pool), and the .deb's /usr/lib/sysctl.d payload was applied by
systemd's file trigger at package-install time on foreign hosts. The
fix: the repo conf ships ONLY the default-ring pool (90 = 5 pages x 18
reference bindings), the bake refuses any other shipped default, rig
images size up explicitly with --hugepages N, and the .deb installs no
host-global or hugepage sysctl.d file (only the #19210 per-TUN
60-xpf-slowpath-tun.conf drop-in, which carries leading-'-' entries
scoped solely to xpf-usp0/xpf-usp1 and is a no-op on hosts without those
TUNs).

These tests pin all three halves. The #16243 consumer-model cases from
review 16260 are kept, re-based on the 90-page default: any spelling
whose EFFECTIVE (last surviving, kernel-parsed) value is not the
required pool for the path under test must die at bake time.
"""

from __future__ import annotations

import re
import shlex
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "lib"))
from load_subject import load_subject  # noqa: E402

bake = load_subject("bake", Path(__file__).with_name("bake.py"))

CONF_PATH_PREFIX = "/etc/sysctl.d/99-xpf-hugepages.conf:"
RULES = Path(__file__).resolve().parents[2] / "debian" / "rules"


def _hugepages_write(argv):
    return next(
        value for flag, value in zip(argv, argv[1:])
        if flag == "--write" and value.startswith(CONF_PATH_PREFIX)
    )[len(CONF_PATH_PREFIX):]


class BakeHugepagesTests(unittest.TestCase):
    def test_bake_installs_hugepages_conf_verbatim_from_repo(self):
        calls = []
        with patch.object(bake, "run", side_effect=lambda argv: calls.append(argv)):
            bake.virt_customize("appliance.qcow2", "xpf.deb")

        shipped = _hugepages_write(calls[0])
        repo_conf = Path(bake.HUGEPAGES_CONF_PATH).read_text()
        self.assertEqual(
            shipped, repo_conf,
            "bake must ship etc/sysctl.d/99-xpf-hugepages.conf verbatim; "
            "a divergent copy would drift from the operator-edited file",
        )

    def test_shipped_default_is_exactly_the_default_ring_pool(self):
        # The #16455 acceptance bound, at the bake gate: the effective
        # pool of the shipped conf is what ring-entries 1024 needs on
        # the reference topology (5 pages x 18 bindings) -- NOT the
        # 1440-page large-ring pool. On the pre-fix tree the repo conf
        # reads 1440 and this assertion (and hugepages_conf's equality
        # gate) fails.
        self.assertEqual(bake.effective_hugepages(), 90)
        self.assertEqual(bake.DEFAULT_HUGEPAGES, 90)
        self.assertIn("vm.nr_hugepages = 90", bake.hugepages_conf())
        self.assertLessEqual(bake.effective_hugepages() * 2, 180)  # MiB

    def test_hugepages_conf_rejects_the_old_large_ring_default(self):
        # Direct regression cell for #16455: the exact pre-fix shipped
        # value must refuse to bake as a default. (On the pre-fix tree
        # hugepages_conf() REQUIRED >= 1440, so this was the accepted
        # -- indeed mandated -- input.)
        with self.assertRaises(SystemExit):
            bake.hugepages_conf("vm.nr_hugepages = 1440\n")

    def test_hugepages_conf_rejects_ineffective_reservations(self):
        cases = {
            "no assignment": "# no reservation here\n",
            "comment only": "# vm.nr_hugepages = 1440\n",
            "zero": "vm.nr_hugepages = 0\n",
            "wrong key": "vm.nr_hugepages_mempolicy = 1440\n",
            "the old 1440 default": "vm.nr_hugepages = 1440\n",
            "above the default pool": "vm.nr_hugepages = 600\n",
            "just above the default pool": "vm.nr_hugepages = 91\n",
            "just below the default pool": "vm.nr_hugepages = 89\n",
            "trailing zero override":
                "vm.nr_hugepages = 90\nvm.nr_hugepages = 0\n",
            "trailing large override":
                "vm.nr_hugepages = 90\nvm.nr_hugepages = 1440\n",
            "slash-form zero override":
                "vm.nr_hugepages = 90\nvm/nr_hugepages = 0\n",
            "slash-form alone, large":
                "vm/nr_hugepages = 1440\n",
            "leading-minus zero override":
                "vm.nr_hugepages = 90\n-vm.nr_hugepages = 0\n",
            "leading-minus slash-form large override":
                "vm.nr_hugepages = 90\n-vm/nr_hugepages = 1440\n",
            "non-integer": "vm.nr_hugepages = lots\n",
            "slash-form non-integer": "vm/nr_hugepages = lots\n",
            "leading-slash zero override":
                "vm.nr_hugepages = 90\n/vm/nr_hugepages = 0\n",
            # First-separator rule: '/vm.nr_hugepages' keeps its dot
            # (literal dotted filename under /proc/sys) — it never
            # assigns vm.nr_hugepages, so alone it is no reservation,
            # and after a zero it cannot rescue the pool.
            "leading-slash dotted key alone is not the knob":
                "/vm.nr_hugepages = 2400\n",
            "leading-slash dotted key cannot rescue a zero":
                "vm.nr_hugepages = 0\n/vm.nr_hugepages = 2400\n",
            # ...while a LEADING DOT does alias (separators swap).
            "leading-dot zero override":
                "vm.nr_hugepages = 90\n.vm.nr_hugepages = 0\n",
            "backslash is not a separator":
                "vm.nr_hugepages = 0\nvm\\nr_hugepages = 2400\n",
            "bare negative-match suppresses assignment":
                "vm.nr_hugepages = 90\n-vm.nr_hugepages\n",
            "bare negative-match slash form suppresses":
                "vm.nr_hugepages = 90\n-vm/nr_hugepages\n",
            "glob key cannot be evaluated":
                "vm.nr_hugepages = 90\nvm.* = 0\n",
            "trailing inline comment is part of the value":
                "vm.nr_hugepages = 90 # pages\n",
            # path_simplify PRESERVES internal '..' (systemd then
            # rejects the write); it must not alias the knob.
            "internal dotdot alone is not the knob":
                "vm/../vm/nr_hugepages = 2400\n",
            "internal dotdot cannot rescue a zero":
                "vm.nr_hugepages = 0\nvm/../vm/nr_hugepages = 2400\n",
            # parse_file consumes ONE '-'; '--key' keys on '-key'.
            "double-minus alone is not the knob":
                "--vm.nr_hugepages = 2400\n",
            "double-minus cannot rescue a zero":
                "vm.nr_hugepages = 0\n--vm.nr_hugepages = 2400\n",
            # Kernel base-0 integers (proc_doulongvec_minmax):
            # 0132 is octal 90 -- accepted below as a positive control;
            # these spellings parse to something else, or not at all.
            "octal spelling of a different value":
                "vm.nr_hugepages = 01440\n",
            "underscore separator": "vm.nr_hugepages = 1_440\n",
            "leading plus": "vm.nr_hugepages = +90\n",
            "full-width digits": "vm.nr_hugepages = ９０\n",
            "negative": "vm.nr_hugepages = -90\n",
            "hex below pool": "vm.nr_hugepages = 0x10\n",
            "hex of the old pool": "vm.nr_hugepages = 0x5A0\n",
            # Lexical gate: consumers are byte-oriented. NBSP anywhere
            # (value, key, or before a rescuing line), a Unicode line
            # separator inside a comment, or any non-ASCII/control byte
            # must refuse — Python's Unicode strip/splitlines would
            # otherwise invent an effective reservation.
            "NBSP before value": "vm.nr_hugepages = \u00a090\n",
            "NBSP before key": "\u00a0vm.nr_hugepages = 90\n",
            "NBSP rescue after zero":
                "vm.nr_hugepages = 0\n\u00a0vm.nr_hugepages = 90\n",
            "U+2028 inside comment hides assignment":
                "# copied comment\u2028vm.nr_hugepages = 90\n",
            "control byte in file": "vm.nr_hugepages = 90\x0b\n",
            # Kernel token length: 21 chars consumed = EINVAL
            # (proc_get_long TMPBUFLEN=22), even for octal 90.
            "21-char zero-padded octal": "vm.nr_hugepages = " + "0" * 18 + "132\n",
            # Sibling pool mutator: mempolicy shares the default
            # hstate pool under CONFIG_NUMA and applies in file order.
            "trailing mempolicy shrinks pool":
                "vm.nr_hugepages = 90\nvm.nr_hugepages_mempolicy = 0\n",
            "mempolicy before pool still refused":
                "vm.nr_hugepages_mempolicy = 0\nvm.nr_hugepages = 90\n",
            "slash-form mempolicy refused":
                "vm.nr_hugepages = 90\nvm/nr_hugepages_mempolicy = 5\n",
            # systemd line grammar: CR is a line ending too
            # (read_line_full), so CR-separated entries are real
            # lines at boot and must not hide from validation.
            "CR-separated zero override":
                "vm.nr_hugepages = 90\rvm.nr_hugepages = 0\n",
            "CR-separated bare suppressor":
                "vm.nr_hugepages = 90\r-vm.nr_hugepages\n",
            "CR-separated mempolicy":
                "vm.nr_hugepages = 90\rvm.nr_hugepages_mempolicy = 0\n",
            "CR-only file with wrong pool":
                "vm.nr_hugepages = 600\r",
        }
        for name, text in cases.items():
            with self.subTest(name=name):
                with self.assertRaises(SystemExit, msg=name):
                    bake.hugepages_conf(text)

    def test_hugepages_conf_accepts_effective_pool_despite_noise(self):
        text = ("# vm.nr_hugepages = 0\n"
                "vm.unrelated_knob = 0\n"
                "vm.nr_hugepages = 90\n")
        self.assertEqual(bake.hugepages_conf(text), text)

    def test_hugepages_conf_accepts_ascii_crlf_and_spacing(self):
        # Positive controls for the lexical gate: CRLF line endings,
        # tabs, and ordinary ASCII spacing are consumer-valid.
        for text in ("vm.nr_hugepages = 90\r\n",
                     # CR alone is a line ending: two valid CR-separated
                     # lines, and a CRLF file, parse as at boot.
                     "vm.unrelated_knob = 0\rvm.nr_hugepages = 90\r",
                     "vm.nr_hugepages = 90\r\nvm.unrelated_knob = 0\r\n",
                     "\tvm.nr_hugepages\t=\t90 \n",
                     "vm.nr_hugepages = " + "0" * 17 + "132\n"):  # 20-char octal 90
            with self.subTest(text=text):
                self.assertEqual(bake.hugepages_conf(text), text)

    def test_hugepages_conf_accepts_sysctl_normalized_forms(self):
        # sysctl accepts the slash form, the leading '-' (ignore-errors,
        # still applied), and no spaces around '='. A valid pool written
        # that way is a valid pool (fail-closed must not false-positive).
        for text in ("vm/nr_hugepages = 90\n",
                     "-vm.nr_hugepages = 90\n",
                     "vm.nr_hugepages=90\n",
                     # A dash/slash override that RESTORES the pool is
                     # the effective value too.
                     "vm.nr_hugepages = 600\n-vm/nr_hugepages = 90\n"):
            with self.subTest(text=text):
                self.assertEqual(bake.hugepages_conf(text), text)

    def test_hugepages_conf_accepts_kernel_integer_forms(self):
        # Base-0 forms the KERNEL accepts at the default pool: hex and
        # octal spellings of 90 are real reservations of 90 pages.
        for text in ("vm.nr_hugepages = 0x5A\n",       # 90 hex
                     "vm.nr_hugepages = 0132\n",       # 90 octal
                     "vm.nr_hugepages = 90\n"):
            with self.subTest(text=text):
                self.assertEqual(bake.hugepages_conf(text), text)

    def test_hugepages_conf_accepts_leading_slash_and_resumed_forms(self):
        for text in ("/vm/nr_hugepages = 90\n",
                     # First-separator rule, other direction: a leading
                     # dot swaps separators, so this IS the knob.
                     ".vm.nr_hugepages = 90\n",
                     # A dotted-filename key alongside a valid pool is
                     # an unrelated (inert) entry, not an override.
                     "vm.nr_hugepages = 90\n/vm.nr_hugepages = 0\n",
                     # A bare directive suppresses only until a later
                     # real assignment replaces it again.
                     "vm.nr_hugepages = 600\n-vm.nr_hugepages\n"
                     "vm.nr_hugepages = 90\n",
                     # Suppressing an unrelated key changes nothing.
                     "vm.nr_hugepages = 90\n-net.ipv4.ip_forward\n"):
            with self.subTest(text=text):
                self.assertEqual(bake.hugepages_conf(text), text)

    def test_kernel_forms_stop_virt_customize_before_run(self):
        # Real-loader boundary (review 16260): ineffective spellings
        # must abort virt_customize before run() is ever called — not
        # via a mocked hugepages_conf.
        bad = ("vm.nr_hugepages = 01440\n",
               "vm/../vm/nr_hugepages = 2400\n",
               "--vm.nr_hugepages = 2400\n",
               # The pre-#16455 shipped file itself, verbatim value.
               "vm.nr_hugepages = 1440\n")
        for text in bad:
            with self.subTest(text=text):
                calls = []
                with patch.object(bake, "open",
                                  unittest.mock.mock_open(read_data=text),
                                  create=True):
                    with patch.object(
                            bake, "run",
                            side_effect=lambda argv: calls.append(argv)):
                        with self.assertRaises(SystemExit):
                            bake.virt_customize("appliance.qcow2", "xpf.deb")
                self.assertEqual(calls, [])

    def test_invalid_conf_stops_virt_customize_before_run(self):
        # The write argument is built through hugepages_conf(); a bad
        # repo conf must abort argument construction, before any
        # virt-customize invocation reaches run().
        calls = []
        with patch.object(bake, "hugepages_conf",
                          side_effect=SystemExit("bad pool")):
            with patch.object(bake, "run",
                              side_effect=lambda argv: calls.append(argv)):
                with self.assertRaises(SystemExit):
                    bake.virt_customize("appliance.qcow2", "xpf.deb")
        self.assertEqual(calls, [])


class HugepagesOverrideTests(unittest.TestCase):
    """The --hugepages rig path (#16455): explicit, sized, effective."""

    def test_override_renders_the_requested_effective_pool(self):
        for pages in (1440, 2400):
            with self.subTest(pages=pages):
                rendered = bake.hugepages_conf(pages=pages)
                self.assertEqual(bake.effective_hugepages(rendered), pages)
                repo = Path(bake.HUGEPAGES_CONF_PATH).read_text()
                # Only the value token changes; the rest of the file
                # (header, formula, warnings) is byte-identical.
                self.assertEqual(
                    rendered.replace(f"vm.nr_hugepages = {pages}",
                                       "vm.nr_hugepages = 90"),
                    repo)

    def test_override_rewrites_the_effective_line_not_a_shadowed_one(self):
        # Later line wins at boot: rewriting the FIRST (shadowed)
        # assignment would leave the effective pool at 90 while the
        # bake believed it had provisioned 1440.
        text = "vm.nr_hugepages = 600\nvm.nr_hugepages = 90\n"
        rendered = bake.hugepages_conf(text, pages=1440)
        self.assertEqual(rendered,
                         "vm.nr_hugepages = 600\nvm.nr_hugepages = 1440\n")
        self.assertEqual(bake.effective_hugepages(rendered), 1440)

    def test_override_below_the_large_ring_floor_refuses(self):
        # 600 was the old one-NIC shortfall (#7497); an override in
        # (default, 1440) is neither the default pool nor a large-ring
        # pool and must not bake.
        for pages in (91, 600, 1439):
            with self.subTest(pages=pages):
                with self.assertRaises(SystemExit):
                    bake.hugepages_conf(pages=pages)

    def test_bake_with_override_writes_the_rig_pool(self):
        calls = []
        with patch.object(bake, "run", side_effect=lambda argv: calls.append(argv)):
            bake.virt_customize("appliance.qcow2", "xpf.deb", hugepages=2400)
        self.assertEqual(
            bake.effective_hugepages(_hugepages_write(calls[0])), 2400)

    def test_parse_hugepages_arg(self):
        # #19555: --hugepages is the explicit large-ring rig override (>=1440)
        # and fails fast before building .deb; values in 90..1439 used to pass
        # here only to die later in hugepages_conf() after building .deb.
        self.assertEqual(bake.parse_hugepages_arg("1440"), 1440)
        self.assertEqual(bake.parse_hugepages_arg("2400"), 2400)
        for bad in ("", "abc", "0x5A0", "01440", "+1440", "-1440", "1440 ",
                    " 1440", "1_440", "0", "89", "90", "91", "600", "1439",
                    str(2**64), "1" + "0" * 20):
            with self.subTest(bad=bad):
                with self.assertRaises(SystemExit):
                    bake.parse_hugepages_arg(bad)


class DebShipsNoSysctlTests(unittest.TestCase):
    """#16455: `apt install` on an unmarked host must not move the pool.

    debian/rules is the .deb's file list in practice; a sysctl.d
    payload there triggers systemd-sysctl.service at install time. Only
    the #19210 per-TUN drop-in (60-xpf-slowpath-tun.conf, which carries
    leading-'-' entries scoped solely to xpf-usp0/xpf-usp1 and is a
    no-op on hosts without those TUNs) may be staged; any other sysctl.d
    payload (or any non-TUN key added to that drop-in) is refused.
    """

    ALLOWED_DEB_SYSCTL = "60-xpf-slowpath-tun.conf"
    ALLOWED_INSTALL_DIR_ARGV = [
        "install", "-d", "debian/xpf/usr/lib/sysctl.d",
    ]
    ALLOWED_INSTALL_FILE_ARGV = [
        "install", "-m", "0644",
        f"etc/sysctl.d/{ALLOWED_DEB_SYSCTL}",
        f"debian/xpf/usr/lib/sysctl.d/{ALLOWED_DEB_SYSCTL}",
    ]
    ALLOWED_TUN_KEYS = {
        "-net.ipv4.conf.xpf-usp0.rp_filter = 0",
        "-net.ipv4.conf.xpf-usp1.rp_filter = 0",
        "-net.ipv4.conf.xpf-usp2.rp_filter = 0",
    }

    @classmethod
    def _find_sysctl_d_offenders(cls, rules_text: str) -> list[str]:
        # Join backslash-continued logical lines before matching.
        logical = rules_text.replace("\\\r\n", " ").replace("\\\n", " ")
        offenders = []
        for line in re.split(r"\r\n|\r|\n", logical):
            stripped = line.strip(" \t")
            if not stripped or stripped.startswith("#") or stripped.startswith("@#"):
                continue
            if "sysctl.d" not in stripped:
                continue
            try:
                argv = shlex.split(stripped, comments=False)
            except ValueError:
                offenders.append(stripped)
                continue
            if argv not in (cls.ALLOWED_INSTALL_DIR_ARGV,
                            cls.ALLOWED_INSTALL_FILE_ARGV):
                offenders.append(stripped)
        return offenders

    @classmethod
    def _parse_tun_dropin_active_lines(cls, raw: str) -> set[str]:
        # Consumer-model lexical gate: systemd-sysctl reads ASCII bytes and
        # treats CR, LF, and CRLF as line endings (not Unicode line/space
        # classes). Reject non-ASCII and non-whitespace control bytes.
        if not raw.isascii():
            raise ValueError("sysctl.d drop-in contains non-ASCII byte(s)")
        for ch in raw:
            if ord(ch) < 0x20 and ch not in "\t\n\r":
                raise ValueError(
                    f"sysctl.d drop-in contains control byte U+{ord(ch):04X}"
                )
        active = set()
        for line in re.split(r"\r\n|\r|\n", raw):
            stripped = line.strip(" \t")
            if not stripped or stripped.startswith("#") or stripped.startswith(";"):
                continue
            active.add(stripped)
        return active

    def test_debian_rules_installs_no_host_global_sysctl_d_payload(self):
        rules = RULES.read_text(encoding="utf-8", newline="")
        offenders = self._find_sysctl_d_offenders(rules)
        self.assertEqual(
            offenders, [],
            "debian/rules must not stage any host-global or hugepage sysctl.d "
            "payload (#16455): systemd applies /usr/lib/sysctl.d at "
            "package-install time, so the .deb would rewrite a foreign host's "
            "hugepage pool or host posture the moment apt finishes (#10733)")

        # Pin that the sole permitted drop-in stays strictly scoped to xpf's
        # own TUN devices with leading '-' (zero mutation on foreign hosts).
        tun_conf = RULES.parents[1] / "etc" / "sysctl.d" / self.ALLOWED_DEB_SYSCTL
        raw = tun_conf.read_text(encoding="utf-8", newline="")
        active = self._parse_tun_dropin_active_lines(raw)
        self.assertEqual(
            active, self.ALLOWED_TUN_KEYS,
            f"{tun_conf} must contain ONLY the leading-minus xpf-usp0/xpf-usp1 "
            "rp_filter=0 entries so apt install stays a no-op on foreign hosts")

    def test_sysctl_d_rules_guard_rejects_bypass_shapes(self):
        # Positive control: exact permitted directory + file staging passes.
        allowed = (
            "\tinstall -d debian/xpf/usr/lib/sysctl.d\n"
            "\tinstall -m 0644 etc/sysctl.d/60-xpf-slowpath-tun.conf \\\n"
            "\t                debian/xpf/usr/lib/sysctl.d/60-xpf-slowpath-tun.conf\n"
        )
        self.assertEqual(self._find_sysctl_d_offenders(allowed), [])

        # Negative controls: every bypass shape must be rejected.
        bypasses = {
            "multi-file": (
                "\tinstall -m 0644 etc/sysctl.d/60-xpf-slowpath-tun.conf "
                "etc/sysctl.d/99-xpf-hugepages.conf debian/xpf/usr/lib/sysctl.d/\n"
            ),
            "wrong-source": (
                "\tinstall -m 0644 etc/sysctl.d/99-xpf-hugepages.conf "
                "debian/xpf/usr/lib/sysctl.d/60-xpf-slowpath-tun.conf\n"
            ),
            "wrong-dest": (
                "\tinstall -m 0644 etc/sysctl.d/60-xpf-slowpath-tun.conf "
                "debian/xpf/etc/sysctl.d/60-xpf-slowpath-tun.conf\n"
            ),
            "comment-spoofed": (
                "\tinstall -m 0644 etc/sysctl.d/99-xpf-hugepages.conf "
                "debian/xpf/usr/lib/sysctl.d/99-xpf-hugepages.conf "
                "# 60-xpf-slowpath-tun.conf\n"
            ),
        }
        for name, snippet in bypasses.items():
            with self.subTest(bypass=name):
                self.assertNotEqual(
                    self._find_sysctl_d_offenders(snippet), [],
                    f"bypass shape {name!r} must be rejected",
                )

    def test_tun_dropin_parser_rejects_non_ascii_and_cr_smuggling(self):
        for name, bad in (
            ("nbsp", "\u00a0-net.ipv4.conf.xpf-usp0.rp_filter = 0\n"),
            ("unicode-line-sep", "# ok\u2028vm.nr_hugepages = 1440\n"),
            ("control-byte", "-net.ipv4.conf.xpf-usp0.rp_filter = 0\x0b\n"),
        ):
            with self.subTest(bad=name):
                with self.assertRaises(ValueError):
                    self._parse_tun_dropin_active_lines(bad)

        smuggled = (
            "-net.ipv4.conf.xpf-usp0.rp_filter = 0\r"
            "-net.ipv4.conf.xpf-usp1.rp_filter = 0\r"
            "vm.nr_hugepages = 1440\n"
        )
        self.assertNotEqual(
            self._parse_tun_dropin_active_lines(smuggled),
            self.ALLOWED_TUN_KEYS,
        )

    def test_debian_rules_never_names_the_hugepages_conf_as_payload(self):
        rules = RULES.read_text(encoding="utf-8", newline="")
        payload_lines = [
            line for line in re.split(r"\r\n|\r|\n", rules)
            if "99-xpf-hugepages.conf" in line
            and not line.lstrip(" \t").startswith("#")
            and not line.lstrip(" \t").startswith("@#")
        ]
        self.assertEqual(payload_lines, [])


if __name__ == "__main__":
    unittest.main()
