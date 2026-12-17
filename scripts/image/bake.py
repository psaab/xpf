#!/usr/bin/env python3
"""xpf appliance image bake (#1879 Path C — vSRX-style prebuilt image), in Python.

Builds ONE bootable root-disk image OFFLINE (libguestfs — never boots the
image to provision it) and exports it for both hypervisors:

  dist/xpf-<ver>.qcow2                  - libvirt/KVM (virt-install)
  dist/xpf-<ver>.incus-metadata.tar.gz  - incus VM image metadata
  dist/xpf-<ver>.manifest               - build + HA/session-sync protocol
                                          metadata (mixed-base image-roll gate);
                                          COVERED by the signed SHA256SUMS (#5042)
  dist/xpf-<ver>.SHA256SUMS             - per-version checksum manifest (#1924),
                                          covering the qcow2, incus metadata, AND
                                          the .manifest sidecar (#5042)
  dist/xpf-<ver>.SHA256SUMS.minisig     - minisign signature over the manifest
                                          (only when XPF_SIGN_SECKEY is set)

Pipeline: build the xpf .deb (`make deb`; no `make generate` — embeds the
#1864 tracked shim) -> discover + fetch the Ubuntu cloud image and
authenticate it against the repo-PINNED SHA256 (a trust anchor NOT under
the mirror's control; #4904 B — a same-endpoint checksum alone is not an
authenticator) -> virt-resize root into a work disk ->
virt-customize (runtime packages, linux-generic >= 6.18 with the full
driver set, purge cloud-init/snapd/stale kernels, HOLD the kernel so apt
cannot move the verifier floor (#1930), networkd, init_on_alloc=0,
`apt-get install ./xpf.deb` which stages the binaries + creates the
/usr/local/sbin symlinks + enables the units via its postinst)
-> virt-sysprep seal -> virt-sparsify+compress export -> checksums +
manifest -> in-guest verify-dataplane validation gate (validate.py) ->
minisign the manifest ONLY after the gate passes (#4017: a signature is a
trust artifact, so a failed bake must never leave a signed image).

Requirements: make/go/cargo, libguestfs-tools, qemu-utils, curl; incus for
the validation gate. /dev/kvm makes libguestfs fast.

Usage:
  bake.py [--version V] [--out DIR] [--skip-build] [--skip-validate] [--keep-work] [--hugepages N]
"""

import argparse
import hashlib
import os
import re
import resource
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))

sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(ROOT, "scripts", "dist"))
import build_provenance  # noqa: E402  (#12141, #12158)
import image_inventory  # noqa: E402  (#6500 inventory format)
from bridge_floor_10171 import bridge_floor_offline_snippet  # noqa: E402  (#10171)
from seed_layout_10771 import seeded_runtime_layout_snippet  # noqa: E402  (#10771)
import sign  # noqa: E402

# Runtime dependency set installed explicitly into the image. This is the
# same set the xpf-appliance metapackage Depends on (debian/control). The
# bake installs the runtime packages explicitly + the xpf BINARY package,
# rather than the metapackage, so apt does not have to resolve the full
# dependency closure against a single local .deb during the offline bake;
# the xpf-appliance metapackage is the operator-facing `apt install`
# entry point (e.g. from a future hosted repo, #1924). Keep this list and
# the metapackage Depends in debian/control in sync.
RUNTIME_PACKAGES = [
    # #4172: frr-pythontools provides /usr/lib/frr/frr-reload.py, the
    # daemon's PRIMARY FRR reload path (pkg/frr/vtysh.go frrReloadScript,
    # invoked from pkg/frr/manager.go). It is NOT pulled in transitively by
    # the `frr` package, so it MUST be listed explicitly here (and in the
    # xpf-appliance Depends, kept in sync per the comment above). Without it
    # every reload silently falls back to the additive `vtysh -f` path and
    # the degraded-retry loop never converges stale-config removal — a
    # deleted route/BGP neighbor keeps forwarding/advertising. A bake-time
    # hard-assert below (`test -x /usr/lib/frr/frr-reload.py`) fails the bake
    # loudly if a future frr package-name drift drops the tool.
    "frr", "frr-pythontools", "strongswan", "strongswan-swanctl",
    "kea-dhcp4-server", "kea-dhcp6-server", "chrony",
    "iproute2", "nftables", "ethtool", "tcpdump", "pciutils",
    "iputils-ping", "traceroute", "openssh-server", "openssh-client",
    "systemd-resolved", "rsyslog", "curl", "ca-certificates",
    # #1925: growpart (cloud-guest-utils) + resize2fs (e2fsprogs) back the
    # first-boot root auto-grow (xpf-grow-root). growpart is in the base
    # cloudimg ONLY transitively via cloud-init, which this bake purges and
    # autoremoves — so it MUST be installed EXPLICITLY here or the
    # autoremove orphans it and the grow silently no-ops on every boot. On
    # Ubuntu 26.04 the package providing /usr/bin/growpart is
    # cloud-guest-utils. e2fsprogs (resize2fs) is a base package, listed
    # belt-and-suspenders so a future base change can't orphan it either.
    "cloud-guest-utils", "e2fsprogs",
    # #9921 F-147: perl-base backs xpf-day0-config's O_NOFOLLOW medium read
    # (safe_read_medium; Fcntl ships inside perl-base). Essential, so present
    # by packaging invariant — listed explicitly so the boot path's dependency
    # is declared, in the e2fsprogs spirit above.
    "perl-base",
]

# #10765 F7: NO forwarding knobs here. net.ipv4.ip_forward and
# net.ipv6.conf.all.forwarding belong to the #9725 daemon transit gate
# (pkg/daemon/daemon_transit_gate.go), its sole writer; a sysctl.d drop-in
# setting them re-opens routed transit on every boot, including on boxes
# where xpfd never runs. The AF_XDP fast path needs no ip_forward
# (docs/image-validation.md: 4.29/3.02 Gbit/s with both knobs at 0).
SYSCTL_CONF = (
    "net.core.bpf_jit_enable=1\n"
    "net.ipv6.conf.all.accept_ra=0\n"
    "net.ipv6.conf.default.accept_ra=0\n"
    # Prevent TCP mid-stream pickup from recreating host-inbound conntrack
    # entries box-oriented after the apply-time flush (#10752).
    "net.netfilter.nf_conntrack_tcp_loose=0\n"
)
#
# #16243 / #16455: hugepage reservation for AF_XDP UMEM.
# UMEM tries MAP_HUGETLB first and falls back to 4 KiB pages + an advisory
# THP hint when the pool is short. #16243 measured
# `Hugepage-backed bindings: 0/30` on a ring-16384 rig whose only defect
# was that NO provisioning path installed etc/sysctl.d/99-xpf-hugepages.conf,
# so the bake ships it in the image. #16455 then showed the shipped
# 1440-page (2.8 GiB) large-ring pool was itself the defect: it is applied
# at boot on every baked image regardless of the committed ring-entries,
# OOM-killing the 2 GiB Tier-1 validation VM and leaving ~620 MiB free on
# the documented 4 GiB appliance before any service starts. The repo conf
# now ships the DEFAULT-ring pool only (90 = 5 pages x 18 reference
# bindings at ring-entries 1024; see the conf header), and a rig image
# that commits ring-entries >= 16384 sizes its pool explicitly with
# `--hugepages N` (1440 for the reference 18-binding topology). The .deb
# installs NO hugepage or host-global sysctl.d file (#16455; only the
# #19210 per-TUN 60-xpf-slowpath-tun.conf drop-in, which carries
# leading-'-' entries scoped solely to xpf-usp0/xpf-usp1 and is a no-op
# on hosts without those TUNs): /usr/lib/sysctl.d triggers
# systemd-sysctl.service at package-install time, so a hugepage or
# host-global package payload there would rewrite a foreign host's pool
# the moment apt finishes (#10733).
# Sizing formulas are documented in the conf itself and in
# docs/deploy-quickstart.md / docs/userspace-dataplane-architecture.md.
HUGEPAGES_CONF_PATH = os.path.join(ROOT, "etc", "sysctl.d", "99-xpf-hugepages.conf")
#
# #16804: systemd-networkd's default ManageForeignRoutingPolicyRules=yes
# deletes every xpf ip rule on `networkctl reconfigure` and on every
# networkd restart. The bake ships the drop-in that turns that cleanup
# off in the image; the .deb stages the same bytes under
# /usr/lib/systemd/networkd.conf.d (see debian/rules). The repo file is
# the single source so the baked image and the package cannot drift.
NETWORKD_CONF_PATH = os.path.join(ROOT, "etc", "systemd", "networkd.conf.d",
                                  "xpf.conf")
#
# The shipped default pool and the large-ring floor, in 2 MiB pages.
# DEFAULT_HUGEPAGES is what etc/sysctl.d/99-xpf-hugepages.conf must carry
# verbatim: 5 pages per binding (ring-entries 1024 UMEM rounded up to
# whole hugepages; 6 on virtio_net) x the 18-binding reference topology.
# HUGEPAGES_REFERENCE_LARGE_RING is the --hugepages value the reference
# topology needs at ring-entries 16384 (80 pages x 18 bindings); it is a
# documented floor for rig bakes, never a shipped default.
DEFAULT_HUGEPAGES = 90
HUGEPAGES_REFERENCE_LARGE_RING = 1440
# Upper sanity cap for rig hugepage pools (65536 x 2 MiB = 128 GiB).
# Shared and cross-pinned with validate._RIG_HUGEPAGES_MAX (#19555) so an
# absurd value fails fast before requesting multi-TiB Tier-1 VMs.
HUGEPAGES_MAX = 65536

def hugepages_conf(conf_text=None, pages=None) -> str:
    """Return the UMEM hugepage reservation the bake will write.

    With no override, return etc/sysctl.d/99-xpf-hugepages.conf verbatim
    after validating that its effective pool is EXACTLY the shipped
    default (DEFAULT_HUGEPAGES, the ring-entries 1024 pool). Reading the
    repo file -- rather than duplicating the value -- keeps the bake,
    the on-box file, and the per-binding formula pinned by
    userspace-dp's umem_sizing_contract_tests from drifting apart; the
    exact-equality gate is what stops the large-ring pool (1440) from
    ever shipping as the default again (#16455).

    `pages` is the explicit rig-bake override (--hugepages N): the
    caller has already refused N below the default pool, and this
    function additionally refuses N below
    HUGEPAGES_REFERENCE_LARGE_RING when it yields the text (a rig that
    commits ring-entries 16384 needs 80 pages per binding; see
    effective_hugepages()). The override is rendered by substituting
    ONLY the effective vm.nr_hugepages value in the validated repo
    text, so comments and grammar are identical on every path.

    Fail-closed (review 16260): model the file the way its boot consumer
    (systemd-sysctl) does, not as a substring. Lines are processed in
    order against a per-key table:

    - Keys are normalized with systemd's `sysctl_normalize` EXACTLY,
      including its first-separator rule: find the first `/` or `.`;
      only if it is a `.` are all separators swapped (`.`<->`/`, so
      `vm.nr_hugepages`, `vm/nr_hugepages` and `.vm.nr_hugepages` are
      one key). If the first separator is a `/`, separators are left
      as-is, so `/vm.nr_hugepages` names a literal dotted filename
      under /proc/sys — a DIFFERENT key that never touches
      vm.nr_hugepages. Normalization finishes with path_simplify
      (collapse redundant separators and `.` components; internal `..`
      components are PRESERVED — systemd later rejects such paths at
      write time, so they are stored but can never alias the guarded
      key) and removal of one leading `/`. The table key is the
      resulting /proc path with `/` as separator; the guarded key is
      `vm/nr_hugepages`. The ignore-failure marker is exactly ONE
      leading `-`, consumed by the parser before normalization.
    - A later line for the same normalized key REPLACES the earlier
      entry — including a bare negative-match directive (`-key` with no
      `=`), which systemd stores as a NULL value and then skips at
      apply time, suppressing the key entirely.
    - Inline comments do not exist in this format: everything after
      `=` is the value.

    The surviving value is parsed with KERNEL semantics, not Python's:
    the hugepage handler is `proc_doulongvec_minmax`, whose
    `proc_get_long` uses base 0 — a leading `0` is octal (`01440`
    requests 800 pages, not 1440) and `0x` is hex. Anything the kernel
    would reject (a leading `+`, underscores, non-ASCII digits) is
    rejected here; never let Python's `int()` (decimal, `+`- and
    underscore- and Unicode-digit-friendly) vouch for bytes the kernel
    interprets differently.

    A glob pattern (`*`/`?`/`[`) in any key is refused outright:
    systemd expands globs against live /proc at boot, which a
    build-time check cannot evaluate, so it must never ship silently in
    the one file this guard claims to validate.
    """
    if conf_text is None:
        with open(HUGEPAGES_CONF_PATH, encoding="ascii",
                 errors="strict", newline="") as f:
            try:
                conf_text = f.read()
            except (UnicodeDecodeError, UnicodeError):
                die(f"{HUGEPAGES_CONF_PATH} is not valid ASCII; "
                    "systemd-sysctl and the kernel parse bytes, and "
                    "non-ASCII bytes (e.g. a nonbreaking space pasted "
                    "into a key or value) would be interpreted "
                    "differently at boot — refusing to bake (#16243)")
    # Lexical gate (review 16260): the consumers are byte-oriented.
    # systemd strstrip trims only " \t\n\r", its line reader splits on
    # LF/CR/NUL (not U+2028 & friends), and the kernel value grammar is
    # ASCII digits. Python's Unicode strip/splitlines would invent
    # keys, values, and line boundaries the boot consumer never sees.
    # So: no non-ASCII bytes anywhere, and no control bytes outside
    # tab/LF/CR. Ordinary ASCII spacing and CRLF stay valid.
    for ch in conf_text:
        if ord(ch) > 0x7F or (ord(ch) < 0x20 and ch not in "\t\n\r"):
            die(f"{HUGEPAGES_CONF_PATH} contains byte U+{ord(ch):04X} "
                "outside the ASCII sysctl grammar; refusing to bake a "
                "file whose boot-time interpretation cannot be "
                "validated at build time (#16243)")

    def normalize(key: str) -> str:
        # sysctl_normalize + parse_file (systemd sysctl-util.c/sysctl.c),
        # in consumer order. parse_file consumes ONE leading '-' itself
        # (the caller has already removed it), then strstrip (ASCII
        # " \t\n\r" only — guaranteed by the lexical gate above), then
        # sysctl_normalize:
        k = key.strip(" \t\n\r")
        # 1. first-separator rule: swap separators only when the FIRST
        #    separator is a dot.
        first = next((i for i, c in enumerate(k) if c in "/."), None)
        if first is not None and k[first] == ".":
            k = k.translate(str.maketrans({".": "/", "/": "."}))
        # 2. path_simplify_full: drop empty and '.' components; skip
        #    LEADING '..' only on an absolute path ('/../foo' -> '/foo');
        #    PRESERVE internal '..' ('/foo/bar/..' stays) — the write
        #    path then fails path_is_safe (accept_dot_dot=false) and
        #    systemd rejects it. Preserve, never pop()-resolve.
        absolute = k.startswith("/")
        parts = []
        for seg in k.split("/"):
            if seg in ("", "."):
                continue
            if seg == ".." and absolute and not parts:
                continue  # leading '..' of an absolute path: skipped
            parts.append(seg)
        # 3. kill one leading slash (after simplification).
        return "/".join(parts)

    entries = {}
    # systemd read_line_full treats LF, CR, and CRLF each as ONE line
    # ending (categorize_eol/read_line_full in fileio.c) — a CR-separated
    # entry is a real line at boot, so split on both, consuming CRLF as
    # a single separator (never an empty phantom line).
    for line in re.split(r"\r\n|\r|\n", conf_text):
        stripped = line.strip(" \t\n\r")
        if not stripped or stripped.startswith("#") or stripped.startswith(";"):
            continue
        # parse_file: the ignore-failure marker is exactly ONE leading
        # '-', consumed before strstrip+normalize — whether or not the
        # line carries '='. '--key' therefore keys on '-key'.
        ignore_failure = stripped.startswith("-")
        body = stripped[1:] if ignore_failure else stripped
        key, sep, value = body.partition("=")
        normalized = normalize(key)
        if "*" in normalized or "?" in normalized or "[" in normalized:
            die(f"{HUGEPAGES_CONF_PATH}: sysctl key {key.strip()!r} is a glob "
                "pattern; systemd expands it against live /proc at boot, so "
                "its effect on vm.nr_hugepages cannot be validated at build "
                "time — refusing to ship it in the hugepage conf (#16243)")
        if normalized.startswith("vm/nr_hugepages_mempolicy"):
            # Sibling pool mutator (review 16260): under CONFIG_NUMA
            # nr_hugepages_mempolicy shares hugetlb_sysctl_handler_common
            # with obey_mempolicy=true against the SAME default hstate
            # pool, and systemd applies distinct keys in insertion
            # order — a trailing '= 0' shrinks the just-reserved,
            # still-unused boot pool. Simulating host mempolicy is out
            # of scope; the guarded file must not carry the key at all.
            die(f"{HUGEPAGES_CONF_PATH}: key {key.strip()!r} mutates the "
                "same hugepage pool under CONFIG_NUMA and is applied in "
                "file order by systemd-sysctl; refusing to ship it in "
                "the guarded hugepage conf — size the pool with "
                "vm.nr_hugepages only (#16243)")
        if sep:
            entries[normalized] = value.strip(" \t\n\r")
        elif ignore_failure:
            # Bare negative-match directive ('-key', no '='): systemd
            # stores it as a NULL entry replacing any earlier assignment
            # for the key, then skips it at apply time.
            entries[normalized] = None
        # Any other bare line is ignored by systemd's parser as well.

    def kernel_ulong(text: str) -> int:
        # proc_get_long/strtoul_lenient base-0 grammar behind
        # proc_doulongvec_minmax: optional single '-', then a digit;
        # '0x'/'0X' hex, leading '0' octal, else decimal; every byte
        # must be an ASCII digit of that base (no '+', '_', spaces, or
        # non-ASCII digits); negatives and unsigned-long overflow make
        # the kernel write fail, so both are refused here. Token
        # length: proc_get_long reads into TMPBUFLEN=22 and returns
        # EINVAL when conversion consumes all 21 characters, so a
        # token longer than 20 characters is kernel-rejected even
        # when its mathematical value would fit.
        if len(text) > 20:
            die(f"{HUGEPAGES_CONF_PATH}: vm.nr_hugepages value {text!r} "
                "exceeds the kernel's 20-character numeric token limit "
                "(proc_get_long TMPBUFLEN); refusing to bake (#16243)")
        if not text or text[0] == "-":
            die(f"{HUGEPAGES_CONF_PATH}: vm.nr_hugepages value {text!r} "
                "is negative or empty; the kernel rejects it — refusing "
                "to bake (#16243)")
        if text[:2] in ("0x", "0X"):
            digits, alphabet, base = text[2:], "0123456789abcdefABCDEF", 16
        elif len(text) > 1 and text[0] == "0":
            digits, alphabet, base = text[1:], "01234567", 8
        else:
            digits, alphabet, base = text, "0123456789", 10
        if not digits or any(c not in alphabet for c in digits):
            die(f"{HUGEPAGES_CONF_PATH}: vm.nr_hugepages value {text!r} "
                "is not a kernel-parseable unsigned value; refusing "
                "to bake an image without a valid UMEM hugepage pool "
                "(#16243)")
        parsed = int(digits, base)
        if parsed >= 2**64:
            die(f"{HUGEPAGES_CONF_PATH}: vm.nr_hugepages value {text!r} "
                "overflows the kernel's unsigned long; refusing to "
                "bake (#16243)")
        return parsed

    if "vm/nr_hugepages" not in entries or entries["vm/nr_hugepages"] is None:
        die(f"{HUGEPAGES_CONF_PATH} has no effective vm.nr_hugepages "
            "assignment (absent, or suppressed by a bare negative-match "
            "directive); refusing to bake an image without the UMEM "
            "hugepage knob (#16243)")
    raw_value = entries["vm/nr_hugepages"]
    effective = kernel_ulong(raw_value)
    if pages is None:
        # Default bake (#16455): the shipped pool must be EXACTLY the
        # default-ring pool. Equality, not a floor: a floor at 1440 is
        # precisely the regression being fixed, and any value above 90
        # withholds memory the default config cannot use.
        if effective != DEFAULT_HUGEPAGES:
            die(f"{HUGEPAGES_CONF_PATH} effectively reserves "
                f"vm.nr_hugepages={effective}, but the shipped default "
                f"must be exactly {DEFAULT_HUGEPAGES} pages (5 x 18 "
                "bindings at the default ring-entries 1024, #16455); "
                "refusing to bake a default image whose pool is not "
                "sized for the default config. Size a large-ring rig "
                "image with --hugepages N instead of raising the "
                "shipped default")
        return conf_text
    if pages < HUGEPAGES_REFERENCE_LARGE_RING:
        die(f"--hugepages {pages} is below "
            f"{HUGEPAGES_REFERENCE_LARGE_RING} pages (80 x 18 bindings), "
            "the reference ring-entries 16384 topology's pool; a "
            "large-ring rig baked with a short pool boots with "
            "Hugepage-backed bindings below N/N (#16243/#16455). Pass "
            "at least that value, sized as 80 x SUM min(rx_queues,16) "
            "over every binding candidate for a larger topology")
    if pages > HUGEPAGES_MAX:
        die(f"--hugepages {pages} exceeds the {HUGEPAGES_MAX}-page "
            f"({HUGEPAGES_MAX * 2 // 1024} GiB) rig pool cap; refusing to "
            "bake an unsupportable hugepage reservation (#19555)")
    # Render the override by rewriting ONLY the value bytes of the
    # effective (last surviving) vm.nr_hugepages assignment. Earlier
    # assignments for the key are dead at boot (later line wins), so a
    # regex over the whole text could rewrite a shadowed line and leave
    # the effective one short; locate the line through the same parse.
    rendered = _render_hugepages_override(conf_text, pages)
    # The rendered text must itself pass the effective-value parse at
    # the requested pool: re-running the guard on it (without recursing
    # into the override branch) proves the substitution landed on the
    # line systemd-sysctl will honour.
    if _effective_hugepages(rendered) != pages:
        die(f"internal error: --hugepages {pages} override did not "
            "produce that effective pool; refusing to bake (#16455)")
    return rendered


def _hugepages_effective_span(conf_text):
    """(effective_pages, (start, end)) for vm.nr_hugepages in conf_text.

    Re-runs hugepages_conf()'s consumer model (systemd-sysctl key
    normalization, later line wins, kernel base-0 integers) and returns
    the effective value plus the character span of its value token in
    the ORIGINAL text, so a caller can rewrite exactly the bytes the
    boot consumer will read. Deliberately total over already-validated
    text (callers validate through hugepages_conf() first); returns
    (None, None) when there is no effective assignment.
    """
    # Localized re-implementation of the normalization used above; kept
    # next to hugepages_conf so the two are reviewed together. The bake
    # tests pin that this span tracks the effective line, not the first.
    def normalize(key: str) -> str:
        k = key.strip(" \t\n\r")
        first = next((i for i, c in enumerate(k) if c in "/."), None)
        if first is not None and k[first] == ".":
            k = k.translate(str.maketrans({".": "/", "/": "."}))
        absolute = k.startswith("/")
        parts = []
        for seg in k.split("/"):
            if seg in ("", "."):
                continue
            if seg == ".." and absolute and not parts:
                continue
            parts.append(seg)
        return "/".join(parts)

    def kernel_ulong_soft(text: str):
        if not text or text[0] == "-" or len(text) > 20:
            return None
        if text[:2] in ("0x", "0X"):
            digits, alphabet, base = text[2:], "0123456789abcdefABCDEF", 16
        elif len(text) > 1 and text[0] == "0":
            digits, alphabet, base = text[1:], "01234567", 8
        else:
            digits, alphabet, base = text, "0123456789", 10
        if not digits or any(c not in alphabet for c in digits):
            return None
        parsed = int(digits, base)
        return parsed if parsed < 2**64 else None

    entries = {}
    offset = 0
    for chunk in re.split(r"(\r\n|\r|\n)", conf_text):
        if chunk in ("\r\n", "\r", "\n"):
            offset += len(chunk)
            continue
        line, line_off = chunk, offset
        offset += len(chunk)
        stripped = line.strip(" \t\n\r")
        if not stripped or stripped.startswith("#") or stripped.startswith(";"):
            continue
        ignore_failure = stripped.startswith("-")
        body = stripped[1:] if ignore_failure else stripped
        key, sep, value = body.partition("=")
        if normalize(key) != "vm/nr_hugepages":
            continue
        if sep:
            v = value.strip(" \t\n\r")
            lead = len(value) - len(value.lstrip(" \t\n\r"))
            eq = line.index("=")
            start = line_off + eq + 1 + lead
            entries["vm/nr_hugepages"] = (kernel_ulong_soft(v),
                                          (start, start + len(v)))
        elif ignore_failure:
            entries["vm/nr_hugepages"] = (None, None)
    return entries.get("vm/nr_hugepages", (None, None))


def _effective_hugepages(conf_text) -> int:
    """Effective vm.nr_hugepages in already-validated conf text."""
    effective, _span = _hugepages_effective_span(conf_text)
    if effective is None:
        die(f"{HUGEPAGES_CONF_PATH} has no effective vm.nr_hugepages "
            "assignment; refusing to bake (#16455)")
    return effective


def effective_hugepages(conf_text=None) -> int:
    """Effective vm.nr_hugepages in the given (or repo) conf text.

    Reads the surviving value through the consumer-model span parse
    WITHOUT re-imposing the shipped-default equality gate: callers
    (validate tooling, tests) use this to learn what a conf -- repo,
    rendered override, or hypothetical regression text -- actually
    reserves. hugepages_conf() remains the fail-closed gate for what
    the bake may ship.
    """
    if conf_text is None:
        with open(HUGEPAGES_CONF_PATH, encoding="ascii",
                  errors="strict", newline="") as f:
            conf_text = f.read()
    return _effective_hugepages(conf_text)


def _render_hugepages_override(conf_text, pages: int) -> str:
    _effective, span = _hugepages_effective_span(conf_text)
    if span is None:
        die(f"{HUGEPAGES_CONF_PATH} has no effective vm.nr_hugepages "
            "assignment to override; refusing to bake (#16455)")
    start, end = span
    return conf_text[:start] + str(pages) + conf_text[end:]


def parse_hugepages_arg(text: str) -> int:
    """Parse the --hugepages CLI value: a plain decimal rig page count.

    Refuses anything that is not canonical ASCII decimal digits (no sign,
    no leading zero / octal ambiguity, no base prefix, no whitespace tricks
    the kernel grammar would read differently, no >20-char / >=2**64 kernel
    overflow) and any value below HUGEPAGES_REFERENCE_LARGE_RING (1440): an
    explicit --hugepages override sizes a large-ring rig UP and must fail
    fast before building the .deb rather than dying inside virt_customize
    (#16455, #19555). Omit --hugepages to bake the default 90-page image.
    """
    if (not text or any(c not in "0123456789" for c in text)
            or (len(text) > 1 and text[0] == "0") or len(text) > 20):
        die(f"--hugepages {text!r} is not a plain decimal page count; "
            "refusing to bake (#16455)")
    pages = int(text)
    if pages >= 2**64:
        die(f"--hugepages {text!r} overflows the kernel's unsigned long; "
            "refusing to bake (#16455)")
    if pages < HUGEPAGES_REFERENCE_LARGE_RING:
        die(f"--hugepages {pages} is below "
            f"{HUGEPAGES_REFERENCE_LARGE_RING} pages (80 x 18 bindings), "
            "the reference ring-entries 16384 topology's pool; omit "
            f"--hugepages to bake the default {DEFAULT_HUGEPAGES}-page "
            "image, or pass at least "
            f"{HUGEPAGES_REFERENCE_LARGE_RING} for a large-ring rig "
            "(#16455, #19555)")
    if pages > HUGEPAGES_MAX:
        die(f"--hugepages {pages} exceeds the {HUGEPAGES_MAX}-page "
            f"({HUGEPAGES_MAX * 2 // 1024} GiB) rig pool cap; refusing to "
            "bake (#19555)")
    return pages


# apt-get update exits 0 even when an index fetch fails; --error-on=any
# makes that fatal, one retry covers a transient blip.
APT_UPDATE = ("apt-get update -qq -o Acquire::Retries=5 --error-on=any || "
              "{ echo 'apt update failed; retrying in 10s' >&2; sleep 10; "
              "apt-get update -qq -o Acquire::Retries=5 --error-on=any; }")

GRUB_DROPIN = (
    '# xpf (#1879): init_on_alloc=0 — CONFIG_INIT_ON_ALLOC_DEFAULT_ON zeroes\n'
    '# every allocated page (~20% CPU in the virtio-net XDP path). A grub.d\n'
    '# drop-in, NOT a sed on /etc/default/grub: Ubuntu cloud images override\n'
    '# GRUB_CMDLINE_LINUX_DEFAULT in /etc/default/grub.d/50-cloudimg-settings.cfg.\n'
    'GRUB_CMDLINE_LINUX_DEFAULT="$GRUB_CMDLINE_LINUX_DEFAULT init_on_alloc=0"\n'
    '# xpf (#1930): flatten the menu so the LANE-1 A/B selector menuentry\n'
    '# (/etc/grub.d/09_xpf) is a stable top-level entry and submenu reordering\n'
    "# by update-grub can't bury a candidate (r2/r5 AGY).\n"
    'GRUB_DISABLE_SUBMENU=y'
)

SSHD_DROPIN = (
    '# xpf factory posture (#1879, #10771, #10825): root password is EMPTY (console-only\n'
    '# login, vSRX parity). Pin the OpenSSH defaults and bound authentication attempts.\n'
    'PermitRootLogin prohibit-password\n'
    'PermitEmptyPasswords no\n'
    'PasswordAuthentication no\n'
    'KbdInteractiveAuthentication no\n'
    'MaxAuthTries 3\n'
    'LoginGraceTime 30\n'
    # #14581: no SSH forwarding at all on the factory image. A remote
    # forward (`ssh -R 127.0.0.1:50051:...`) lets any login — including
    # a view-only class login — squat on the xpfd management port,
    # which (pre-#14581) killed xpfd in a restart loop and let the
    # forward impersonate the management server. Non-super-user login
    # shells are the xpf CLI (#10833), which never forwards; super-user
    # shells do not need to either on an appliance. `DisableForwarding`
    # covers local, remote and agent forwarding in one directive.
    'DisableForwarding yes'
)


def info(m):
    print(f"==> {m}")


def die(m):
    sys.exit(f"ERROR: {m}")


# #5992: the version is interpolated into artifact WRITE paths — qcow_out /
# meta_out / the SHA256SUMS manifest, all `os.path.join(a.out, "xpf-<ver>.…")`.
# A path separator / `..` / absolute path / leading dash in `--version` would
# escape `--out` or be read as a CLI flag. Validate it against the shared
# filename-sink allowlist in scripts/dist/sign.py BEFORE it names any file
# (fail closed); this adapter only maps SignError onto bake's die() channel
# (#16190). Per-sink divergence from Go ValidateVersionSegment is pinned in
# scripts/dist/version_fixture_16190.json.
def validate_version(value, field):
    """Reject a version unsafe for `xpf-<ver>.*` artifact names (#5992)."""
    try:
        return sign.validate_version(value, field)
    except sign.SignError as e:
        die(str(e))


def validate_image_keyring_text(keyring, source):
    """Refuse an absent, placeholder, or non-armored key in a signed bake."""
    if sign.PLACEHOLDER_ARCHIVE_KEY_MARKER in keyring:
        die(f"{source} carries the PLACEHOLDER archive keyring (#12188); "
            "refusing to sign this image. Drop in the real "
            "scripts/dist/xpf-archive-keyring.asc and rebuild.")
    if ("-----BEGIN PGP PUBLIC KEY BLOCK-----" not in keyring
            or "-----END PGP PUBLIC KEY BLOCK-----" not in keyring):
        die(f"{source} has no ASCII-armored archive keyring (#12188); "
            "refusing to sign this image.")


def require(tool, hint):
    if not shutil.which(tool):
        die(f"{tool} not found — {hint}")


# ── Image seal (#5283, #6547, #19526) ────────────────────────────────
#
# The seal is what stops the golden image shipping an identical PER-DEVICE
# IDENTITY or leftover factory/cache state to every clone. These two tuples
# are the SINGLE SOURCE for it: `build_seal_cmds` builds the offline seal
# commands from them, `pkg/factoryreset/seal_parity_test.go` binds runtime
# zeroize parity to both tuples, and the pre-sign validation gate
# (scripts/image/validate.py) asserts the OUTCOME of every identity and
# purge path on the exported qcow2 before a signature is ever produced.
#
# #6547: before that gate existed the seal was performed but never verified.
# #19526: passing `--run-command` to `virt-sysprep --enable <SYSPREP_ENABLE_OPS>`
# silently skipped the purge because `--enable` runs ONLY listed operations and
# `--run-command` belongs to `customize`. Appending `customize` to
# `virt-sysprep --enable` is ALSO wrong: in guestfs-tools, `customize` runs at
# order 99 (after `machine-id` at order 0), and `Customize_run.run` writes a
# fresh 32-hex `/etc/machine-id` whenever it sees an empty regular
# `/etc/machine-id` — undoing `machine-id`! `build_seal_cmds` therefore runs
# the purge FIRST via `virt-customize --no-network --run-command` (without
# `2>/dev/null || true`, so real errors fail closed, and after `virt-customize`'s
# own random-seed hook so `/var/lib/systemd/random-seed` is deleted), and THEN
# runs `virt-sysprep --enable <SYSPREP_ENABLE_OPS>` without `customize` so
# `machine-id` stays truncated and no seed is re-created.
SYSPREP_ENABLE_OPS = (
    "machine-id",
    "ssh-hostkeys",
    "ssh-userdir",
    "logfiles",
    "tmp-files",
    "bash-history",
    "package-manager-cache",
    "backup-files",
    "passwd-backups",
    "utmp",
)

# Paths removed by the seal's purge step. The xpf state entries make the
# image a factory artifact (no committed config, day-0 stamp, or transient
# loader-rejection signal); the SNMPv3 EngineID component and its engineBoots
# counter (#5283) and the systemd random-seed are per-device identity — every
# clone must regenerate them on first boot, or all of them derive byte-identical
# localized USM keys and accept each other's authenticated SNMPv3 requests.
SYSPREP_PURGE_PATHS = (
    "/etc/xpf/.configdb",
    "/etc/xpf/xpf.conf",
    "/etc/xpf/.day0-config-applied",
    "/etc/xpf/.day0-config-rejected",
    "/etc/xpf/.root-grown",
    "/var/lib/xpf/snmp-engine-id",
    "/var/lib/xpf/snmp-engineboots",
    "/var/lib/xpf/uefi-bootorder-front",
    "/var/lib/systemd/random-seed",
    "/var/lib/apt/lists/*",
)


def build_seal_cmds(
    work_qcow,
    enable_ops=SYSPREP_ENABLE_OPS,
    purge_paths=SYSPREP_PURGE_PATHS,
):
    """Build the ordered seal commands for `work_qcow` (#5283, #6547, #19526).

    1. Purge `purge_paths` via `virt-customize --quiet --no-network --run-command`
       (when non-empty). `rm -rf --` exits 0 for absent paths and unmatched
       POSIX globs while failing closed on real I/O or permission errors.
       Because `Customize_run.run` executes `Random_seed.set_random_seed` BEFORE
       user `--run-command` ops, `/var/lib/systemd/random-seed` is deleted at the
       end of this step.
    2. Run `virt-sysprep --quiet --enable <enable_ops>` with ONLY `enable_ops`
       (no `--run-command`, no `customize`): `machine-id` truncates
       `/etc/machine-id` to 0 bytes with nothing running afterward to
       re-populate `/etc/machine-id` or `/var/lib/systemd/random-seed`, and
       `logfiles` / `tmp-files` / `ssh-hostkeys` / etc. clean remaining host
       identity and transient residue. `SYSPREP_ENABLE_OPS` remains the pure
       wipe-parity SSOT for `pkg/factoryreset/seal_parity_test.go`.
    """
    cmds = []
    if purge_paths:
        cmds.append([
            "virt-customize", "-a", work_qcow, "--quiet", "--no-network",
            "--run-command", "rm -rf -- " + " ".join(purge_paths),
        ])
    cmds.append([
        "virt-sysprep", "-a", work_qcow, "--quiet",
        "--enable", ",".join(enable_ops),
    ])
    return cmds


def run(argv, **kw):
    return subprocess.run(argv, check=True, **kw)


def out_text(argv):
    return subprocess.run(argv, check=True, capture_output=True, text=True).stdout


def deb_version_for_head(root=ROOT):
    """Mirror Makefile's default DEB_VERSION for the current checkout."""
    try:
        count = out_text(["git", "-C", root, "rev-list", "--count", "HEAD"]).strip()
        commit = out_text(
            ["git", "-C", root, "rev-parse", "--short=12", "HEAD"]).strip()
    except (OSError, subprocess.CalledProcessError) as e:
        die(f"cannot derive the current Debian package version: {e}")
    if not count.isdigit() or not re.fullmatch(r"[0-9a-f]{12,40}", commit):
        die("git returned an invalid commit identity for the Debian package version")
    try:
        dirty = build_provenance.source_tree_dirty(root)
    except build_provenance.ProvenanceError as e:
        die(f"cannot attest current build inputs: {e}")
    return f"0.0.{count}+g{commit}{'.dirty' if dirty else ''}"


def require_current_build_version(requested, expected):
    """Do not let explicit --version label a build with another tree's identity."""
    if requested != expected:
        die(f"requested package version {requested!r} does not match current "
            f"build provenance {expected!r}")


def deb_commit_from_version(version):
    """Return the source commit prefix encoded in Makefile's DEB_VERSION."""
    match = re.fullmatch(
        r"0\.0\.\d+\+g([0-9a-f]{12,40})(?:\.dirty)?", version)
    if not match:
        die(f"unsupported xpf Debian package version {version!r}: "
            "expected 0.0.<count>+g<at-least-12-hex-commit>[.dirty]")
    return match.group(1)


def parse_xpfd_version(output):
    """Parse the version and source commit reported by the staged package."""
    match = re.fullmatch(
        r"xpfd ([^\s]+) \(commit ([0-9a-f]{7,40}), built [^\r\n]+\)\s*",
        output)
    if not match:
        die(f"staged xpfd returned an unrecognized version identity: "
            f"{output.strip()!r}")
    return match.group(1), match.group(2)


def bind_deb_identity(deb_version, staged_version_output, *, skip_build,
                      head_commit):
    """Bind the staged xpfd to this package's version and source commit.

    The Debian version carries a 12-hex source commit while xpfd reports Git's
    unique abbreviated commit. Resolve both to the same object when available;
    in a --skip-build bake, record the package's own commit, never the current
    checkout's unrelated HEAD.

    `make deb` embeds `-dirty` in xpfd's version exactly when the package
    version carries `.dirty` (#12158), so the two markers must agree. A dirty
    package is accepted (its `.dirty` version names the image set in the
    signed manifest); a clean package whose xpfd is marked dirty, or the
    reverse, is refused.
    """
    package_commit = deb_commit_from_version(deb_version)
    xpfd_version, xpfd_commit = parse_xpfd_version(staged_version_output)
    if not (package_commit.startswith(xpfd_commit)
            or xpfd_commit.startswith(package_commit)):
        die(f"package {deb_version} embeds commit {package_commit}, but its "
            f"staged xpfd reports {xpfd_commit}")
    package_dirty = deb_version.endswith(".dirty")
    xpfd_dirty = xpfd_version.endswith("-dirty")
    if xpfd_dirty and not package_dirty:
        die(f"package {deb_version} records clean source, but its staged xpfd "
            f"version {xpfd_version!r} marks dirty build bytes; rebuild it "
            "with `make deb` (packages built before #12158 mark every xpfd "
            "-dirty)")
    if package_dirty and not xpfd_dirty:
        die(f"package {deb_version} records dirty source, but its staged xpfd "
            f"version {xpfd_version!r} has no -dirty marker; the package "
            "version does not describe its binary")

    if not skip_build:
        if not head_commit.startswith(package_commit):
            die(f"package {deb_version} embeds commit {package_commit}, which "
                f"does not match current HEAD {head_commit}")
        commit = head_commit
    else:
        try:
            resolved = out_text([
                "git", "-C", ROOT, "rev-parse", "--verify",
                f"{package_commit}^{{commit}}",
            ]).strip()
            if (not re.fullmatch(r"[0-9a-f]{40}", resolved)
                    or not resolved.startswith(package_commit)):
                die(f"git returned invalid source commit {resolved!r} for "
                    f"package version {deb_version}")
            commit = resolved
        except (OSError, subprocess.CalledProcessError):
            # The package version itself carries a real, non-unknown commit
            # identity. A skip-build bake may not have that object locally.
            commit = package_commit
    if len(commit) == 40:
        try:
            expected_xpfd_version = out_text([
                "git", "-C", ROOT, "describe", "--tags", "--always", commit,
            ]).strip()
        except (OSError, subprocess.CalledProcessError) as e:
            die(f"cannot verify staged xpfd version against package commit "
                f"{commit}: {e}")
        # The dirty markers already agree; compare the describe base.
        observed = xpfd_version.removesuffix("-dirty")
        same_version = observed == expected_xpfd_version
        if not same_version and re.fullmatch(r"[0-9a-f]{7,40}", observed):
            same_version = (
                re.fullmatch(r"[0-9a-f]{7,40}", expected_xpfd_version)
                and (observed.startswith(expected_xpfd_version)
                     or expected_xpfd_version.startswith(observed)))
        if not same_version:
            die(f"staged xpfd version {xpfd_version!r} does not match package "
                f"commit {commit} (expected {expected_xpfd_version!r})")
    return xpfd_version, commit


def deb_filename_version(path):
    """Return the version field from an xpf_<version>_<arch>.deb basename."""
    name = os.path.basename(path)
    if not name.startswith("xpf_") or not name.endswith(".deb"):
        return None
    fields = name[4:-4].rsplit("_", 1)
    if len(fields) != 2 or not fields[0] or not fields[1]:
        return None
    return fields[0]


def select_xpf_deb(deb_dir, expected_version):
    """Select exactly the .deb whose filename and dpkg metadata match version."""
    import glob

    debs = sorted(glob.glob(os.path.join(deb_dir, "xpf_*.deb")))
    matches = [path for path in debs
               if deb_filename_version(path) == expected_version]
    if not matches:
        found = sorted({deb_filename_version(path) for path in debs
                        if deb_filename_version(path) is not None})
        die(f"no xpf .deb in {deb_dir} has requested version "
            f"{expected_version!r} (found {found or 'none'}); build the "
            "matching package or pass its exact --version")
    if len(matches) != 1:
        die(f"multiple xpf .debs in {deb_dir} have requested version "
            f"{expected_version!r}; refusing ambiguous package selection")
    package = matches[0]
    try:
        actual_version = out_text(
            ["dpkg-deb", "-f", package, "Version"]).strip()
    except (OSError, subprocess.CalledProcessError) as e:
        die(f"cannot read Version from {package}: {e}")
    filename_version = deb_filename_version(package)
    if actual_version != expected_version or filename_version != actual_version:
        die(f"xpf package identity mismatch: --version={expected_version!r}, "
            f"filename version={filename_version!r}, "
            f"dpkg-deb Version={actual_version!r}")
    return package


def ensure_memlock():
    """qemu io_uring needs locked memory beyond the 8 MiB default."""
    soft, hard = resource.getrlimit(resource.RLIMIT_MEMLOCK)
    if hard == resource.RLIM_INFINITY or hard >= 1048576 * 1024:
        return
    if subprocess.run(["sudo", "-n", "true"], capture_output=True).returncode == 0:
        # The shell original died if this failed; preserve that — a silent
        # drop just relocates the failure into libguestfs/qemu later.
        if subprocess.run(["sudo", "-n", "prlimit", "--memlock=unlimited:unlimited",
                           "--pid", str(os.getpid())]).returncode != 0:
            die("could not raise RLIMIT_MEMLOCK (libguestfs/qemu io_uring needs it)")
    else:
        die("RLIMIT_MEMLOCK too low for libguestfs/qemu io_uring — raise it "
            "(sudo prlimit --memlock=unlimited:unlimited --pid $$) and re-run")


# The production appliance base is pinned to Ubuntu 26.04 LTS (#1943). Bumping
# it is a DELIBERATE, REVIEWED decision — not auto-latest (CLAUDE.md "Ubuntu
# 26.04 parity": "the test VM tracks whatever release production was last baked
# at — a deliberate, reviewed bump, not auto-latest"). The old default scraped
# cloud-images.ubuntu.com and took the highest-numbered listing, which silently
# selects whatever the mirror lists as newest — a non-LTS (e.g. 26.10) or, when
# an LTS image lags publication, the previous release (25.10). That drift is
# exactly what the contract forbids, so the default is the pinned LTS. The
# reviewed bump is a code change to PINNED_BASE_RELEASE below (lands via PR);
# XPF_BASE_RELEASE=<rel> is a one-off runtime override, and
# XPF_UBUNTU_AUTODISCOVER=1 opts back into mirror-latest discovery.
PINNED_BASE_RELEASE = "26.04"

# Keep each trusted digest paired with its Canonical serial directory. The
# `release/` path is a moving alias and can point at a respin whose bytes do
# not match the reviewed digest.
PINNED_BASE_SERIAL = {
    "26.04": "release-20260731",
}

# #4904 B — supply-chain trust anchor for the Ubuntu base image. The image AND
# its SHA256SUMS are fetched from the SAME configurable mirror endpoint
# (base_url), so a same-endpoint checksum authenticates nothing against a
# compromised/custom mirror or a TLS/DNS/CA compromise: the mirror can serve
# matching malicious bytes+hash, and XPF would then sign the result with its
# RELEASE key. The fix pins the expected base-image SHA256 in REVIEWED repo
# metadata — a TRUST ANCHOR the mirror does not control — and verifies the
# downloaded image against it (like the #1943 PINNED_BASE_RELEASE policy).
#
# Provenance of each pin: authored by fetching Canonical's SHA256SUMS +
# SHA256SUMS.gpg from cloud-images.ubuntu.com and verifying the detached GPG
# signature against Canonical's UEC Image Automatic Signing Key
# (fingerprint D2EB44626FDDC30B513D5BB71A5D6C4C7DB87C81) — NOT trusting the
# checksum on its own. A Canonical respin (new point image) changes the digest;
# bumping the pin is then a DELIBERATE, REVIEWED commit (re-verify the GPG
# signature first), exactly like a PINNED_BASE_RELEASE bump. Keyed by the same
# release string discover_base_release() returns.
PINNED_BASE_SHA256 = {
    # ubuntu-26.04-server-cloudimg-amd64.img — Canonical-GPG-verified
    # (UEC signing key D2EB44626FDDC30B513D5BB71A5D6C4C7DB87C81).
    "26.04": "9dc7c5363c0146a08ba0c9aa834d82c2c6dfbb1c471ad9a2f0aba1189e21be05",
}


def resolve_base_pin(rel):
    """Return the pinned base-image SHA256 (the trust anchor) for release `rel`,
    or None if unpinned. XPF_BASE_SHA256 is a reviewed one-off override (e.g. a
    point respin between reviewed PINNED_BASE_SHA256 bumps, or an
    XPF_BASE_RELEASE override) and wins over the repo constant."""
    env = os.environ.get("XPF_BASE_SHA256")
    if env is not None and env.strip():
        return env.strip().lower()
    pin = PINNED_BASE_SHA256.get(rel)
    return pin.strip().lower() if pin else None


def authenticate_base_digest(rel, actual, *, source=None, cache_path=None):
    """#4904 B: authenticate the downloaded base image against the repo-pinned
    digest (a trust anchor NOT under the mirror's control). Returns True when
    the digest matched a pin (authenticated), False when the base is unpinned
    but the operator explicitly allowed it (XPF_ALLOW_UNPINNED_BASE=1, a
    non-publishable dev bake). Aborts (die -> non-zero) on a pin MISMATCH or on
    an unpinned base without that explicit escape hatch — a same-endpoint
    checksum is never a sufficient authenticator on its own."""
    pin = resolve_base_pin(rel)
    if pin:
        if actual.strip().lower() != pin:
            origin = f" fetched from {source}" if source else ""
            cache_note = (
                f" (unverified download discarded; cache {cache_path} not updated)"
                if cache_path else "")
            die(f"base image digest {actual}{origin} does NOT match the pinned "
                f"digest {pin} for Ubuntu {rel}{cache_note} — the mirror served "
                "bytes a reviewed trust anchor does not vouch for. Refusing to "
                "bake a signed image from an unauthenticated base (a "
                "compromised/wrong mirror, or a stale pin after a Canonical "
                "respin: re-verify Canonical's GPG-signed SHA256SUMS and bump "
                "PINNED_BASE_SHA256 via a reviewed commit).")
        return True
    if os.environ.get("XPF_ALLOW_UNPINNED_BASE") == "1":
        print(f"WARNING: no pinned SHA256 for Ubuntu {rel} — the base image is "
              "authenticated ONLY by a checksum from the SAME mirror endpoint, "
              "which is NOT a trust anchor. This image is NOT publishable as a "
              f"release. Add PINNED_BASE_SHA256[{rel!r}] (Canonical-GPG-verified) "
              "via a reviewed commit to authenticate it.", file=sys.stderr)
        return False
    die(f"no pinned base-image SHA256 for Ubuntu {rel} (PINNED_BASE_SHA256 has "
        "no entry and XPF_BASE_SHA256 is unset). The base would be authenticated "
        "only by a checksum from the SAME mirror endpoint as the image — not a "
        "trust anchor. Pin it (Canonical-GPG-verified) via a reviewed commit, "
        "set XPF_BASE_SHA256=<digest>, or pass XPF_ALLOW_UNPINNED_BASE=1 for a "
        "non-publishable dev bake.")


def discover_base_release():
    if os.environ.get("XPF_BASE_RELEASE"):
        return os.environ["XPF_BASE_RELEASE"]
    if os.environ.get("XPF_UBUNTU_AUTODISCOVER") != "1":
        return PINNED_BASE_RELEASE
    url = os.environ.get("XPF_UBUNTU_RELEASES_URL",
                         "https://cloud-images.ubuntu.com/releases")
    # #10853: validate the operator-controlled origin before curl; this
    # rejects plain HTTP outside loopback as well as malformed/credentialed
    # URLs. The listing itself has small-file and wall-clock ceilings.
    try:
        sign.validate_fetch_url(
            url, "Ubuntu releases URL (XPF_UBUNTU_RELEASES_URL)")
    except sign.SignError as e:
        die(f"invalid Ubuntu releases URL: {e}")
    import re
    cap = sign.FETCH_MAX_BYTES_SMALL
    with tempfile.TemporaryDirectory(prefix="xpf-releases-") as tmp:
        listing = os.path.join(tmp, "releases.html")
        run(sign.curl_fetch_argv(
            url + "/", listing, max_bytes=cap,
            max_time=sign.FETCH_MAX_TIME_SMALL_S),
            preexec_fn=sign.fetch_file_limit(cap))
        with open(listing, encoding="utf-8") as f:
            html = f.read()
    rels = sorted(set(re.findall(r'href="(\d{2}\.\d{2})/"', html)),
                  key=lambda v: tuple(int(x) for x in v.split(".")))
    if not rels:
        die(f"could not discover the latest Ubuntu release from {url}/ "
            "(set XPF_BASE_RELEASE to pin one)")
    return rels[-1]


def sha256(path):
    import hashlib
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _download_base_temp(img_url, cache_dir, img):
    """Download the base image into an exclusive temp file in `cache_dir`.

    The caller MUST verify the temp file before promoting it with os.replace()
    and unlink it on any failure so unverified bytes never poison the cache
    (#19527).
    """
    fd, temp_cached = tempfile.mkstemp(
        prefix=f".{img}.", suffix=".tmp", dir=cache_dir)
    os.close(fd)
    try:
        run(sign.curl_fetch_argv(
            img_url, temp_cached,
            max_bytes=sign.FETCH_MAX_BYTES_BASE_IMAGE,
            max_time=sign.FETCH_MAX_TIME_LARGE_S),
            preexec_fn=sign.fetch_file_limit(
                sign.FETCH_MAX_BYTES_BASE_IMAGE))
    except BaseException:
        try:
            os.unlink(temp_cached)
        except OSError:
            pass
        raise
    return temp_cached


def _fetch_upstream_sums(base_url, work_dir, img):
    """Fetch and parse the same-endpoint SHA256SUMS entry for `img`.

    This checksum only catches transport corruption; it is fetched from the
    SAME mirror as the image and is NOT an authenticator against a malicious
    mirror. Its download is small-file and time bounded (#10853).
    """
    sums = os.path.join(work_dir, "SHA256SUMS.upstream")
    sums_url = f"{base_url}/SHA256SUMS"
    run(sign.curl_fetch_argv(
        sums_url, sums,
        max_bytes=sign.FETCH_MAX_BYTES_SMALL,
        max_time=sign.FETCH_MAX_TIME_SMALL_S),
        preexec_fn=sign.fetch_file_limit(sign.FETCH_MAX_BYTES_SMALL))
    expected = None
    with open(sums, encoding="utf-8") as f:
        for line in f:
            parts = line.split()
            if len(parts) == 2 and parts[1].lstrip("*") == img:
                expected = parts[0].strip().lower()
                break
    if not expected:
        die(f"no SHA256 for {img} in upstream {sums_url}")
    return expected


def _evict_stale_cache(cached):
    try:
        os.unlink(cached)
    except FileNotFoundError:
        pass


def _copy_and_sha256(src, dst):
    """Stream src into private per-bake dst from one open fd and return sha256 (#20152)."""
    h = hashlib.sha256()
    try:
        with open(src, "rb") as fin, open(dst, "wb") as fout:
            for chunk in iter(lambda: fin.read(1 << 20), b""):
                h.update(chunk)
                fout.write(chunk)
    except BaseException:
        _evict_stale_cache(dst)
        raise
    return h.hexdigest()


def fetch_base(cache_dir, work_dir):
    releases_url = os.environ.get("XPF_UBUNTU_RELEASES_URL",
                                  "https://cloud-images.ubuntu.com/releases")
    rel = discover_base_release()
    serial = PINNED_BASE_SERIAL.get(rel, "release")
    base_url = os.environ.get(
        "XPF_BASE_URL", f"{releases_url}/{rel}/{serial}")
    # #10853: both operator-controlled origins must be structurally valid and
    # HTTPS (except loopback/file development fixtures) before any download.
    try:
        sign.validate_fetch_url(
            releases_url, "Ubuntu releases URL (XPF_UBUNTU_RELEASES_URL)")
        sign.validate_fetch_url(base_url, "base image URL (XPF_BASE_URL)")
    except sign.SignError as e:
        die(f"invalid base image URL: {e}")

    img = f"ubuntu-{rel}-server-cloudimg-amd64.img"
    img_url = f"{base_url}/{img}"
    cached = os.path.join(cache_dir, img)
    # #20152: bind libguestfs consumers to a private per-bake verified copy in
    # work_dir so concurrent cache eviction/replacement on the shared
    # release-named path cannot swap bytes after authentication.
    staged = os.path.join(work_dir, img)
    pin = resolve_base_pin(rel)
    if not pin and os.environ.get("XPF_ALLOW_UNPINNED_BASE") != "1":
        # Fail closed before any network transfer when no trust anchor is set
        # and the explicit dev escape hatch was not requested.
        authenticate_base_digest(rel, "")

    info(f"fetching Ubuntu {rel} server cloud image base ({base_url})")

    cached_actual = None
    if os.path.isfile(cached):
        try:
            cached_actual = _copy_and_sha256(cached, staged)
        except FileNotFoundError:
            cached_actual = None

    if pin:
        # #19527: never trust a release-only cache filename blindly and never
        # promote unverified bytes into the permanent cache. A pre-existing
        # cache entry whose digest differs from the active pin (e.g. after a
        # reviewed PINNED_BASE_SHA256/PINNED_BASE_SERIAL bump or an
        # XPF_BASE_SHA256 override) is evicted and refetched; a pin-matching
        # cache is authenticated BEFORE consulting the same-endpoint checksum
        # so a moving or stale mirror checksum cannot delete a trusted copy.
        if cached_actual == pin:
            actual = cached_actual
            pinned = authenticate_base_digest(rel, actual)
        else:
            _evict_stale_cache(staged)
            if cached_actual is not None:
                info(f"cached base image {cached} (sha256 {cached_actual}) "
                     f"does not match pinned digest {pin} for Ubuntu {rel}; "
                     f"evicting stale cache and refetching from {img_url}")
                _evict_stale_cache(cached)
            temp_cached = _download_base_temp(img_url, cache_dir, img)
            try:
                actual = _copy_and_sha256(temp_cached, staged)
                pinned = authenticate_base_digest(
                    rel, actual, source=img_url, cache_path=cached)
                os.replace(temp_cached, cached)
            except BaseException:
                _evict_stale_cache(staged)
                raise
            finally:
                _evict_stale_cache(temp_cached)

        expected = _fetch_upstream_sums(base_url, work_dir, img)
        if expected != actual:
            _evict_stale_cache(staged)
            die(f"base image SHA256 mismatch against {base_url}/SHA256SUMS "
                f"({expected}) despite matching the pinned digest ({actual}); "
                f"pin-matching cache retained at {cached}")
        info("base image checksum verified + matches the pinned digest "
             "(trust anchor).")
        return rel, base_url, img, staged, actual, pinned

    # Unpinned dev flow (XPF_ALLOW_UNPINNED_BASE=1): verify against upstream
    # SHA256SUMS BEFORE promoting a fresh download into cache, and evict +
    # refetch any stale cached image whose digest no longer matches (#19527).
    expected = _fetch_upstream_sums(base_url, work_dir, img)
    if cached_actual == expected:
        actual = cached_actual
        pinned = authenticate_base_digest(rel, actual)
        info("base image checksum verified (UNPINNED base — not publishable).")
        return rel, base_url, img, staged, actual, pinned

    _evict_stale_cache(staged)
    if cached_actual is not None:
        info(f"cached base image {cached} (sha256 {cached_actual}) does not "
             f"match upstream {base_url}/SHA256SUMS ({expected}); evicting "
             f"stale cache and refetching from {img_url}")
        _evict_stale_cache(cached)

    temp_cached = _download_base_temp(img_url, cache_dir, img)
    try:
        actual = _copy_and_sha256(temp_cached, staged)
        if actual != expected:
            die(f"base image digest {actual} fetched from {img_url} does NOT "
                f"match upstream {base_url}/SHA256SUMS ({expected}); "
                f"unverified download discarded and cache {cached} not updated")
        pinned = authenticate_base_digest(rel, actual)
        os.replace(temp_cached, cached)
    except BaseException:
        _evict_stale_cache(staged)
        raise
    finally:
        _evict_stale_cache(temp_cached)
    info("base image checksum verified (UNPINNED base — not publishable).")
    return rel, base_url, img, staged, actual, pinned


def virt_customize(work_qcow, xpf_deb, hugepages=None):
    pkgs = " ".join(RUNTIME_PACKAGES)
    deb_name = os.path.basename(xpf_deb)
    argv = [
        "virt-customize", "-a", work_qcow, "--smp", "4", "--memsize", "2048",
        "--hostname", "xpf",
        # #1917 increment A: install xpf via the .deb instead of copying raw
        # binaries. The package stages the binary set under
        # /usr/local/share/xpf/staged, creates the live /usr/local/sbin
        # symlinks, and enables xpfd + xpf-day0-config in its postinst — so
        # the bake no longer hand-copies binaries/units or runs `systemctl
        # enable xpfd`. The git-tracked, kernel-verified shim travels
        # embedded inside the staged xpfd binary (#1864 contract preserved).
        "--copy-in", f"{xpf_deb}:/var/tmp",
        "--copy-in", f"{HERE}/incus-agent.service:/usr/lib/systemd/system",
        "--copy-in", f"{HERE}/incus-agent-setup:/usr/lib/systemd",
        "--copy-in", f"{HERE}/99-incus-agent.rules:/usr/lib/udev/rules.d",
        "--run-command", "chmod 0755 /usr/lib/systemd/incus-agent-setup",
        "--write", f"/etc/sysctl.d/99-xpf.conf:{SYSCTL_CONF}",
        "--write", f"/etc/sysctl.d/99-xpf-hugepages.conf:{hugepages_conf(pages=hugepages)}",
        "--copy-in", f"{NETWORKD_CONF_PATH}:/etc/systemd/networkd.conf.d",
        "--run-command", "mkdir -p /etc/xpf && chmod 0750 /etc/xpf",
        # #7114: the appliance-image marker. xpfd's #1922 bootstrap lifeline
        # refuses to rename or bring up ANY NIC when it cannot identify a
        # management interface from an active default route — the right call on
        # a foreign host, where xpf is a guest and the operator's own network
        # configuration is the lifeline. This image has no such configuration:
        # cloud-init is purged and every netplan / interfaces.d file is deleted
        # below, so on a factory boot (no day-0 drive) there is no route, no
        # address, and nothing to preserve. Without this marker that boot leaves
        # every port DOWN and unrenamed — console-only, no fxp0, no DHCP.
        # Its presence, AND-ed in the daemon with "never committed", re-enables
        # the image's vNIC#1 -> fxp0 factory contract on THIS artifact only. The
        # .deb postinst must never write it.
        "--write",
        "/etc/xpf/appliance:"
        "# xpf (#7114) appliance-image marker — written by scripts/image/bake.py.\n"
        "# Presence means: this root filesystem IS the xpf appliance, so xpfd owns\n"
        "# every NIC on it. On a FACTORY boot (nothing ever committed) the daemon\n"
        "# claims the first enumerated NIC as fxp0 and DHCPs it, instead of the\n"
        "# console-only bootstrap refusal it applies to foreign-host installs.\n"
        "# Delete it to get the foreign-host posture on this box.\n",
        "--run-command", f"export DEBIAN_FRONTEND=noninteractive && {APT_UPDATE}",
        "--run-command", f"export DEBIAN_FRONTEND=noninteractive && "
                         f"apt-get install -y -qq -o Acquire::Retries=5 {pkgs}",
        "--run-command", "export DEBIAN_FRONTEND=noninteractive && "
                         "apt-get install -y -qq -o Acquire::Retries=5 linux-generic",
        "--run-command",
        'latest=$(ls /lib/modules | sort -V | tail -1) && case "$latest" in [0-9]*) ;; '
        '*) echo "FATAL: non-kernel entry $latest in /lib/modules" >&2; exit 1 ;; esac && '
        'dpkg --compare-versions "${latest%%-*}" ge 6.18 || '
        '{ echo "FATAL: newest installed kernel $latest < 6.18 (verifier floor)" >&2; exit 1; }',
        "--run-command",
        'test -d "/lib/modules/$(ls /lib/modules | sort -V | tail -1)/kernel/drivers/net/ethernet/mellanox" || '
        '{ echo "FATAL: linux-modules-extra missing (mlx5/i40e)" >&2; exit 1; }',
        "--run-command", "export DEBIAN_FRONTEND=noninteractive && apt-get purge -y -qq "
                         "linux-virtual linux-image-virtual linux-headers-virtual 2>/dev/null || true",
        # Ship EXACTLY ONE kernel. Ubuntu 26.04's cloudimg already runs a
        # -generic kernel, so `apt install linux-generic` pulls a NEWER
        # point release (e.g. 7.0.0-22 over the stock 7.0.0-15) and leaves
        # the original — across packages a narrow name regex misses
        # (linux-main-modules-zfs-<ver>, linux-headers-<ver>, …) AND
        # depmod-generated files dpkg doesn't own. So for every non-newest
        # version: purge ALL its packages via an apt glob, then rm -rf the
        # leftover module dir + its /boot files. update-grub (below)
        # regenerates the menu. Then HARD-ASSERT one kernel remains — the
        # bake must catch this itself, not only the boot validation
        # (this assert caught a real 2-kernel image during #1879 live bake).
        "--run-command",
        'export DEBIAN_FRONTEND=noninteractive; newest=$(ls /lib/modules | sort -V | tail -1); '
        'for v in $(ls /lib/modules | grep -vxF "$newest"); do '
        'apt-get purge -y -qq "linux-*$v*" 2>/dev/null || true; '
        'rm -rf "/lib/modules/$v" /boot/*"$v"*; done; '
        'apt-get autoremove --purge -y -qq 2>/dev/null || true; true',
        "--run-command",
        'n=$(ls /lib/modules | wc -l); [ "$n" -eq 1 ] || '
        '{ echo "FATAL: $n kernels in /lib/modules after purge ($(ls /lib/modules | tr "\\n" " "))" >&2; exit 1; }',
        # #10171: assert the target kernel's bridge nf_tables floor in the
        # image itself. This runs inside virt-customize, so the helper discovers
        # /lib/modules from the target root rather than inspecting the builder
        # host's `uname -r`. It follows the single-kernel assert above.
        "--run-command", bridge_floor_offline_snippet(),
        # #1930 INC-0: HOLD the kernel so an unattended `apt upgrade` cannot move
        # the running kernel out from under the verifier-gated shim .o (#1864).
        # The embedded AF_XDP shim is kernel-space-verifier-gated; a kernel the
        # .o has never been verified against can REJECT it at boot -> no
        # dataplane. A kernel bump must be an explicit, verify-gated operator
        # action (the LANE-1 channel, #1930), never silent apt drift.
        #
        # `apt-mark hold linux-*` MUST NOT be a bare glob: apt-mark does not
        # expand wildcards, and the shell would expand `linux-*` against the cwd
        # (holding nothing). Enumerate the installed kernel package set via
        # dpkg-query instead. `set -e` makes an apt-mark failure fatal, and we
        # then VERIFY every enumerated package is actually in `apt-mark showhold`
        # (per-package, not a count) so neither a partial hold nor a pre-existing
        # unrelated hold can ship an unprotected image.
        #
        # Two things this fragment gets wrong easily, both of which aborted
        # every bake (found by running one, #1926):
        #   1. The `$` in the dpkg-query format must be ESCAPED. This string is
        #      handed to the guest's `sh -c`, so an unescaped `${Package}` is
        #      expanded by that shell as an unset variable, the format collapses
        #      to a bare `\n`, dpkg-query emits one blank line per package, and
        #      `$(...)` strips them all -> `pkgs` empty -> the FATAL below.
        #   2. `dpkg-query -W` matches every package dpkg KNOWS OF, not just the
        #      installed ones -- purged and never-installed names (e.g.
        #      `linux-headers-3.0`, `linux-image-fb-generic`, referenced only as
        #      someone else's dependency) come back too. `apt-mark hold` errors
        #      on those ("Can't select installed nor candidate version"), which
        #      `set -e` turns fatal. Filter on `${db:Status-Status}` so only
        #      genuinely installed packages reach apt-mark.
        "--run-command",
        'set -e; export DEBIAN_FRONTEND=noninteractive; '
        'pkgs=$(dpkg-query -W -f="\\${db:Status-Status} \\${Package}\\n" '
        '"linux-image-*" "linux-headers-*" "linux-modules-*" "linux-generic" '
        '2>/dev/null | awk \'$1=="installed"{print $2}\' | sort -u); '
        '[ -n "$pkgs" ] || { echo "FATAL: no installed linux-* packages found to hold" >&2; exit 1; }; '
        # apt-mark hold failure is fatal (set -e + no output swallow); then
        # verify EACH enumerated package is actually in showhold, so a
        # pre-existing unrelated hold cannot mask a partial/failed hold.
        'apt-mark hold $pkgs; '
        'hold_set=$(apt-mark showhold); '
        'for p in $pkgs; do '
        'printf "%s\\n" "$hold_set" | grep -qxF "$p" || '
        '{ echo "FATAL: $p not held after apt-mark hold (held: $(printf %s "$hold_set" | tr "\\n" " "))" >&2; exit 1; }; '
        'done; '
        'echo "#1930: held $(printf %s "$pkgs" | wc -w) linux-* packages: $(printf %s "$pkgs" | tr "\\n" " ")"',
        # Exclude linux-* from unattended-upgrades too: a hold protects an
        # interactive `apt upgrade`, but unattended-upgrades can be configured to
        # bypass holds for security. Kernel CVEs flow through the verify-gated
        # LANE-1 channel (#1930), NOT unattended-upgrades.
        "--write",
        "/etc/apt/apt.conf.d/99-xpf-kernel-hold:"
        "// xpf (#1930): never let unattended-upgrades move the kernel.\n"
        "// The embedded AF_XDP shim is kernel-verifier-gated (#1864); kernel\n"
        "// bumps go through the verify-gated LANE-1 channel, not background apt.\n"
        'Unattended-Upgrade::Package-Blacklist { "linux-"; "linux-image-"; '
        '"linux-headers-"; "linux-modules-"; "linux-generic"; };\n',
        "--run-command", "export DEBIAN_FRONTEND=noninteractive && apt-get purge -y -qq snapd "
                         "2>/dev/null || true; rm -rf /snap /var/snap /var/lib/snapd /var/cache/snapd",
        "--run-command", 'export DEBIAN_FRONTEND=noninteractive && apt-get purge -y -qq "cloud-init*" '
                         "2>/dev/null || true; rm -rf /etc/cloud /var/lib/cloud",
        "--run-command", "rm -f /etc/network/interfaces.d/* /etc/netplan/*.yaml 2>/dev/null || true",
        "--run-command", f"export DEBIAN_FRONTEND=noninteractive && apt-get autoremove -y -qq && "
                         f"{{ {APT_UPDATE}; }}",
        "--run-command", "systemctl enable systemd-networkd systemd-resolved",
        "--run-command", "systemctl disable systemd-networkd-wait-online.service 2>/dev/null || true",
        "--run-command", "ln -sf /run/systemd/resolve/stub-resolv.conf /etc/resolv.conf",
        "--run-command", "systemctl enable frr chrony",
        "--run-command", 'sed -i "s/^pool /#pool /; s/^server /#server /" /etc/chrony/chrony.conf '
                         "&& mkdir -p /etc/chrony/sources.d",
        # Install the xpf .deb. apt resolves the package's deps (adduser,
        # present) from the local file. On this FIRST install the postinst
        # runs `xpfd seed-runtime` (#1964): it copies the dpkg-staged binary
        # set into /var/lib/xpf/versions/<v>/, points
        # /var/lib/xpf/versions/current at it, and makes the /usr/local/sbin
        # links resolve THROUGH versions/current — so the baked image ships
        # with a real, immutable rollback target for its first in-place
        # upgrade. The postinst also enables xpfd + xpf-day0-config — so
        # there is no separate `systemctl enable xpfd` here. systemd is not
        # running under virt-customize, so the postinst's deb-systemd-invoke
        # start is a harmless no-op (the units are enabled and start on the
        # real first boot). The xpfd version check below confirms the
        # sbin -> versions/current -> versions/<v> chain resolves.
        "--run-command", "export DEBIAN_FRONTEND=noninteractive && "
                         f"apt-get install -y -qq -o Acquire::Retries=5 /var/tmp/{deb_name} && "
                         f"rm -f /var/tmp/{deb_name}",
        # #1930 INC-0: the needrestart blacklist for xpfd is ALREADY shipped by
        # the package (debian/xpf.needrestart -> /etc/needrestart/conf.d/xpf.conf,
        # installed by the .deb above) using the correct APPEND form
        # ($nrconf{override_rc}{qr(...)} = 0), which preserves needrestart's
        # default override_rc set. We do NOT add a second bake-written file: a
        # whole-hash assignment would wipe those defaults, and writing into
        # /etc/needrestart/conf.d before the .deb creates it would fail the bake.
        # #1930 INC-1: stage the LANE-1 A/B UEFI kernel-slot substrate (A4).
        #   - the $cmdpath branch fragment (re-emitted by every update-grub);
        #   - the SEPARATE non-blocking slot-registration oneshot (shipped here
        #     AND in the .deb for foreign hosts; NVRAM registration is first-boot,
        #     not offline-bake — r4 AGY F2);
        #   - two FIXED A/B ESP slot dirs, each a copy of the signed shim+grub +
        #     a GRUB-script selector SEEDED to the shipped known-good kernel.
        #     Kernels stay in /boot, NEVER on the ESP (r4 AGY F3).
        "--copy-in", f"{HERE}/grub.d/09_xpf:/etc/grub.d",
        "--run-command", "chmod 0755 /etc/grub.d/09_xpf",
        # #9852/#19403: stage the boot-fence launcher and re-stage both early
        # boot fences after apt installs the .deb. The package already
        # carries/enables them; copying the canonical sources here keeps the
        # baked image explicit and makes the dependency available even when the
        # package was built for a foreign host.
        # `RequiredBy=systemd-networkd.service` makes a failed barrier close
        # prevent networkd from creating bridge forwarding.
        "--copy-in", f"{HERE}/xpf-boot-fence:/usr/local/sbin",
        "--run-command", "chmod 0755 /usr/local/sbin/xpf-boot-fence",
        "--copy-in", f"{HERE}/xpf-transit-closed.service:/usr/lib/systemd/system",
        "--run-command", "systemctl enable xpf-transit-closed.service",
        # #10751: stage and enable the separate host-input barrier. It runs
        # before networkd, and RequiredBy keeps address setup blocked on failure.
        "--copy-in", f"{HERE}/xpf-input-closed.service:/usr/lib/systemd/system",
        "--run-command", "systemctl enable xpf-input-closed.service",
        # #16445: re-stage the decoupled ssh host-key regenerator after apt
        # installs the .deb (same explicit-image discipline as the fences
        # above). Its key-absence gate regenerates keys erased by an
        # interrupted zeroize even though the day-0 loader stays skipped.
        "--copy-in", f"{HERE}/xpf-ssh-hostkeys.service:/usr/lib/systemd/system",
        "--run-command", "systemctl enable xpf-ssh-hostkeys.service",
        "--copy-in", f"{HERE}/xpf-uefi-slots:/usr/local/sbin",
        "--copy-in", f"{HERE}/xpf-uefi-slots.service:/usr/lib/systemd/system",
        "--run-command", "chmod 0755 /usr/local/sbin/xpf-uefi-slots",
        "--run-command", "systemctl enable xpf-uefi-slots.service",
        # the promotion gate (r1 Codex Critical-1): runs `xpfd upgrade kernel
        # promote` early on EVERY boot — a fast no-op on an ordinary boot, the
        # gate + reboot-on-revert on a candidate trial boot.
        "--copy-in", f"{HERE}/xpf-kernel-promote:/usr/local/sbin",
        "--copy-in", f"{HERE}/xpf-kernel-promote.service:/usr/lib/systemd/system",
        # OnFailure recovery unit: reboots to known-good if the gate hangs/times
        # out (r2 AGY Finding 3). Triggered via OnFailure= — no enable needed.
        "--copy-in", f"{HERE}/xpf-kernel-promote-failed.service:/usr/lib/systemd/system",
        "--run-command", "chmod 0755 /usr/local/sbin/xpf-kernel-promote",
        "--run-command", "systemctl enable xpf-kernel-promote.service",
        # Stage the A/B slot dirs: copy the signed shim+grub (so each slot boots
        # shim->grub->MOK kernel — Secure-Boot-correct, r4 AGY Hazard C) and seed
        # both selectors at the shipped known-good kernel (the GRUB-script form
        # the 09_xpf branch sources — r5 AGY d).
        "--run-command",
        'set -e; src=/boot/efi/EFI/ubuntu; '
        '[ -f "$src/shimx64.efi" ] || { echo "FATAL: no signed shim at $src" >&2; exit 1; }; '
        'kv=$(ls /lib/modules | sort -V | tail -1); '
        'for slot in xpf-A xpf-B; do '
        'd=/boot/efi/EFI/$slot; mkdir -p "$d"; '
        'cp -f "$src/shimx64.efi" "$src/grubx64.efi" "$src/mmx64.efi" "$d/" 2>/dev/null || '
        'cp -f "$src/shimx64.efi" "$src/grubx64.efi" "$d/"; '
        'printf \'set xpf_slot_kernel="vmlinuz-%s"\\nset xpf_slot_initrd="initrd.img-%s"\\n\' "$kv" "$kv" > "$d/xpf.selector"; '
        'done; '
        'echo "#1930: staged A/B slots seeded at kernel $kv"',
        # Record the watchdog-persistence platform flag (Path Option D). The bake
        # cannot know the deploy platform's watchdog behavior, so default to
        # ABSENT (D2 warn-and-proceed): operators on a platform with a verified
        # warm-reset-surviving HW/hypervisor watchdog drop the marker to enable
        # D1 strict. (The dir + a README; the marker file is intentionally NOT
        # created by the bake.)
        "--run-command", "mkdir -p /etc/xpf/kernel-channel",
        "--write",
        "/etc/xpf/kernel-channel/README:"
        "# xpf (#1930) LANE-1 kernel channel.\n"
        "# Create the file 'watchdog-persistent' in this dir ONLY on a platform\n"
        "# whose watchdog is known to survive a warm reset (firmware/BMC/\n"
        "# hypervisor). Its presence enables Path-D1 strict (fail-closed if the\n"
        "# watchdog is unavailable). Absent = Path-D2 (BootNext still closes the\n"
        "# boot-loop; an EARLY-boot hang needs one external reset to recover).\n",
        # #1925 Item 1: first-boot root auto-grow. Restores the cloud-init
        # growpart/resizefs behavior the bake purged — grows the root
        # partition + ext4 fs to fill an operator-resized disk on first boot
        # only (stamp-gated), then never again. Uses growpart + resize2fs NOT
        # systemd-repart: they cannot create/reformat/shrink/move a partition,
        # the smallest data-loss surface. growpart (cloud-guest-utils) is
        # NOT free in the image — it ships in the base cloudimg only via
        # cloud-init, which the bake purges + autoremoves. It is therefore
        # installed EXPLICITLY via RUNTIME_PACKAGES above (so the autoremove
        # cannot orphan it); resize2fs (e2fsprogs) is base + also listed.
        # Root is the physically LAST partition, so growing it into trailing
        # free space never touches the ESP (the #1930 A/B kernel slots live
        # in ESP dirs, not partitions), /boot, BIOS-boot, or any partition
        # number. See docs/install-images.md.
        "--copy-in", f"{HERE}/xpf-grow-root:/usr/local/sbin",
        "--copy-in", f"{HERE}/xpf-grow-root.service:/usr/lib/systemd/system",
        "--run-command", "chmod 0755 /usr/local/sbin/xpf-grow-root",
        "--run-command", "systemctl enable xpf-grow-root.service",
        # HARD-ASSERT growpart + resize2fs survived the cloud-init purge +
        # autoremove. If a future base/package-name drift removes growpart,
        # FAIL THE BAKE here rather than silently ship an image whose
        # first-boot grow is a permanent no-op (the Codex MAJOR on #2047).
        "--run-command",
        'command -v growpart >/dev/null || { echo "FATAL: growpart missing '
        '(#1925 root auto-grow would no-op; cloud-guest-utils not installed)" >&2; exit 1; }; '
        'command -v resize2fs >/dev/null || { echo "FATAL: resize2fs missing '
        '(#1925; e2fsprogs not installed)" >&2; exit 1; }; '
        'echo "#1925: growpart + resize2fs present ($(command -v growpart), $(command -v resize2fs))"',
        # HARD-ASSERT the FRR reload tool survived the package install. It is
        # provided by frr-pythontools (RUNTIME_PACKAGES above), NOT the base
        # `frr` package. If a future frr package-name drift drops it, FAIL THE
        # BAKE here rather than silently ship an image whose FRR reload is
        # permanently degraded — the additive `vtysh -f` fallback never
        # converges stale-config removal, so a deleted route/BGP neighbor
        # keeps forwarding/advertising (#4172). Mirrors the growpart assert.
        "--run-command",
        'test -x /usr/lib/frr/frr-reload.py || { echo "FATAL: /usr/lib/frr/'
        'frr-reload.py missing (#4172 FRR reload permanently degraded; '
        'frr-pythontools not installed)" >&2; exit 1; }; '
        'echo "#4172: frr-reload.py present (/usr/lib/frr/frr-reload.py)"',
        "--write", f"/etc/default/grub.d/99-xpf.cfg:{GRUB_DROPIN}",
        "--run-command", "update-grub",
        "--write", f"/etc/ssh/sshd_config.d/10-xpf-factory.conf:{SSHD_DROPIN}",
        "--run-command", "passwd -d root",
        # #6500: record what this image actually SHIPS — the guest kernel and
        # the full installed package set — INSIDE the image, as the last step
        # so the enumeration is the final one (after every install, purge and
        # autoremove above). bake.py reads it back out offline with virt-cat
        # and emits it as the signed xpf-<ver>.pkgs sidecar; the in-image copy
        # stays so an operator on the box can answer the same CVE-triage
        # question without the dist tree. The fragment FAILS THE BAKE on an
        # empty enumeration rather than shipping a hollow record.
        "--run-command", image_inventory.WRITE_CMD,
        "--run-command", "/usr/local/sbin/xpfd version",
        # #10771: fail the bake if first-install seeding silently fell back to
        # direct staged links or left any managed runtime outside versions/.
        "--run-command", seeded_runtime_layout_snippet(),
    ]
    # #20394: libguestfs --copy-in uses tar-in, which preserves the bake host's
    # numeric UID:GID inside the guest image. Normalize every persistent
    # copied-in boot script, unit, udev rule, and conf to 0:0 / non-group-or-
    # world-writable and assert the numeric owner before the bake succeeds.
    copied_paths = copy_in_guest_paths(argv)
    if copied_paths:
        argv.extend(["--run-command", normalize_copy_in_ownership_cmd(copied_paths)])
    run(argv)


def copy_in_guest_paths(argv):
    """Return persistent guest paths installed by `--copy-in` in virt_customize."""
    paths = []
    for i, flag in enumerate(argv[:-1]):
        if flag != "--copy-in":
            continue
        src, dst = argv[i + 1].rsplit(":", 1)
        dst = dst.rstrip("/")
        if dst == "/var/tmp":
            continue
        paths.append(f"{dst}/{os.path.basename(src)}")
    return paths


def normalize_copy_in_ownership_cmd(paths):
    """Build guest command normalizing copied-in boot files to 0:0 and go-w (#20394)."""
    quoted = " ".join(shlex.quote(p) for p in paths)
    return (
        f"set -e; chown 0:0 {quoted}; chmod go-w {quoted}; "
        f"for p in {quoted}; do "
        'owner=$(stat -c "%u:%g" "$p"); '
        'mode=$(stat -c "%a" "$p"); '
        '[ "$owner" = "0:0" ] || { echo "FATAL: $p owned by $owner (want 0:0, #20394)" >&2; exit 1; }; '
        'case "$((0$mode & 022))" in 0) ;; *) echo "FATAL: $p mode $mode is group/world writable (#20394)" >&2; exit 1 ;; esac; '
        "done"
    )


def validation_gate_step(skip_validate, qcow_out, meta_out, manifest=None):
    """Run the in-guest validation gate, or the mandatory offline seal gate.

    --skip-validate omits the in-guest boot matrix, not the #6547 check on the
    exported artifact. It returns false so provenance stays validated:false;
    only a complete validation pass makes the bake set eligible for signing.

    When `manifest` is provided on the full gate path, it is forwarded to
    validate.py via `--manifest` so rig images baked with `--hugepages N`
    carry explicit hugepage provenance into Scenario A's VM memory sizing and
    memory-floor check while default images stay pinned to 90 / 2 GiB (#19555).
    """
    if skip_validate:
        info("running mandatory offline image seal gate (#6547)...")
        if subprocess.run([sys.executable, os.path.join(HERE, "validate.py"),
                           "--qcow2", qcow_out, "--metadata", meta_out,
                           "--seal-only"]).returncode != 0:
            die("image seal gate FAILED — artifacts are NOT signable (#6547)")
        print("WARNING: --skip-validate — artifacts have NOT passed the in-guest "
              "verify-dataplane gate; do not publish them.", file=sys.stderr)
        return False
    info("running validation gate (factory boot + in-guest verify-dataplane + "
         "valid/invalid day-0 drives)...")
    cmd = [sys.executable, os.path.join(HERE, "validate.py"),
           "--qcow2", qcow_out, "--metadata", meta_out]
    if manifest is not None:
        cmd.extend(["--manifest", manifest])
    cmd.append("all")
    validate_timeout = int(os.environ.get("XPF_VALIDATE_TIMEOUT_S", "1800"))
    try:
        res = subprocess.run(cmd, timeout=validate_timeout)
    except subprocess.TimeoutExpired:
        die(f"validation gate TIMED OUT after {validate_timeout}s — artifacts are NOT publishable (#20683)")
    if res.returncode != 0:
        die("validation gate FAILED — artifacts are NOT publishable")
    return True


def record_validation_success(manifest, sums, manifest_inputs, snapshot,
                              sizes=None):
    """Mark provenance validated only after the gate passes, then refresh the
    checksum manifest using the original hash-time snapshot for image bytes.

    Recheck both gate-window inputs before changing provenance: the current
    sidecar bytes must still match their pre-gate snapshot, and the live sums
    must still describe that snapshot. Only then is the sidecar's validated
    field flipped. The qcow2 and metadata hashes remain the snapshots of the
    exact staged bytes consumed by the validation gate.
    """
    name = os.path.basename(manifest)
    if name not in snapshot:
        die(f"cannot record validation success in {manifest}: no hash-time "
            "snapshot exists")
    try:
        with open(manifest, "rb") as f:
            original = f.read()
        pre_gate_sums = sign.parse_manifest(sums)
        if sizes is not None:
            pre_gate_sizes = sign.parse_manifest_sizes(sums)
            if {base: item[1] for base, item in pre_gate_sizes.items()} != sizes:
                die(f"pre-gate checksum sizes in {sums} drifted from their "
                    "hash-time snapshot — refusing to record validation "
                    "success (#10853)")
    except (OSError, sign.SignError) as e:
        die(f"cannot verify hash-time bake snapshot before recording "
            f"validation success: {e}")
    if hashlib.sha256(original).hexdigest() != snapshot[name]:
        die(f"provenance sidecar {manifest} drifted during validation — "
            "refusing to record validation success (#9921)")
    if pre_gate_sums != snapshot:
        die(f"pre-gate checksum manifest {sums} drifted from its hash-time "
            "snapshot — refusing to record validation success (#9921)")

    lines = original.decode("utf-8").splitlines(keepends=True)
    matches = [i for i, line in enumerate(lines)
               if line.rstrip("\r\n") == "validated: false"]
    if len(matches) != 1:
        die(f"cannot record validation success in {manifest}: expected one "
            "'validated: false' field")
    lines[matches[0]] = "validated: true\n"
    validated_bytes = "".join(lines).encode("utf-8")
    with open(manifest, "wb") as f:
        f.write(validated_bytes)
    snapshot[name] = hashlib.sha256(validated_bytes).hexdigest()
    if sizes is None:
        sign.write_manifest(sums, manifest_inputs, recorded_hashes=snapshot)
    else:
        sizes[name] = len(validated_bytes)
        sign.write_manifest(sums, manifest_inputs, recorded_hashes=snapshot,
                            recorded_sizes=sizes)


def render_snapshot_manifest(snapshot, sizes=None):
    """Render hash-time metadata as sha256sum-style signed manifest lines.

    When supplied, `sizes` adds a following signed `# size <name> <bytes>`
    comment to each checksum line (#10853); a missing size fails closed
    rather than producing a partial bound.
    """
    if sizes is None:
        return "".join(f"{digest}  {base}\n"
                       for base, digest in snapshot.items())
    try:
        return "".join(
            f"{digest}  {base}\n# size {base} {sizes[base]}\n"
            for base, digest in snapshot.items())
    except KeyError as e:
        die(f"cannot render manifest: missing snapshot size for {e} (#10853)")


def _configured_seckeys():
    """Return configured minisign secret key paths in signing order.

    Reads XPF_SIGN_SECKEY followed by XPF_SIGN_SECKEYS (each split on
    os.pathsep, stripped, non-empty), matching publish.py and Makefile.
    """
    keys = []
    for name in ("XPF_SIGN_SECKEY", "XPF_SIGN_SECKEYS"):
        value = os.environ.get(name)
        if value:
            keys.extend(
                part.strip() for part in value.split(os.pathsep)
                if part.strip()
            )
    return keys


def _default_file_mode():
    """Return 0o666 masked by the process umask (clamping POSIX default ACLs)."""
    mask = os.umask(0)
    os.umask(mask)
    return 0o666 & ~mask


def _fsync_file(path):
    """Flush a staged file's bytes before atomically replacing it into place."""
    fd = os.open(path, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _fsync_dir(path):
    """Flush directory metadata after atomic rename(s) and temp cleanup."""
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def sign_manifest_step_from_snapshot(out_dir, sums, ver, snapshot, work=None,
                                     sizes=None):
    """Sign the in-memory `snapshot` via a PRIVATE manifest file (#1924 §5.1).

    #4017 ordering and #9920: validation runs before signing, and the same bake
    set/provenance refusal used by sign-manifest is repeated here because bake
    signs directly through sign.sign_manifest rather than that CLI.
    Fail-OPEN at bake (a dev bake without a key still produces artifacts);
    fail-CLOSED at publish (scripts/dist/publish.py refuses unsigned artifacts).
    XPF_SIGN_SECKEY / XPF_SIGN_SECKEYS are PATHS to minisign secret keys; the
    bytes never enter this process. The pinned public key is copied into dist/
    so the published tree is self-describing (its trust root remains the
    in-repo checked-in copy, not this convenience copy).

    #9921 F-068 (parent review): the signed bytes MUST come from memory,
    never from reopening the writable live manifest. The pre-sign assert
    parses the live sums and re-hashes multi-GB artifacts over SECONDS, and
    minisign would then reopen the live pathname for signing — a writer
    swapping the sums file in that window gets their bytes signed while every
    assertion passed on the good bytes. So: render the snapshot to a manifest
    inside a private 0700 dir, minisign THAT file, fsync the staged pair, and
    os.replace() the pair over the live sums + .minisig[.<key-id>].

    #19460: the private 0700 signing directory MUST be created inside `sums`'s
    own directory (`dist/`), NOT inside `work` (`$TMPDIR`). `work` and `dist/`
    commonly live on different filesystems (e.g. `/var/worktrees` or tmpfs
    `/tmp` vs `/home`), where `os.replace()` across mounts raises `EXDEV`.
    `work` is retained in the signature for caller compatibility. A crash
    between the renames leaves new sums beside a stale-or-absent sig, which
    publish refuses (fail-closed; same shape as sign.write_and_sign_manifest).
    """
    _ = work
    seckeys = _configured_seckeys()
    if not seckeys:
        print("WARNING: XPF_SIGN_SECKEY unset — manifest NOT signed. This "
              "dev artifact is NOT publishable; `make dist-publish` will "
              "refuse it. Set XPF_SIGN_SECKEY=<path-to-minisign-seckey> to "
              "sign (#1924).", file=sys.stderr)
        return
    seckey_arg = seckeys[0] if len(seckeys) == 1 else seckeys
    stage = None
    try:
        bake_files = [os.path.join(out_dir, name)
                      for name in sign.bake_set_basenames(ver)]
        sign.assert_bake_set(sums, bake_files)
        assert_live_matches_manifest(bake_files, sums, snapshot)
        sign.require_minisign()
        sums_dir = os.path.dirname(os.path.abspath(sums))
        stage = tempfile.mkdtemp(
            prefix=f".{os.path.basename(sums)}.signing.",
            dir=sums_dir,
        )
        os.chmod(stage, 0o700)
        default_mode = None
        priv = os.path.join(stage, os.path.basename(sums))
        with open(priv, "w") as f:
            f.write(render_snapshot_manifest(snapshot, sizes))
            f.flush()
            if os.path.exists(sums):
                priv_mode = stat.S_IMODE(os.stat(sums).st_mode)
            else:
                default_mode = _default_file_mode()
                priv_mode = default_mode
            os.fchmod(f.fileno(), priv_mode)
            os.fsync(f.fileno())
        priv_sig = priv + ".minisig"
        generated = sign.sign_manifest(priv, seckey_arg,
                                       comment=f"xpf image {ver} sha256sums")
        staged_sigs = (list(generated)
                       if isinstance(generated, (list, tuple))
                       else [generated])
        if not staged_sigs:
            raise sign.SignError("sign_manifest returned no signature paths")
        final_sigs = []
        seen_targets = set()
        for source in staged_sigs:
            if not isinstance(source, (str, os.PathLike)):
                raise sign.SignError(
                    f"unexpected signature path {source!r} from sign_manifest")
            source_str = os.fspath(source)
            if not source_str.startswith(priv_sig):
                raise sign.SignError(
                    f"unexpected signature path {source_str!r} for "
                    f"{priv_sig!r}")
            suffix = source_str[len(priv_sig):]
            if suffix != "" and not re.fullmatch(r"\.[0-9A-Fa-f]{16}", suffix):
                raise sign.SignError(
                    f"unexpected signature suffix {suffix!r} in "
                    f"{source_str!r}")
            target = sums + ".minisig" + suffix
            if target in seen_targets:
                raise sign.SignError(
                    f"duplicate signature target {target!r} from "
                    "sign_manifest")
            seen_targets.add(target)
            if os.path.exists(target):
                shutil.copymode(target, source_str)
            else:
                if default_mode is None:
                    default_mode = _default_file_mode()
                os.chmod(source_str, default_mode)
            _fsync_file(source_str)
            final_sigs.append(target)
        if sums + ".minisig" not in seen_targets:
            raise sign.SignError(
                f"sign_manifest did not produce canonical signature "
                f"{sums + '.minisig'!r}")
        os.replace(priv, sums)
        for source, target in zip(staged_sigs, final_sigs):
            os.replace(os.fspath(source), target)
        sign._remove_stale_signatures(sums + ".minisig", final_sigs)
        shutil.rmtree(stage)
        stage = None
        _fsync_dir(sums_dir)
        sig_names = ", ".join(os.path.basename(path) for path in final_sigs)
        info(f"signed manifest: {sig_names}")
        # #20568: publish ONLY a real configured verifying pubkey matching the
        # canonical manifest signature; never copy the shredded placeholder or
        # an unrelated key into dist/xpf-image.pub.
        pub_out = os.path.join(out_dir, "xpf-image.pub")
        pub_src = None
        try:
            candidates = sign.resolve_image_pubkeys()
        except sign.SignError:
            candidates = []
        sig_kid = sign.minisign_key_id(sums + ".minisig")
        if sig_kid:
            pub_src = next(
                (p for p in candidates if sign.minisign_key_id(p) == sig_kid),
                None)
        elif candidates:
            pub_src = candidates[0]
        if pub_src is not None:
            shutil.copyfile(pub_src, pub_out)
        else:
            _evict_stale_cache(pub_out)
    except (sign.SignError, OSError) as e:
        die(f"image signing FAILED: {e}")
    finally:
        if stage is not None:
            shutil.rmtree(stage, ignore_errors=True)


def finalize_artifacts(*, validate_step, sign_step):
    """#4017 ordering invariant: VALIDATE strictly before SIGN.

    Runs the validation gate first; the manifest signature (a TRUST
    artifact — downstream publish/operators read a signed image as a good
    one, per the #1864 secure-boot chain) is produced ONLY after the gate
    returns success. If validate_step aborts — die()/SystemExit or any
    exception — sign_step is never reached, so a bake that fails validation
    leaves NO signed artifact behind. Extracted as a standalone,
    dependency-free function so the ordering is unit-testable with injected
    steps (scripts/image/test_bake_sign_ordering.py).
    """
    validate_step()
    sign_step()


def stage_artifacts_for_gate(work, qcow_out, meta_out, manifest=None):
    """Copy the exported qcow2 + metadata (and optional manifest sidecar)
    into private 0700 staging inside `work` (#9921 F-068 verify-then-freeze,
    #19555). Returns {live_path: staged_path}.

    The gate (validate.py) runs for minutes on these paths while the bake's
    checksum manifest is hashed pre-gate and signed post-gate: without a
    freeze, a concurrent host writer during the gate window could make the
    signed `validated: true` attest to never-validated bytes (or swap a live
    manifest's `hugepages` field between hashing and validate.py reading it).
    The manifest is hashed over the STAGED bytes (basenames preserved, so
    manifest lines are unchanged), the gate runs on the staged paths, and
    assert_live_matches_manifest re-asserts live-vs-snapshot immediately
    before signing. Staging lives under `work`, so it is cleaned with the
    work dir (or retained under --keep-work for forensics).
    """
    stage = os.path.join(work, "frozen")
    os.makedirs(stage, mode=0o700, exist_ok=True)
    os.chmod(stage, 0o700)
    mapping = {}
    files_to_stage = [qcow_out, meta_out]
    if manifest is not None:
        files_to_stage.append(manifest)
    for live in files_to_stage:
        staged = os.path.join(stage, os.path.basename(live))
        if os.path.exists(staged) or os.path.islink(staged):
            die(f"staging collision for {live}: {staged} already exists — "
                "refusing to bake an ambiguous artifact set (#9921)")
        shutil.copyfile(live, staged)
        mapping[live] = staged
    return mapping


def snapshot_manifest_inputs(files, sizes=None):
    """Snapshot each file's basename, SHA256 and optional byte size.

    The hashes and sizes are captured in one streaming read of the frozen
    gate inputs (#9921 F-068, #10853), so the size placed in the signed
    manifest describes the exact same bytes as its digest.
    """
    snap = {}
    for path in files:
        base = os.path.basename(path)
        if base in snap:
            die(f"duplicate basename in manifest set: {base}")
        digest = hashlib.sha256()
        size = 0
        with open(path, "rb") as fh:
            for chunk in iter(lambda: fh.read(1 << 20), b""):
                digest.update(chunk)
                size += len(chunk)
        snap[base] = digest.hexdigest()
        if sizes is not None:
            sizes[base] = size
    return snap


def assert_live_matches_manifest(live_files, sums_path, snapshot):
    """Fail-fast drift check immediately before signing (#9921 F-068). Dies
    on ANY drift: a rewritten live sums file (parsed map != snapshot) or a
    swapped live artifact (re-hash != snapshot). Call this INSIDE sign_step
    so the #4017 validate-before-sign ordering binds it.

    Defense in depth, not the security boundary: a race winning between this
    check and signing cannot corrupt the signature, because
    sign_manifest_step_from_snapshot signs bytes rendered from the in-memory
    snapshot (never reopened from the live tree) and installs them over the
    live pair. This assert exists to fail fast with a clear bake-time error
    instead of shipping a tree publish would refuse.
    """
    try:
        live_map = sign.parse_manifest(sums_path)
    except sign.SignError as e:
        die(f"pre-sign re-assert FAILED: cannot parse live "
            f"{os.path.basename(sums_path)}: {e}")
    if live_map != snapshot:
        die(f"pre-sign re-assert FAILED: live {os.path.basename(sums_path)} "
            "drifted from its hash-time snapshot — refusing to sign (#9921)")
    for path in live_files:
        actual = sign.sha256_file(path)
        if actual != snapshot[os.path.basename(path)]:
            die(f"pre-sign re-assert FAILED: live {path} drifted from its "
                "hash-time snapshot — refusing to sign (#9921)")


def build_manifest_text(*, ver, commit, base_url, base_img, rel, base_sha,
                        base_pinned, validated, source_dirty, bake_date, kernel,
                        guest_kernel, hugepages=None, proto_lines=""):
    """Assemble the xpf-<ver>.manifest sidecar text (key: value lines).

    Pure + unit-testable so the supply-chain PROVENANCE fields are asserted
    without a full bake:
      - `validated` (#4904 A): true only after the in-guest verify-dataplane
        gate passes. A --skip-validate bake binds false. The publish gate
        REQUIRES validated: true, so a signed-but-unvalidated dev/emergency
        image is no longer indistinguishable from a release.

      - `source_dirty` (#12141, #12158): whether current checkout inputs copied
        into the image differ from HEAD or include a consumed untracked input.
        It is independent of the selected Debian package version: --skip-build
        can install a clean prebuilt package while copying dirty image scripts
        from the current checkout.

      - `base_image_pinned` (#4904 B): whether the Ubuntu base was authenticated
        against the repo-pinned trust-anchor digest (bound alongside the base
        digest + source URL already recorded here).
      - `guest_kernel` (#6500): the kernel the IMAGE ships — the exact artifact
        the #1930 LANE-1 channel promotes. `kernel` above is the BUILD HOST's
        (`os.uname().release`, honestly named `bake_host_kernel`) and answers a
        different question entirely. It is a REQUIRED keyword, not a defaulted
        one, so a caller cannot silently omit the field the publish gate
        requires. The full package inventory is too large for this sidecar and
        rides in xpf-<ver>.pkgs, covered by the same signed SHA256SUMS.
      - `hugepages` (#19555): the baked 2 MiB hugepage pool written to
        `/etc/sysctl.d/99-xpf-hugepages.conf` (`DEFAULT_HUGEPAGES`=90 for
        default images, or the explicit `--hugepages N` >= 1440 for large-ring
        rig images). validate.py reads this signed provenance field to size the
        Tier-1 VM memory and Scenario A's `_memory_floor_verdict` bound while
        keeping default images strictly pinned to 90 / 2 GiB.

    The sidecar is covered by the signed xpf-<ver>.SHA256SUMS (#5042), so these
    fields are authenticated once the manifest signature verifies.
    """
    baked_hugepages = DEFAULT_HUGEPAGES if hugepages is None else hugepages
    if (isinstance(baked_hugepages, bool)
            or not isinstance(baked_hugepages, int)
            or baked_hugepages > HUGEPAGES_MAX
            or (baked_hugepages != DEFAULT_HUGEPAGES
                and baked_hugepages < HUGEPAGES_REFERENCE_LARGE_RING)):
        die(f"invalid hugepages manifest value {baked_hugepages!r}: expected "
            f"{DEFAULT_HUGEPAGES} (default) or "
            f"{HUGEPAGES_REFERENCE_LARGE_RING}..{HUGEPAGES_MAX} (rig) "
            "(#19555)")
    return (
        f"version: {ver}\n"
        f"source_dirty: {'true' if source_dirty else 'false'}\n"
        f"git_commit: {commit}\n"
        f"base_image: {base_url}/{base_img}\n"
        f"base_release: {rel}\n"
        f"base_image_sha256: {base_sha}\n"
        f"base_image_pinned: {'true' if base_pinned else 'false'}\n"
        f"validated: {'true' if validated else 'false'}\n"
        f"bake_date: {bake_date}\n"
        f"bake_host_kernel: {kernel}\n"
        f"guest_kernel: {guest_kernel}\n"
        f"hugepages: {baked_hugepages}\n"
        + proto_lines
    )


def main():
    p = argparse.ArgumentParser(description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--version")
    p.add_argument("--out", default=os.path.join(ROOT, "dist"))
    p.add_argument("--skip-build", action="store_true")
    p.add_argument("--skip-validate", action="store_true")
    p.add_argument("--keep-work", action="store_true")
    p.add_argument("--hugepages", metavar="N", default=None,
                   help="2 MiB hugepages to reserve in the image's "
                        "/etc/sysctl.d/99-xpf-hugepages.conf (rig images "
                        "committing ring-entries >= 16384; default: the "
                        "shipped ring-entries 1024 pool from "
                        "etc/sysctl.d/99-xpf-hugepages.conf)")
    a = p.parse_args()
    # Validate the rig override before any build work: a bad pool must
    # fail in seconds, not after the .deb build (#16455).
    hugepages = (parse_hugepages_arg(a.hugepages)
                 if a.hugepages is not None else None)
    # Package identity comes from the selected package; source_dirty binds the
    # current checkout inputs that this bake (including --skip-build) copies.
    source_version = deb_version_for_head(ROOT)
    source_dirty = source_version.endswith(".dirty")
    if a.skip_build and a.version is not None:
        # The prebuilt package owns package identity, but current image inputs
        # still come from this checkout. Keep those two provenance facts apart.
        expected_version = a.version
    else:
        expected_version = os.environ.get("DEB_VERSION", source_version)
        if expected_version.endswith(".dirty") != source_dirty:
            die(f"DEB_VERSION {expected_version!r} has dirty provenance inconsistent "
                f"with the source tree ({source_version!r})")
        if a.version is None:
            a.version = expected_version
        elif not a.skip_build:
            require_current_build_version(a.version, expected_version)
    # --version is the xpf Debian package version which names the image set.
    # Refuse unsafe paths before they name any xpf-<ver>.* artifact.
    validate_version(a.version, "--version")

    for t, hint in [("qemu-img", "apt-get install qemu-utils"),
                    ("virt-customize", "apt-get install libguestfs-tools"),
                    ("virt-resize", "apt-get install libguestfs-tools"),
                    ("virt-sysprep", "apt-get install libguestfs-tools"),
                    ("virt-sparsify", "apt-get install libguestfs-tools"),
                    ("virt-filesystems", "apt-get install libguestfs-tools"),
                    ("virt-cat", "apt-get install libguestfs-tools"),
                    ("curl", "apt-get install curl")]:
        require(t, hint)
    if not (os.access("/dev/kvm", os.R_OK) and os.access("/dev/kvm", os.W_OK)):
        print("WARNING: no /dev/kvm access — libguestfs will use TCG (slow).", file=sys.stderr)
    ensure_memlock()

    cache_dir = os.path.join(os.environ.get("XDG_CACHE_HOME",
                             os.path.expanduser("~/.cache")), "xpf-image-bake")
    os.makedirs(a.out, exist_ok=True)
    os.makedirs(cache_dir, exist_ok=True)
    _tmpdir = os.environ.get("TMPDIR", "/var/worktrees/.cache/tmpdir")
    os.makedirs(_tmpdir, exist_ok=True)
    work = tempfile.mkdtemp(prefix="xpf-bake-", dir=_tmpdir)

    try:
        # 1. build the xpf .deb (#1917 increment A). `make deb` runs
        #    `make build build-ctl build-userspace-dp` via debian/rules, so
        #    it picks up the embedded #1864 shim and the pinned cargo helper,
        #    then packages the freshly-built binaries. The image consumes the
        #    .deb instead of raw --copy-in binaries.
        # Staging dir for the built .deb — a `dist-deb/` SIBLING of the image
        # publish root `dist/`, NOT under it (HB165 H-5): `make dist-publish`
        # uploads the whole `dist/` tree and publish.py's default-deny sweep
        # refuses any stray file there, so the deb must stage outside `dist/`.
        deb_dir = os.path.join(ROOT, "dist-deb")
        if not a.skip_build:
            info("building xpf .deb (xpfd, cli, xpf-userspace-dp, xpf-day0-config -> staged)...")
            run(["make", "-C", ROOT, "deb"])
            # Recheck the source observation itself. DEB_VERSION selects the
            # requested package identity before build; it must not override a
            # fresh post-build observation of source drift.
            require_current_build_version(a.version, deb_version_for_head(ROOT))
        # Pick only the package whose filename and dpkg metadata match the
        # release identity. Never let filesystem mtime choose the code that
        # gets installed into an image labelled with --version.
        xpf_deb = select_xpf_deb(deb_dir, a.version)
        info(f"using package: {xpf_deb}")
        # build-host pre-gate (best-effort): verify the embedded shim against
        # the build-host kernel before baking it in (#1864). Verify the xpfd
        # that is ACTUALLY IN THE SELECTED .deb (extracted from the staging
        # path), not ROOT/xpfd — under --skip-build those can diverge (a
        # stale loose ROOT/xpfd next to a newer packaged binary), and the
        # one that ships is the packaged one.
        staged_xpfd = os.path.join(work, "pregate", "usr", "local",
                                   "share", "xpf", "staged", "xpfd")
        run(["dpkg-deb", "-x", xpf_deb, os.path.join(work, "pregate")])
        if not os.access(staged_xpfd, os.X_OK):
            die(f"package {xpf_deb} does not contain an executable staged xpfd")
        try:
            staged_version_output = out_text([staged_xpfd, "version"])
        except (OSError, subprocess.CalledProcessError) as e:
            die(f"cannot read staged xpfd version identity from {xpf_deb}: {e}")
        head_commit = ""
        if not a.skip_build:
            try:
                head_commit = out_text(
                    ["git", "-C", ROOT, "rev-parse", "HEAD"]).strip()
            except (OSError, subprocess.CalledProcessError) as e:
                die(f"cannot determine current source commit for package "
                    f"identity check: {e}")
            if not re.fullmatch(r"[0-9a-f]{40}", head_commit):
                die(f"git returned an invalid current source commit {head_commit!r}")
        xpfd_version, commit = bind_deb_identity(
            a.version, staged_version_output, skip_build=a.skip_build,
            head_commit=head_commit)
        info(f"package identity: version={a.version}, xpfd={xpfd_version}, "
             f"commit={commit}")
        if subprocess.run(["sudo", "-n", "true"], capture_output=True).returncode == 0:
            info(f"build-host pre-gate: packaged xpfd verify-dataplane "
                 f"(host kernel {os.uname().release})...")
            if subprocess.run(["sudo", "-n", "nice", "-n", "19",
                               staged_xpfd, "verify-dataplane"]).returncode != 0:
                die("embedded shim REJECTED by the build-host kernel verifier (#1864)")
        else:
            print("NOTE: no passwordless sudo — skipping build-host verify pre-gate "
                  "(in-guest gate still enforces).", file=sys.stderr)

        # 2. base
        rel, base_url, base_img, cached, base_sha, base_pinned = fetch_base(
            cache_dir, work)

        # 3. resize
        disk = os.environ.get("XPF_IMAGE_DISK_SIZE", "8G")
        info(f"creating {disk} work disk + expanding root partition...")
        fs = out_text(["virt-filesystems", "-a", cached, "--filesystems", "--long", "--no-title"])
        root_part = next((ln.split()[0] for ln in fs.splitlines()
                          if len(ln.split()) >= 3 and ln.split()[2] == "ext4"), None)
        if not root_part:
            die("could not locate the ext4 root partition in the base image")
        work_qcow = os.path.join(work, "work.qcow2")
        run(["qemu-img", "create", "-f", "qcow2", "-o", "preallocation=off", work_qcow, disk],
            stdout=subprocess.DEVNULL)
        run(["virt-resize", "--quiet", "--expand", root_part, cached, work_qcow])

        # 4. customize
        info("customizing image offline (packages, kernel >= 6.18, xpf install)...")
        virt_customize(work_qcow, xpf_deb, hugepages=hugepages)

        # 4b. read the #6500 inventory back OUT of the image, offline.
        # virt-cat, not a boot: the whole point is that the record is
        # extractable without running the appliance. A parse failure ABORTS the
        # bake — an image whose traceability record is missing or hollow is not
        # publishable anyway (publish.py's gate refuses it), so failing here
        # gives the operator the real cause instead of a refusal three steps
        # later against an artifact that already exists.
        info("reading the image inventory (guest kernel + installed packages)...")
        inventory_text = out_text(
            ["virt-cat", "-a", work_qcow, image_inventory.INVENTORY_GUEST_PATH])
        try:
            guest_kernel, inventory_pkgs = image_inventory.parse(inventory_text)
        except image_inventory.InventoryError as e:
            die(f"the baked image carries no usable inventory at "
                f"{image_inventory.INVENTORY_GUEST_PATH}: {e}")
        info(f"guest kernel {guest_kernel}, {len(inventory_pkgs)} packages recorded")
        if _configured_seckeys():
            info("reading the archive keyring from the image with virt-cat...")
            try:
                image_keyring = out_text([
                    "virt-cat", "-a", work_qcow,
                    sign.ARCHIVE_KEYRING_GUEST_PATH])
            except (OSError, subprocess.CalledProcessError,
                    UnicodeDecodeError) as e:
                detail = getattr(e, "stderr", None)
                die(f"cannot read the baked image archive keyring at "
                    f"{sign.ARCHIVE_KEYRING_GUEST_PATH}: "
                    f"{detail.strip() if detail else e} (#12188)")
            validate_image_keyring_text(
                image_keyring,
                f"baked image at {sign.ARCHIVE_KEYRING_GUEST_PATH}")
            info("image archive keyring is present and not a placeholder (#12188)")
        else:
            info("XPF_SIGN_SECKEY unset — skipping archive-keyring refusal "
                 "for unsigned dev image; publish rejects unsigned artifacts")

        # 5. seal (#5283, #6547, #19526)
        info("sealing image (virt-customize purge + virt-sysprep)...")
        for cmd in build_seal_cmds(work_qcow):
            run(cmd)

        # 6. export
        ver = a.version
        qcow_out = os.path.join(a.out, f"xpf-{ver}.qcow2")
        meta_out = os.path.join(a.out, f"xpf-{ver}.incus-metadata.tar.gz")
        info(f"exporting {qcow_out} (sparsified + compressed qcow2)...")
        run(["virt-sparsify", "--quiet", "--tmp", work, "--compress", work_qcow, qcow_out])

        info(f"exporting {meta_out} (incus VM image metadata)...")
        meta = os.path.join(work, "metadata.yaml")
        with open(meta, "w") as f:
            f.write("architecture: x86_64\n"
                    f"creation_date: {int(time.time())}\n"
                    "properties:\n"
                    f"  description: xpf appliance {ver} (Ubuntu {rel}, kernel >= 6.18, "
                    "AF_XDP userspace dataplane)\n"
                    "  os: Ubuntu\n"
                    f"  release: {rel}\n"
                    "  variant: xpf-appliance\n")
        run(["tar", "-C", work, "-czf", meta_out, "metadata.yaml"])

        # NOTE(#5042): the per-version checksum manifest (xpf-<ver>.SHA256SUMS)
        # is written BELOW — after the xpf-<ver>.manifest protocol sidecar
        # exists — so the sidecar is COVERED by the signed checksum set. The
        # deployer's mixed-base HA session-safety gate decides session survival
        # from that sidecar's ha-protocol / session-sync fields; before #5042
        # those bytes lived outside every signed artifact, so tampering the
        # sidecar alone could spoof a compatible-window / matching-sync decision
        # and bypass the session-safety stop while every signed image byte was
        # untouched. The .minisig over SHA256SUMS is produced only AFTER the
        # validation gate (#4017); see write_manifest below and
        # finalize_artifacts() at the end of the pipeline.

        # The signed git_commit is the commit attested by the selected package,
        # not an independent lookup of whatever checkout happens to run bake.

        # #1930 INC-3 LANE-2: record the staged binary's compile-time HA /
        # session-sync / config-DB protocol versions in the manifest so the
        # mixed-base image-replace gate is a FILE READ (no boot, no cross-arch
        # binary run needed). The packaged binary already passed the
        # verify-dataplane pre-gate above, so it is the authoritative source.
        # Best-effort: a parse/run failure leaves the version lines out rather
        # than aborting the bake. The image-roll gate reads ONLY the manifest
        # and FAILS CLOSED on missing protocol fields (it does not re-run the
        # staged binary), so a manifest baked without these lines forces the
        # operator to either re-bake or pass --allow-session-drop.
        proto_lines = ""
        try:
            pv = out_text([staged_xpfd, "protocol-versions"])
            # Re-key into the manifest namespace (manifest uses `key: value`).
            for ln in pv.splitlines():
                if "=" in ln:
                    k, v = ln.split("=", 1)
                    proto_lines += f"{k.strip().replace('-', '_')}: {v.strip()}\n"
        except Exception as e:
            print(f"WARNING: could not read staged xpfd protocol-versions for the "
                  f"manifest ({e}); the manifest will OMIT the protocol-version "
                  f"fields and the mixed-base image-roll gate will FAIL CLOSED "
                  f"(re-bake, or roll with --allow-session-drop).", file=sys.stderr)

        manifest = os.path.join(a.out, f"xpf-{ver}.manifest")
        manifest_fields = dict(
            ver=ver, commit=commit, base_url=base_url, base_img=base_img,
            rel=rel, base_sha=base_sha, base_pinned=base_pinned,
            source_dirty=source_dirty,
            bake_date=time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()),
            kernel=os.uname().release, guest_kernel=guest_kernel,
            hugepages=hugepages, proto_lines=proto_lines)
        with open(manifest, "w") as f:
            # Start fail-closed: the sidecar can claim validation only after
            # validation_gate_step succeeds below.
            f.write(build_manifest_text(
                **manifest_fields, validated=False))
        info(f"manifest: {manifest}")

        # Per-version, version-named checksum manifest (#1924 §5.1): each bake
        # owns its manifest so retaining v1 next to v2 never orphans v1's
        # checksums. Verification (validate.py / xpf-deploy.py fetch) is
        # PER-FILE against the basenames listed here. #5042: the protocol
        # sidecar xpf-<ver>.manifest is now in the signed set so the deployer's
        # mixed-base HA session-safety gate reads AUTHENTICATED bytes —
        # `xpf-deploy image-roll` verifies it against this SHA256SUMS before
        # parsing the ha-protocol / session-sync fields. The .minisig over this
        # manifest is produced only AFTER the validation gate (finalize_artifacts).
        # #6500: the package inventory sidecar. Its own file rather than more
        # manifest lines — a full dpkg list is hundreds of entries and the
        # .manifest is parsed line-by-line by the deployer's mixed-base gate.
        # It joins the signed SHA256SUMS below, so it is authenticated exactly
        # like the .manifest sidecar is (#5042).
        pkgs_out = os.path.join(a.out, image_inventory.sidecar_name(ver))
        with open(pkgs_out, "w") as f:
            f.write(inventory_text if inventory_text.endswith("\n")
                    else inventory_text + "\n")
        info(f"inventory: {pkgs_out}")

        sums = os.path.join(a.out, f"xpf-{ver}.SHA256SUMS")
        # #9920 F-063: the signed set is sign.bake_set_basenames() (SSOT shared
        # with the strict sign-manifest gate) — same four files, same order.
        # #9921 F-068 verify-then-freeze: the gate below runs for minutes on
        # these paths. Freeze the gate-consumed artifacts into private staging
        # NOW, hash the STAGED bytes into the manifest (same basenames, so the
        # same manifest lines), snapshot the digests in memory, run the gate
        # on the staged paths, and re-assert live-vs-snapshot inside sign_step
        # before the signature (a TRUST artifact) is produced.
        staged_map = stage_artifacts_for_gate(work, qcow_out, meta_out,
                                              manifest=manifest)
        live_inputs = [os.path.join(a.out, n)
                       for n in sign.bake_set_basenames(ver)]
        manifest_inputs = [staged_map.get(p, p) for p in live_inputs]
        sizes = {}
        snapshot = snapshot_manifest_inputs(manifest_inputs, sizes)
        sign.write_manifest(sums, manifest_inputs, recorded_hashes=snapshot,
                            recorded_sizes=sizes)

        # 7. validation gate, THEN sign (#4017). The manifest signature is a
        # TRUST artifact — downstream publish (scripts/dist/publish.py) and
        # operators read a signed image as a validated one (#1864 secure-boot
        # chain), so it must never exist for an image that failed the gate.
        # finalize_artifacts enforces validate-before-sign: the gate runs
        # first and signing happens ONLY on success. A gate failure aborts
        # (die(), exit non-zero) BEFORE any .minisig is written.
        def validate_step():
            passed = validation_gate_step(
                a.skip_validate, staged_map[qcow_out], staged_map[meta_out],
                manifest=staged_map[manifest])
            if passed:
                record_validation_success(
                    manifest, sums, manifest_inputs, snapshot, sizes)

        def sign_step():
            sign_manifest_step_from_snapshot(
                a.out, sums, ver, snapshot, work, sizes)

        finalize_artifacts(
            validate_step=validate_step,
            sign_step=sign_step,
        )


        info("checksums:")
        with open(sums) as f:
            print(f.read(), end="")

        info(f"bake complete: {qcow_out}")
        info("deploy quickstarts: docs/install-images.md")
        return 0
    finally:
        if a.keep_work:
            print(f"keeping work dir: {work}")
        else:
            shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
