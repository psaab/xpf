"""#16188 code-motion verifier.

Reconstructs the pre-split nat64.rs from userspace-dp/src/nat64/{mod,state,
reserve,translate,icmp,checksum,frames}.rs AS THEY WERE AT THE SPLIT COMMIT
and compares it byte-for-byte with the pre-split file at the split's parent,
allowing ONLY the visibility widenings, mid-file `use` relocation, and test
`#[path]` respelling enumerated below. Any other difference -- a reordered
statement, a changed literal, a dropped comment -- fails.

Both inputs are pinned git refs (defaults below), NOT origin/master and NOT
the working tree, so this verifier is reproducible indefinitely: later edits
to nat64/ (e.g. #16481, #17059, #17266) cannot break it, and it makes NO
claim about the current tree.

Defaults: --split 04cad2a54f2ca75e8f4abf61f9a9341b4307aa7b (2026-10-21,
#16188 split commit), --base d9ad9bfc107101edee549554bdb9aeaa74172d93
(its parent, the last master with a monolithic nat64.rs, 5538 lines;
identical to the original lane base ba55ef764a).

Usage: python3 scripts/verify-nat64-split-16188.py [--base REF] [--split REF]
       (one positional [base-ref] is also accepted, for compatibility)
"""
import argparse
import difflib
import re
import subprocess
import sys

DEFAULT_BASE_REF = "d9ad9bfc107101edee549554bdb9aeaa74172d93"
DEFAULT_SPLIT_REF = "04cad2a54f2ca75e8f4abf61f9a9341b4307aa7b"
_COMMIT_SHA_RE = re.compile(r"^[0-9a-f]{40}([0-9a-f]{24})?$")


class _VerifyError(Exception):
    """Expected fail-closed verification error (reported without traceback)."""


def _validate_ref_syntax(label, ref):
    if not isinstance(ref, str) or not ref or not ref.strip() or ref != ref.strip():
        raise _VerifyError(f"invalid {label} ref {ref!r}: must be a non-empty git commit ref")
    if ref.startswith("-") or ref.startswith(":"):
        raise _VerifyError(
            f"invalid {label} ref {ref!r}: leading '-' or ':' is not permitted"
        )
    return ref


def resolve_commit(label, ref):
    _validate_ref_syntax(label, ref)
    proc = subprocess.run(
        ["git", "rev-parse", "--verify", "--end-of-options", f"{ref}^{{commit}}"],
        capture_output=True, text=True,
    )
    if proc.returncode != 0:
        msg = proc.stderr.strip() or f"git rev-parse exited {proc.returncode}"
        raise _VerifyError(f"cannot resolve {label} commit ref {ref!r}: {msg}")
    sha = proc.stdout.strip()
    if not _COMMIT_SHA_RE.fullmatch(sha):
        raise _VerifyError(f"unexpected {label} commit SHA {sha!r} for ref {ref!r}")
    return sha


def show(commit_sha, path):
    proc = subprocess.run(
        ["git", "show", "--end-of-options", f"{commit_sha}:{path}"],
        capture_output=True, text=True,
    )
    if proc.returncode != 0:
        msg = proc.stderr.strip() or f"git show {commit_sha}:{path} exited {proc.returncode}"
        raise _VerifyError(f"cannot read {commit_sha}:{path}: {msg}")
    return proc.stdout.split("\n")


def parse_refs(argv):
    p = argparse.ArgumentParser(description="#16188 split verifier (pinned refs)")
    p.add_argument("--base", default=None, help="pre-split ref (default: split parent)")
    p.add_argument("--split", default=None, help="split-commit ref")
    p.add_argument("base_pos", nargs="?", default=None, help="[compat] positional base ref")
    a = p.parse_args(argv)
    if a.base is not None and a.base_pos is not None:
        p.error("cannot specify both --base and positional base_pos")
    base = DEFAULT_BASE_REF if (a.base is None and a.base_pos is None) else (
        a.base if a.base is not None else a.base_pos
    )
    split = DEFAULT_SPLIT_REF if a.split is None else a.split
    try:
        _validate_ref_syntax("base", base)
        _validate_ref_syntax("split", split)
    except _VerifyError as exc:
        p.error(str(exc))
    return base, split

# Line ranges in the pinned BASE (pre-split) nat64.rs (1-based, inclusive).
# Derived by CONTENT at the split's base (d9ad9bfc10 / ba55ef764a): each
# seam's first and last line was matched in the base file and the span
# checked to hold exactly the items the submodule header names. They are
# properties of the pinned base only -- they no longer shift, because the
# base no longer moves.
# Three seams start at the doc-comment block of their first item,
# because that doc moved WITH its item across the seam (a dangling
# /// at a submodule EOF is a hard error): reserve at the
# release_nat64_allocation_with_mode doc (2070), icmp at the
# map_icmpv6_error_to_icmpv4 doc (3870), frames at the
# write_v6_to_v4_nonfirst_translate doc (4845).
SEAMS = [
    ("state", 198, 2069),
    ("reserve", 2070, 2682),
    ("translate", 2684, 3869),
    ("icmp", 3870, 4685),
    ("checksum", 4687, 4844),
    ("frames", 4845, 5371),
]

# The visibility bill: private -> pub(super), plus the fields of the
# three embedded-quote structs (constructed/read cross-submodule).
# Struct-field entries are listed under icmp.
WIDEN = {
    "state": [
        ("const NAT64_PORT_LOW", "pub(super) const NAT64_PORT_LOW"),
        ("const NAT64_PORT_HIGH", "pub(super) const NAT64_PORT_HIGH"),
        ("fn parse_pool_v4", "pub(super) fn parse_pool_v4"),
        ("fn nat64_rule_identity", "pub(super) fn nat64_rule_identity"),
        ("fn build_deterministic_v6", "pub(super) fn build_deterministic_v6"),
        ("fn prev_prefix_is_deterministic", "pub(super) fn prev_prefix_is_deterministic"),
        ("    fn embedded_v4_is_non_global", "    pub(super) fn embedded_v4_is_non_global"),
    ],
    "reserve": [
        ("fn release_nat64_allocation_with_mode", "pub(super) fn release_nat64_allocation_with_mode"),
    ],
    "translate": [
        ("const ICMPV6_ECHO_REQUEST", "pub(super) const ICMPV6_ECHO_REQUEST"),
        ("const ICMPV6_ECHO_REPLY", "pub(super) const ICMPV6_ECHO_REPLY"),
        ("const ICMP_ECHO_REQUEST", "pub(super) const ICMP_ECHO_REQUEST"),
        ("const ICMP_ECHO_REPLY", "pub(super) const ICMP_ECHO_REPLY"),
        ("const ICMPV6_DEST_UNREACHABLE", "pub(super) const ICMPV6_DEST_UNREACHABLE"),
        ("const ICMPV6_PACKET_TOO_BIG", "pub(super) const ICMPV6_PACKET_TOO_BIG"),
        ("const ICMPV6_TIME_EXCEEDED", "pub(super) const ICMPV6_TIME_EXCEEDED"),
        ("const ICMPV6_PARAMETER_PROBLEM", "pub(super) const ICMPV6_PARAMETER_PROBLEM"),
        ("const ICMP_DEST_UNREACHABLE", "pub(super) const ICMP_DEST_UNREACHABLE"),
        ("const ICMP_TIME_EXCEEDED", "pub(super) const ICMP_TIME_EXCEEDED"),
        ("const ICMP_PARAMETER_PROBLEM", "pub(super) const ICMP_PARAMETER_PROBLEM"),
        ("const IPV6_MIN_MTU", "pub(super) const IPV6_MIN_MTU"),
        ("const NAT64_HEADER_DELTA", "pub(super) const NAT64_HEADER_DELTA"),
        ("const MAX_EMBEDDED_LEN", "pub(super) const MAX_EMBEDDED_LEN"),
        ("fn rfc1191_plateau_mtu", "pub(super) fn rfc1191_plateau_mtu"),
        ("fn next_frag_id", "pub(super) fn next_frag_id"),
        ("fn map_frag_id", "pub(super) fn map_frag_id"),
        ("fn ipv6_l4_offset_and_protocol", "pub(super) fn ipv6_l4_offset_and_protocol"),
        ("fn nat64_v6_translation_ineligible", "pub(super) fn nat64_v6_translation_ineligible"),
        ("fn ipv6_is_non_first_fragment", "pub(super) fn ipv6_is_non_first_fragment"),
        ("fn write_v6_to_v4_translate", "pub(super) fn write_v6_to_v4_translate"),
        ("fn write_v4_to_v6_translate", "pub(super) fn write_v4_to_v6_translate"),
        ("fn checked_ipv6_payload_len", "pub(super) fn checked_ipv6_payload_len"),
    ],
    "icmp": [
        ("struct EmbeddedV6ToV4 {", "pub(super) struct EmbeddedV6ToV4 {"),
        ("struct EmbeddedV6ToV4Layout", "pub(super) struct EmbeddedV6ToV4Layout"),
        ("struct EmbeddedV4ToV6 {", "pub(super) struct EmbeddedV4ToV6 {"),
        ("fn embedded_v6_to_v4_layout", "pub(super) fn embedded_v6_to_v4_layout"),
        ("fn translated_icmpv6_error_l4_len", "pub(super) fn translated_icmpv6_error_l4_len"),
        ("fn translate_icmpv6_message_to_icmpv4", "pub(super) fn translate_icmpv6_message_to_icmpv4"),
        ("fn translate_icmpv4_message_to_icmpv6", "pub(super) fn translate_icmpv4_message_to_icmpv6"),
        ("fn translate_embedded_v6_to_v4", "pub(super) fn translate_embedded_v6_to_v4"),
        ("fn translate_embedded_v4_to_v6", "pub(super) fn translate_embedded_v4_to_v6"),
        ("fn recompute_l4_checksum_after_nat64_v6_to_v4", "pub(super) fn recompute_l4_checksum_after_nat64_v6_to_v4"),
        ("fn recompute_l4_checksum_after_nat64_v4_to_v6", "pub(super) fn recompute_l4_checksum_after_nat64_v4_to_v6"),
        ("fn canonicalize_zero_checksum", "pub(super) fn canonicalize_zero_checksum"),
        ("fn map_icmpv6_error_to_icmpv4", "pub(super) fn map_icmpv6_error_to_icmpv4"),
        ("fn map_icmpv4_error_to_icmpv6", "pub(super) fn map_icmpv4_error_to_icmpv6"),
        ("fn embedded_icmpv6_type_to_icmpv4", "pub(super) fn embedded_icmpv6_type_to_icmpv4"),
        ("fn embedded_icmpv4_type_to_icmpv6", "pub(super) fn embedded_icmpv4_type_to_icmpv6"),
        ("fn finalize_icmpv4_checksum", "pub(super) fn finalize_icmpv4_checksum"),
        ("fn write_icmpv4_error_with_embedded", "pub(super) fn write_icmpv4_error_with_embedded"),
        ("fn write_icmpv6_error_with_embedded", "pub(super) fn write_icmpv6_error_with_embedded"),
        ("    mapped_embedded_src: Ipv4Addr,", "    pub(super) mapped_embedded_src: Ipv4Addr,"),
        ("    mapped_embedded_dst: Ipv4Addr,", "    pub(super) mapped_embedded_dst: Ipv4Addr,"),
        ("    mapped_embedded_dst_port: Option<u16>,", "    pub(super) mapped_embedded_dst_port: Option<u16>,"),
        ("    l4: &'a [u8],", "    pub(super) l4: &'a [u8],"),
        ("    traffic_class: u8,", "    pub(super) traffic_class: u8,"),
        ("    hop_limit: u8,", "    pub(super) hop_limit: u8,"),
        ("    ipv4_protocol: u8,", "    pub(super) ipv4_protocol: u8,"),
        ("    advertised_total: usize,", "    pub(super) advertised_total: usize,"),
        ("    fragment_word: u16,", "    pub(super) fragment_word: u16,"),
        ("    identification: u16,", "    pub(super) identification: u16,"),
        ("    l4_protocol: u8,", "    pub(super) l4_protocol: u8,"),
        ("    mapped_embedded_src: Ipv6Addr,", "    pub(super) mapped_embedded_src: Ipv6Addr,"),
        ("    prefix_bytes: [u8; 12],", "    pub(super) prefix_bytes: [u8; 12],"),
        ("    mapped_embedded_src_port: Option<u16>,", "    pub(super) mapped_embedded_src_port: Option<u16>,"),
    ],
    "checksum": [
        ("fn checksum16(data", "pub(super) fn checksum16(data"),
        ("fn checksum16_add", "pub(super) fn checksum16_add"),
        ("fn checksum16_fold", "pub(super) fn checksum16_fold"),
        ("fn checksum16_ipv4_pseudo", "pub(super) fn checksum16_ipv4_pseudo"),
        ("fn checksum16_ipv6_pseudo", "pub(super) fn checksum16_ipv6_pseudo"),
        ("fn checksum16_incremental", "pub(super) fn checksum16_incremental"),
        ("fn adjust_l4_checksum_v6_to_v4_incremental", "pub(super) fn adjust_l4_checksum_v6_to_v4_incremental"),
        ("fn adjust_l4_checksum_v4_to_v6_incremental", "pub(super) fn adjust_l4_checksum_v4_to_v6_incremental"),
    ],
    "frames": [
        ("fn write_v6_to_v4_nonfirst_translate", "pub(super) fn write_v6_to_v4_nonfirst_translate"),
        ("fn write_v4_to_v6_nonfirst_translate", "pub(super) fn write_v4_to_v6_nonfirst_translate"),
        ("fn frame_l3_offset", "pub(super) fn frame_l3_offset"),
    ],
}


# Mid-file `use` lines (pre-split 2736-2737) relocated into nat64/mod.rs's
# import block at the split commit.
MOVED_USES = [
    "use crate::ip_proto::{PROTO_ICMP, PROTO_ICMPV6, PROTO_TCP, PROTO_UDP};",
    "use std::sync::atomic::AtomicU32;",
]

# Blank lines that sat BETWEEN seams in the flat file and belong to no
# submodule body (the split drops them; each is a single empty line):
# 2069 / 3869 / 4844 (before a doc block that moved with its item),
# 2683 (after reserve, before the translate banner), 4686 (after
# icmp, before the checksum banner), and 5372 (before the Tests
# banner, consumed as the separator after the mod.rs re-exports).
GAPS = {2683, 4686, 5372}

# The blank line immediately BEFORE these seam-start lines (a doc
# block that moved with its item) belongs to no submodule body;
# re-supply it before the body. (Seam bodies are emitted at their
# start line; interior lines are skipped by the seam-range check.)
PRE_GAPS = {2070, 3870, 4845}


def submodule_body(split_sha, name):
    lines = show(split_sha, f"userspace-dp/src/nat64/{name}.rs")
    try:
        i = lines.index("use super::*;")  # header ends at the glob import
    except ValueError as exc:
        raise _VerifyError(f"{name}.rs: missing 'use super::*;' header sentinel") from exc
    if i + 1 >= len(lines) or lines[i + 1] != "":
        raise _VerifyError(f"{name}.rs: expected blank line immediately after 'use super::*;'")
    body = lines[i + 2:]  # skip the blank line after it
    while body and body[-1] == "":
        body.pop()  # trailing newline the writer added
    return body


def _verify_impl(base_ref, split_ref):
    base_sha = resolve_commit("base", base_ref)
    split_sha = resolve_commit("split", split_ref)
    base = show(base_sha, "userspace-dp/src/nat64.rs")

    # 1. Un-apply the allowed edits, so what remains must be IDENTICAL to base.
    recon = {}
    for name, a, b in SEAMS:
        body_lines = submodule_body(split_sha, name)
        for old, new in WIDEN[name]:
            hits = [i for i, l in enumerate(body_lines) if l.startswith(new)]
            if len(hits) != 1:
                raise _VerifyError(f"{name}: expected exactly one {new!r}, got {len(hits)}")
            i = hits[0]
            body_lines[i] = old + body_lines[i][len(new):]
        recon[name] = body_lines

    # 1b. Un-apply the use relocation: the two mid-file use lines
    # (pre-split 2736-2737) sat in nat64/mod.rs's import block at the split.
    # Drop them from the residual header and re-insert them in the
    # translate body immediately before the MAX_EMBEDDED_LEN doc block,
    # where they sat in the flat file.
    tr = recon["translate"]
    anchor = next(
        (
            i for i, l in enumerate(tr)
            if l.startswith("/// Maximum embedded (quoted) original-packet bytes")
        ),
        None,
    )
    if anchor is None or anchor < 2:
        raise _VerifyError("translate: missing MAX_EMBEDDED_LEN doc anchor")
    # In the flat file the order at the seam is: blank, use, use, blank,
    # doc. The translate body still carries both blanks; insert the uses
    # between them.
    if tr[anchor - 1] != "" or tr[anchor - 2] != "":
        raise _VerifyError("translate: expected two blank lines before MAX_EMBEDDED_LEN doc anchor")
    recon["translate"] = tr[:anchor - 1] + MOVED_USES + tr[anchor - 1:]

    # 2. Rebuild the original line sequence: mod.rs header (pre-split lines
    # 1-197) + seam bodies in order + the seams' framing lines the split
    # dropped (2683 blank, 2684-2686 banner is IN translate's body, 4686
    # blank) + mod.rs tail (pre-split lines 5372-end).
    mod_lines = show(split_sha, "userspace-dp/src/nat64/mod.rs")
    start = next(
        (i for i, l in enumerate(mod_lines) if l.startswith("// #16188: nat64.rs split")),
        None,
    )
    if start is None or start == 0:
        raise _VerifyError("mod.rs: missing '#16188: nat64.rs split' banner sentinel")
    end = next(
        (i for i, l in enumerate(mod_lines) if l.startswith("pub(crate) use translate::*;")),
        None,
    )
    if end is None or end < start:
        raise _VerifyError("mod.rs: missing 'pub(crate) use translate::*;' re-export sentinel")
    # Strip the inserted block: banner (preceded by its // --- separator
    # line) + mod decls + re-exports + the blank line after them. Keep
    # the header's own trailing blank (pre-split line 197). The blank at
    # pre-split line 5372 (before the Tests banner) was consumed as the
    # separator after the re-exports, so it is re-supplied in GAPS below.
    residual = mod_lines[:start - 1] + mod_lines[end + 2:]
    # residual = header (197 lines) + blank + tail. The tail's test path was
    # respelled for the new directory depth; un-apply it.
    residual = [
        '#[path = "nat64_tests.rs"]' if l == '#[path = "../nat64_tests.rs"]' else l
        for l in residual
        if l not in MOVED_USES
    ]

    out = []
    ri = 0
    taken = set()
    for n in range(1, len(base) + 1):
        hit = [s for s in SEAMS if s[1] == n]
        if hit:
            if n in PRE_GAPS:
                if n < 2 or base[n - 2] != "":
                    raise _VerifyError(
                        f"pre-gap line {n - 1} is not blank in the pre-split file"
                    )
                out.append("")
            out.extend(recon[hit[0][0]])
            taken.add(hit[0][0])
            continue
        if any(a < n <= b for _, a, b in SEAMS):
            continue
        if n in GAPS:
            if base[n - 1] != "":
                raise _VerifyError(f"gap line {n} is not blank in the pre-split file")
            out.append("")
            continue
        if ri >= len(residual):
            raise _VerifyError(f"residual exhausted at pre-split line {n}")
        out.append(residual[ri])
        ri += 1

    if len(taken) != len(SEAMS):
        missed = sorted(set(s[0] for s in SEAMS) - taken)
        raise _VerifyError(f"missed submodules: {missed}")
    if ri != len(residual):
        raise _VerifyError(f"{len(residual) - ri} residual mod.rs lines unaccounted for")

    if out == base:
        total = sum(len(v) for v in WIDEN.values())
        print(f"PASS: the split at {split_sha[:12]} reconstructs nat64.rs EXACTLY ({len(base)} lines).")
        print(f"      (base {base_sha[:12]}; this checks the split commit only, not the current tree)")
        print(f"      Allowed edits, and nothing else: {total} visibility widenings")
        for name, lst in WIDEN.items():
            for old, new in lst:
                print(f"        {name}.rs: {old.strip()}  ->  {new.strip()}")
        return 0

    print("FAIL: reconstruction differs from the pre-split file:")
    for d in list(difflib.unified_diff(base, out, "pre-split", "reconstructed", lineterm="", n=1))[:80]:
        print(d)
    return 1


def verify(base_ref, split_ref):
    try:
        return _verify_impl(base_ref, split_ref)
    except _VerifyError as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        return 1


def main(argv=None):
    base_ref, split_ref = parse_refs(sys.argv[1:] if argv is None else argv)
    return verify(base_ref, split_ref)


if __name__ == "__main__":
    sys.exit(main())
