#!/usr/bin/env python3
"""pktcraft.py: dependency-free Python L2/L3/L4 packet crafter, raw-socket
injector/sniffer, and wire verifier for xpf single-host synthetic E2E tests.

Uses Python standard library (`socket`, `struct`) so it works on minimal CI
images without third-party packages; also integrates with Scapy when installed.
"""
from __future__ import annotations

import argparse
import os
import socket
import struct
import sys
import time


def checksum16(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def mac_bytes(mac: str) -> bytes:
    parts = mac.split(":")
    if len(parts) != 6:
        raise ValueError(f"invalid MAC address: {mac}")
    return bytes(int(p, 16) for p in parts)


def build_eth(dst_mac: str, src_mac: str, ethertype: int, vlan: int | None = None) -> bytes:
    hdr = mac_bytes(dst_mac) + mac_bytes(src_mac)
    if vlan is not None:
        hdr += struct.pack("!HHH", 0x8100, vlan & 0x0FFF, ethertype)
    else:
        hdr += struct.pack("!H", ethertype)
    return hdr


def build_ipv4(
    src: str,
    dst: str,
    proto: int,
    payload: bytes,
    ttl: int = 64,
    ident: int = 0x1234,
    flags_frag: int = 0x4000,
    bad_checksum: bool = False,
    ihl_override: int | None = None,
) -> bytes:
    ihl = 5 if ihl_override is None else ihl_override
    ver_ihl = (4 << 4) | (ihl & 0x0F)
    tot_len = 20 + len(payload)
    hdr = struct.pack(
        "!BBHHHBBH4s4s",
        ver_ihl,
        0,
        tot_len,
        ident & 0xFFFF,
        flags_frag & 0xFFFF,
        ttl & 0xFF,
        proto & 0xFF,
        0,
        socket.inet_aton(src),
        socket.inet_aton(dst),
    )
    csum = checksum16(hdr)
    if bad_checksum:
        csum ^= 0xFFFF
    hdr = struct.pack(
        "!BBHHHBBH4s4s",
        ver_ihl,
        0,
        tot_len,
        ident & 0xFFFF,
        flags_frag & 0xFFFF,
        ttl & 0xFF,
        proto & 0xFF,
        csum,
        socket.inet_aton(src),
        socket.inet_aton(dst),
    )
    return hdr + payload


def build_udp(sport: int, dport: int, payload: bytes) -> bytes:
    return struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload


def build_tcp(
    sport: int,
    dport: int,
    flags: int = 0x02,
    seq: int = 1,
    ack: int = 0,
    payload: bytes = b"",
) -> bytes:
    return struct.pack("!HHIIBBHHH", sport, dport, seq, ack, 0x50, flags, 65535, 0, 0) + payload


def build_icmp_echo(ident: int, seq: int, payload: bytes = b"xpf-e2e") -> bytes:
    raw = struct.pack("!BBHHH", 8, 0, 0, ident & 0xFFFF, seq & 0xFFFF) + payload
    csum = checksum16(raw)
    return struct.pack("!BBHHH", 8, 0, csum, ident & 0xFFFF, seq & 0xFFFF) + payload


def build_gre_ipv4(
    outer_src: str,
    outer_dst: str,
    inner_pkt: bytes,
    key: int | None = None,
) -> bytes:
    if key is not None:
        gre = struct.pack("!HHI", 0x2000, 0x0800, key)
    else:
        gre = struct.pack("!HH", 0x0000, 0x0800)
    return build_ipv4(outer_src, outer_dst, 47, gre + inner_pkt)


def fragment_ipv4(
    src: str,
    dst: str,
    proto: int,
    l4_payload: bytes,
    mtu_payload: int = 24,
    ident: int = 0x4242,
) -> list[bytes]:
    """Split an IPv4 payload into 8-byte-aligned IPv4 fragments."""
    if mtu_payload < 8 or mtu_payload % 8 != 0:
        raise ValueError("mtu_payload must be a positive multiple of 8")
    frags: list[bytes] = []
    offset = 0
    while offset < len(l4_payload):
        chunk = l4_payload[offset : offset + mtu_payload]
        more = (offset + len(chunk)) < len(l4_payload)
        flags_frag = ((0x2000 if more else 0) | (offset // 8))
        frags.append(build_ipv4(src, dst, proto, chunk, ident=ident, flags_frag=flags_frag))
        offset += len(chunk)
    return frags


def parse_ipv4(pkt: bytes) -> dict[str, object]:
    if len(pkt) < 20:
        raise ValueError("truncated IPv4 header")
    ver_ihl, tos, tot, ident, flags_frag, ttl, proto, csum, src, dst = struct.unpack(
        "!BBHHHBBH4s4s", pkt[:20]
    )
    ver = ver_ihl >> 4
    ihl = (ver_ihl & 0x0F) * 4
    if ver != 4 or ihl < 20 or len(pkt) < ihl:
        raise ValueError(f"invalid IPv4 header ver={ver} ihl={ihl}")
    return {
        "version": ver,
        "ihl": ihl,
        "total_len": tot,
        "ident": ident,
        "df": bool(flags_frag & 0x4000),
        "mf": bool(flags_frag & 0x2000),
        "frag_offset": (flags_frag & 0x1FFF) * 8,
        "ttl": ttl,
        "proto": proto,
        "checksum": csum,
        "checksum_ok": checksum16(pkt[:ihl]) == 0,
        "src": socket.inet_ntoa(src),
        "dst": socket.inet_ntoa(dst),
        "payload": pkt[ihl:tot] if tot <= len(pkt) else pkt[ihl:],
    }


def send_raw_ipv4(pkt: bytes, dst: str) -> None:
    s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)
    try:
        s.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
        s.sendto(pkt, (dst, 0))
    finally:
        s.close()


def send_l2(iface: str, frame: bytes) -> None:
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
    try:
        s.bind((iface, 0))
        s.send(frame)
    finally:
        s.close()


def signal_ready(path: str | None) -> None:
    if path:
        with open(path, "w", encoding="utf-8") as f:
            f.write("ready\n")


def expect_icmp(expect_type: int, expect_code: int, timeout_s: float, ready_file: str | None = None) -> bool:
    s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
    s.settimeout(timeout_s)
    signal_ready(ready_file)
    deadline = time.monotonic() + timeout_s
    try:
        while time.monotonic() < deadline:
            remaining = max(0.05, deadline - time.monotonic())
            s.settimeout(remaining)
            try:
                data, _ = s.recvfrom(2048)
            except socket.timeout:
                return False
            parsed = parse_ipv4(data)
            icmp = parsed["payload"]
            if isinstance(icmp, (bytes, bytearray)) and len(icmp) >= 8:
                itype, icode = icmp[0], icmp[1]
                if itype == expect_type and icode == expect_code:
                    return True
        return False
    finally:
        s.close()


def run_selftest() -> int:
    # 1. Valid IPv4 + UDP + checksum round-trip
    udp_pkt = build_ipv4("10.10.1.2", "10.10.2.2", 17, build_udp(12345, 5201, b"hello-xpf"), ttl=64)
    p = parse_ipv4(udp_pkt)
    assert p["checksum_ok"] is True
    assert p["src"] == "10.10.1.2" and p["dst"] == "10.10.2.2"
    assert p["ttl"] == 64 and p["proto"] == 17

    # 2. Fragmentation & reassembly round-trip
    l4 = build_udp(1000, 2000, b"X" * 64)
    frags = fragment_ipv4("10.10.1.2", "10.10.2.2", 17, l4, mtu_payload=24, ident=0x7777)
    assert len(frags) == 3
    reassembled = bytearray()
    for idx, f in enumerate(frags):
        fp = parse_ipv4(f)
        assert fp["checksum_ok"] is True
        assert fp["mf"] == (idx < len(frags) - 1)
        assert fp["frag_offset"] == idx * 24
        reassembled.extend(fp["payload"])  # type: ignore[arg-type]
    assert bytes(reassembled) == l4

    # 3. Malformed packets (bad checksum, bad IHL, truncated)
    bad_csum = parse_ipv4(build_ipv4("127.0.0.1", "10.10.2.2", 17, build_udp(1, 2, b"bad"), bad_checksum=True))
    assert bad_csum["checksum_ok"] is False
    bad_ihl = build_ipv4("10.10.1.2", "10.10.2.2", 6, build_tcp(1234, 80, flags=0x02), ihl_override=2)
    try:
        parse_ipv4(bad_ihl)
        raise AssertionError("expected bad IHL to fail parse_ipv4")
    except ValueError:
        pass

    # 4. GRE encapsulation frame check
    gre_pkt = build_gre_ipv4("198.51.100.1", "198.51.100.2", udp_pkt, key=0x12345678)
    gp = parse_ipv4(gre_pkt)
    assert gp["proto"] == 47 and gp["checksum_ok"] is True
    gre_pay = gp["payload"]
    assert isinstance(gre_pay, bytes) and struct.unpack("!HHI", gre_pay[:8]) == (0x2000, 0x0800, 0x12345678)
    assert parse_ipv4(gre_pay[8:])["dst"] == "10.10.2.2"

    # 5. Ethernet + VLAN framing check
    frame = build_eth("02:00:00:00:00:02", "02:00:00:00:00:01", 0x0800, vlan=100) + udp_pkt
    assert len(frame) == 18 + len(udp_pkt)
    assert struct.unpack("!HHH", frame[12:18]) == (0x8100, 100, 0x0800)

    print("pktcraft selftest: ALL 5 PROTOCOL/MALFORMED/FRAGMENT CHECKS PASSED")
    return 0


def build_malformed_ipv4(src: str, dst: str, kind: str) -> bytes:
    if kind == "bad-csum":
        return build_ipv4(src, dst, 17, build_udp(4000, 5000, b"bad-csum"), bad_checksum=True)
    if kind == "bad-ihl":
        return build_ipv4(src, dst, 17, build_udp(4000, 5000, b"bad-ihl"), ihl_override=2)
    if kind == "martian-src":
        return build_ipv4("127.0.0.1", dst, 17, build_udp(4000, 5000, b"martian"))
    if kind == "truncated":
        return build_ipv4(src, dst, 17, build_udp(4000, 5000, b"trunc"))[:16]
    return build_ipv4(src, dst, 1, build_icmp_echo(0x1111, 1), ttl=1)


def main() -> int:
    ap = argparse.ArgumentParser(description="xpf synthetic E2E packet crafter")
    ap.add_argument("--selftest", action="store_true", help="run in-memory packet builder/parser self-test")
    sub = ap.add_subparsers(dest="cmd")

    p_send = sub.add_parser("send-malformed", help="inject malformed IPv4 packets via raw IP")
    p_send.add_argument("--src", required=True)
    p_send.add_argument("--dst", required=True)
    p_send.add_argument("--kind", choices=["bad-csum", "bad-ihl", "martian-src", "truncated", "ttl1"], required=True)

    p_send_l2 = sub.add_parser("send-malformed-l2", help="inject malformed Ethernet+IPv4 packets directly via AF_PACKET")
    p_send_l2.add_argument("--iface", required=True)
    p_send_l2.add_argument("--src-mac", required=True)
    p_send_l2.add_argument("--dst-mac", required=True)
    p_send_l2.add_argument("--src", required=True)
    p_send_l2.add_argument("--dst", required=True)
    p_send_l2.add_argument("--kind", choices=["bad-csum", "bad-ihl", "martian-src", "truncated", "ttl1"], required=True)

    p_frag = sub.add_parser("send-frags", help="send a fragmented UDP datagram")
    p_frag.add_argument("--src", required=True)
    p_frag.add_argument("--dst", required=True)
    p_frag.add_argument("--dport", type=int, default=9999)
    p_frag.add_argument("--payload", default="xpf-frag-reassembly-ok-" + "A" * 80)

    p_icmp = sub.add_parser("expect-icmp", help="wait for a specific ICMPv4 type/code")
    p_icmp.add_argument("--type", dest="itype", type=int, required=True)
    p_icmp.add_argument("--code", dest="icode", type=int, required=True)
    p_icmp.add_argument("--timeout", type=float, default=3.0)
    p_icmp.add_argument("--ready-file", default=None)

    args = ap.parse_args()
    if args.selftest:
        return run_selftest()
    if args.cmd == "send-malformed":
        pkt = build_malformed_ipv4(args.src, args.dst, args.kind)
        send_raw_ipv4(pkt, args.dst)
        return 0
    if args.cmd == "send-malformed-l2":
        pkt = build_malformed_ipv4(args.src, args.dst, args.kind)
        frame = build_eth(args.dst_mac, args.src_mac, 0x0800) + pkt
        send_l2(args.iface, frame)
        return 0
    if args.cmd == "send-frags":
        l4 = build_udp(44444, args.dport, args.payload.encode("utf-8"))
        for f in fragment_ipv4(args.src, args.dst, 17, l4, mtu_payload=24, ident=0x5151):
            send_raw_ipv4(f, args.dst)
        return 0
    if args.cmd == "expect-icmp":
        return 0 if expect_icmp(args.itype, args.icode, args.timeout, args.ready_file) else 1

    ap.print_help()
    return 2


if __name__ == "__main__":
    _ = os.getpid()
    sys.exit(main())
