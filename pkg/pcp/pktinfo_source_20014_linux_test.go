//go:build linux

package pcp

import (
	"context"
	"math"
	"net"
	"net/netip"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestPktinfoParseAndReplyOOB20014(t *testing.T) {
	// IPv4 unicast round-trip
	v4 := pktinfo{ifindex: 7, dst: netip.MustParseAddr("192.0.2.254")}
	oob4 := v4.replyOOB(true)
	if len(oob4) == 0 {
		t.Fatal("expected non-empty IPv4 pktinfo oob")
	}
	got4 := parsePktinfo(oob4)
	if got4.dst != v4.dst || got4.ifindex != 7 {
		t.Fatalf("parsed IPv4 pktinfo = %+v, want dst=%v ifindex=7", got4, v4.dst)
	}
	// pinEgress=false zeroes ifindex while preserving reply source address
	got4NoPin := parsePktinfo(v4.replyOOB(false))
	if got4NoPin.dst != v4.dst || got4NoPin.ifindex != 0 {
		t.Fatalf("parsed IPv4 unpinned pktinfo = %+v, want dst=%v ifindex=0", got4NoPin, v4.dst)
	}

	// IPv6 unicast round-trip
	v6 := pktinfo{ifindex: 9, dst: netip.MustParseAddr("2001:db8::254")}
	oob6 := v6.replyOOB(true)
	if len(oob6) == 0 {
		t.Fatal("expected non-empty IPv6 pktinfo oob")
	}
	got6 := parsePktinfo(oob6)
	if got6.dst != v6.dst || got6.ifindex != 9 {
		t.Fatalf("parsed IPv6 pktinfo = %+v, want dst=%v ifindex=9", got6, v6.dst)
	}

	// Multicast / unspecified / broadcast must not produce source-pinned OOB.
	for _, bad := range []netip.Addr{
		netip.Addr{},
		netip.MustParseAddr("0.0.0.0"),
		netip.MustParseAddr("::"),
		netip.MustParseAddr("224.0.0.1"),
		netip.MustParseAddr("ff02::1"),
		netip.MustParseAddr("255.255.255.255"),
	} {
		if oob := (pktinfo{ifindex: 3, dst: bad}).replyOOB(true); len(oob) != 0 {
			t.Fatalf("expected nil oob for non-unicast dst %v, got %d bytes", bad, len(oob))
		}
	}

	// IPv4 directed broadcast (Addr != Spec_dst): must never use broadcast Addr;
	// prefer unicast Spec_dst when valid, and reject when Spec_dst is non-unicast.
	bcastOOB := unix.PktInfo4(&unix.Inet4Pktinfo{
		Ifindex:  5,
		Spec_dst: [4]byte{192, 0, 2, 1},
		Addr:     [4]byte{192, 0, 2, 255},
	})
	gotBcast := parsePktinfo(bcastOOB)
	if want := netip.MustParseAddr("192.0.2.1"); gotBcast.dst != want || gotBcast.ifindex != 5 {
		t.Fatalf("directed broadcast parsePktinfo = %+v, want Spec_dst=%v ifindex=5", gotBcast, want)
	}

	invalidSpecOOB := unix.PktInfo4(&unix.Inet4Pktinfo{
		Ifindex:  5,
		Spec_dst: [4]byte{0, 0, 0, 0},
		Addr:     [4]byte{192, 0, 2, 255},
	})
	gotInvalid := parsePktinfo(invalidSpecOOB)
	if gotInvalid.dst.IsValid() || len(gotInvalid.replyOOB(true)) != 0 {
		t.Fatalf("directed broadcast with invalid Spec_dst = %+v, want invalid dst / nil OOB", gotInvalid)
	}
}

func TestIsUserspaceReinjectTUNAndUnpinnedFallback20014(t *testing.T) {
	// Name matching for userspace reinject TUN devices.
	for _, wantTrue := range []string{"xpf-usp0", "xpf-usp1", "xpf-usp2"} {
		if !isUserspaceReinjectTUNName(wantTrue) {
			t.Fatalf("isUserspaceReinjectTUNName(%q) = false, want true", wantTrue)
		}
	}
	for _, wantFalse := range []string{"", "lo", "eth0", "xpf-usp3", "xpf-usp00"} {
		if isUserspaceReinjectTUNName(wantFalse) {
			t.Fatalf("isUserspaceReinjectTUNName(%q) = true, want false", wantFalse)
		}
	}

	// Bounds checks and real loopback socket ifindex check.
	if isUserspaceReinjectTUN(nil, 1) {
		t.Fatal("nil rawConn must return false")
	}
	srv, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
	if err != nil {
		t.Fatalf("ListenUDP srv: %v", err)
	}
	defer srv.Close()
	rawConn, err := srv.SyscallConn()
	if err != nil {
		t.Fatalf("SyscallConn: %v", err)
	}
	if isUserspaceReinjectTUN(rawConn, 0) || isUserspaceReinjectTUN(rawConn, -1) || isUserspaceReinjectTUN(rawConn, math.MaxInt32+1) {
		t.Fatal("out-of-range ifindex must return false")
	}
	if lo, lerr := net.InterfaceByName("lo"); lerr == nil && isUserspaceReinjectTUN(rawConn, lo.Index) {
		t.Fatalf("loopback interface lo (index %d) must not match reinject TUN", lo.Index)
	}

	// Asymmetric-routing / invalid-egress-ifindex fallback: writePCPReply with
	// pinEgress=true and an invalid ifindex fails the pinned WriteMsgUDPAddrPort
	// and retries once with replyOOB(false), preserving the 127.0.0.2 source IP.
	cli, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("ListenUDP cli: %v", err)
	}
	defer cli.Close()
	cliAddr := cli.LocalAddr().(*net.UDPAddr).AddrPort()
	ingress := pktinfo{ifindex: 999999, dst: netip.MustParseAddr("127.0.0.2")}
	if err := writePCPReply(srv, []byte("pcp-fallback"), cliAddr, ingress, true); err != nil {
		t.Fatalf("writePCPReply with invalid pinned ifindex must fall back to unpinned source: %v", err)
	}
	_ = cli.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 64)
	n, from, err := cli.ReadFromUDPAddrPort(buf)
	if err != nil {
		t.Fatalf("ReadFromUDPAddrPort: %v", err)
	}
	if string(buf[:n]) != "pcp-fallback" {
		t.Fatalf("payload = %q, want %q", string(buf[:n]), "pcp-fallback")
	}
	if wantSrc := netip.MustParseAddr("127.0.0.2"); from.Addr().Unmap() != wantSrc {
		t.Fatalf("fallback reply source = %v, want %v", from.Addr(), wantSrc)
	}
}

// TestListenerRepliesFromQueriedSecondaryAddress20014 verifies on a real Linux
// wildcard UDP socket that PCP replies to a secondary address (127.0.0.2 on lo,
// whose primary address is 127.0.0.1 — the exact kernel preferred-source
// mismatch that breaks VRRP VIP replies) originate from 127.0.0.2 rather than
// falling back to 127.0.0.1. Tested on both "udp" (dual-stack, matching
// production daemon_pcp bindings) and "udp4".
func TestListenerRepliesFromQueriedSecondaryAddress20014(t *testing.T) {
	for _, network := range []string{"udp", "udp4"} {
		t.Run(network, func(t *testing.T) {
			be := newFakeBackend()
			clientIP := netip.MustParseAddr("127.0.0.1")
			be.subs[clientIP] = Subscriber{Rule: "r1", Pool: "p1", VRF: 0}
			srv := New(DefaultConfig(), be, time.Now())

			ln, err := NewListener(srv, []ListenBinding{{
				Network: network,
				Address: ":0",
				IfID:    1,
			}})
			if err != nil {
				t.Fatalf("NewListener(%s): %v", network, err)
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			ln.Start(ctx)
			defer ln.Close()

			addrs := ln.LocalAddrs()
			if len(addrs) != 1 {
				t.Fatalf("expected 1 local addr, got %d", len(addrs))
			}
			port := int(addrs[0].Port())

			// Query the secondary loopback address 127.0.0.2 from an unconnected
			// socket bound to 127.0.0.1 so we can inspect the exact reply source IP
			// (a connected client to 127.0.0.2 would silently reject a 127.0.0.1 reply).
			cli, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
			if err != nil {
				t.Fatalf("ListenUDP client: %v", err)
			}
			defer cli.Close()

			req := EncodeRequest(&Request{
				Version:  Version,
				Opcode:   OpAnnounce,
				ClientIP: clientIP,
			})
			vip := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 2), Port: port}
			if _, err := cli.WriteToUDP(req, vip); err != nil {
				t.Fatalf("WriteToUDP(%v): %v", vip, err)
			}

			_ = cli.SetReadDeadline(time.Now().Add(2 * time.Second))
			buf := make([]byte, 256)
			n, from, err := cli.ReadFromUDPAddrPort(buf)
			if err != nil {
				t.Fatalf("ReadFromUDPAddrPort: %v", err)
			}
			resp, _, derr := DecodeResponse(buf[:n])
			if derr != nil || resp.Result != ResultSuccess {
				t.Fatalf("DecodeResponse(n=%d): resp=%+v err=%v", n, resp, derr)
			}
			wantSrc := netip.MustParseAddr("127.0.0.2")
			if from.Addr().Unmap() != wantSrc {
				t.Fatalf("reply source = %v, want %v (queried VIP/secondary address)", from.Addr(), wantSrc)
			}

			// Also verify a connected UDP client (RFC 6887 client behavior) to 127.0.0.2
			// receives the reply cleanly.
			connCli, err := net.DialUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0}, vip)
			if err != nil {
				t.Fatalf("DialUDP(%v): %v", vip, err)
			}
			defer connCli.Close()
			if _, err := connCli.Write(req); err != nil {
				t.Fatalf("connected Write: %v", err)
			}
			_ = connCli.SetReadDeadline(time.Now().Add(2 * time.Second))
			if n, err := connCli.Read(buf); err != nil {
				t.Fatalf("connected client to %v failed to receive reply: n=%d err=%v", vip, n, err)
			} else if resp, _, derr := DecodeResponse(buf[:n]); derr != nil || resp.Result != ResultSuccess {
				t.Fatalf("connected client DecodeResponse(n=%d): resp=%+v err=%v", n, resp, derr)
			}
		})
	}
}
