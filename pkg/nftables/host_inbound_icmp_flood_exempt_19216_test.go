package nftables

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net"
	"reflect"
	"sort"
	"testing"
	"time"

	gnft "github.com/google/nftables"
	"github.com/google/nftables/expr"
	"github.com/psaab/xpf/internal/testguard"
	"github.com/psaab/xpf/pkg/config"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"
)

// #19216: kernel host-inbound icmp-flood backstop must:
//  1. Exempt mandatory ICMPv4 error/PMTUD types {3, 11, 12} from IPv4 ICMP
//     flood metering while continuing to meter echo-request (8) and other types.
//  2. Exempt mandatory ICMPv6 error/PMTUD types {1, 2, 3, 4} and Neighbor
//     Discovery types {133, 134, 135, 136} from IPv6 ICMPv6 flood metering
//     while continuing to meter echo-request (128), redirect (137), and other types.
//  3. Separate reply-direction and original-direction dynamic meter sets
//     (xpf_his_s_* / xpf_his_a_*) so an original-direction flood cannot drain
//     the reply-direction bucket passing firewall-originated replies (e.g. HA
//     RG ip-monitoring probes).
func TestHostInboundICMPFloodExemptsNDAndPMTUDAndSplitsReplySets19216(t *testing.T) {
	baseViews := []HostInboundZoneView{
		{
			Zone:                 "wan",
			SystemServices:       []string{"ping"},
			V4Addrs:              []string{"192.0.2.10"},
			V6Addrs:              []string{"2001:db8:9216::10"},
			IngressNetdevs:       []string{"ge-0-0-0"},
			ICMPFloodThreshold:   10,
			UDPFloodThreshold:    20,
			SYNFloodThreshold:    50,
			SYNFloodSrcThreshold: 5,
		},
		{
			Zone:               "vrfzone",
			SystemServices:     []string{"ping"},
			V4Addrs:            []string{"192.0.2.20"},
			V6Addrs:            []string{"2001:db8:9216:2::20"},
			ICMPFloodThreshold: 15,
			IngressVRFScopes: []config.HostInboundVRFIngressScope{{
				Master: "vrf-red",
				Slaves: []string{"ge-0-0-1"},
			}},
		},
		{
			Zone:               "fallback",
			SystemServices:     []string{"ping"},
			V4Addrs:            []string{"192.0.2.30"},
			V6Addrs:            []string{"2001:db8:9216:3::30"},
			ICMPFloodThreshold: 12,
		},
	}

	shapes := []struct {
		name     string
		programs []JunosHostProgram
	}{
		{name: "plain"},
		{
			name: "junos-host",
			programs: []JunosHostProgram{{
				Zone:           "wan",
				IngressIfnames: []string{"ge-0-0-0"},
				RulesV6: []JunosHostDenyRule{
					{Family: "ip6", SrcAny: true, DstAny: true, Verdict: config.JunosHostDrop},
				},
			}},
		},
	}

	wantV4Exempt := []uint8{3, 11, 12}
	wantV6Exempt := []uint8{1, 2, 3, 4, 133, 134, 135, 136}

	for _, shape := range shapes {
		t.Run(shape.name, func(t *testing.T) {
			p := newBuildPlan(t, "xpf_19216_"+shape.name, hostInboundPriority)
			buildHostInboundNetlink(p, HostInboundSpec{
				Views:          baseViews,
				Programs:       shape.programs,
				DataplaneFresh: true,
			})
			if p.err != nil {
				t.Fatalf("buildHostInboundNetlink: %v", p.err)
			}

			type setUsage struct {
				replySets map[string]struct{}
				origSets  map[string]struct{}
			}
			byCounter := make(map[string]*setUsage)
			var icmpV4FloodRules, icmpV6FloodRules int

			for idx, rule := range p.rules {
				dynset := findDynset19216(rule)
				if dynset == nil {
					continue
				}
				counterName := findObjrefCounter19216(rule)
				if counterName == "" {
					t.Fatalf("rule %d with dynset %q has no counter objref", idx, dynset.SetName)
				}
				isReply := ruleHasCtStateAndReply(rule)
				u := byCounter[counterName]
				if u == nil {
					u = &setUsage{
						replySets: make(map[string]struct{}),
						origSets:  make(map[string]struct{}),
					}
					byCounter[counterName] = u
				}
				if isReply {
					u.replySets[dynset.SetName] = struct{}{}
				} else {
					u.origSets[dynset.SetName] = struct{}{}
				}

				// Verify ICMPv4 / ICMPv6 flood rules carry inverted type lookup
				// exempting the exact mandatory types.
				switch {
				case ruleMatchesL4Proto(rule, unix.IPPROTO_ICMP):
					icmpV4FloodRules++
					gotTypes, ok := findInvertedICMPTypeSet19216(p, rule, gnft.TypeICMPType)
					if !ok {
						t.Errorf("ICMPv4 flood rule %d (reply=%v, set=%s) lacks inverted icmp type exemption: %s",
							idx, isReply, dynset.SetName, canonRule(p, rule))
						continue
					}
					if !reflect.DeepEqual(gotTypes, wantV4Exempt) {
						t.Errorf("ICMPv4 flood rule %d exempt types = %v, want %v", idx, gotTypes, wantV4Exempt)
					}
				case ruleMatchesL4Proto(rule, unix.IPPROTO_ICMPV6):
					icmpV6FloodRules++
					gotTypes, ok := findInvertedICMPTypeSet19216(p, rule, gnft.TypeICMP6Type)
					if !ok {
						t.Errorf("ICMPv6 flood rule %d (reply=%v, set=%s) lacks inverted icmpv6 type exemption: %s",
							idx, isReply, dynset.SetName, canonRule(p, rule))
						continue
					}
					if !reflect.DeepEqual(gotTypes, wantV6Exempt) {
						t.Errorf("ICMPv6 flood rule %d exempt types = %v, want %v", idx, gotTypes, wantV6Exempt)
					}
				}
			}

			// 3 zones x 2 phases (reply/original) x 2 meters (source/aggregate) = 12 rules per family.
			if icmpV4FloodRules != 12 || icmpV6FloodRules != 12 {
				t.Fatalf("flood rule counts v4=%d v6=%d, want 12/12", icmpV4FloodRules, icmpV6FloodRules)
			}

			// Every counter's reply-direction and original-direction rules must
			// reference strictly disjoint dynamic meter sets.
			for counterName, u := range byCounter {
				if len(u.replySets) != 1 || len(u.origSets) != 1 {
					t.Errorf("counter %q dynamic sets reply=%v orig=%v, want 1 distinct set per direction",
						counterName, u.replySets, u.origSets)
					continue
				}
				for rs := range u.replySets {
					if _, shared := u.origSets[rs]; shared {
						t.Errorf("counter %q shares dynamic meter set %q across reply and original directions",
							counterName, rs)
					}
					if p.screenFloodSets[rs] == nil {
						t.Errorf("reply set %q missing from plan.screenFloodSets", rs)
					}
				}
				for os := range u.origSets {
					if p.screenFloodSets[os] == nil {
						t.Errorf("original set %q missing from plan.screenFloodSets", os)
					}
				}
			}
		})
	}
}

func findDynset19216(rule []expr.Any) *expr.Dynset {
	for _, e := range rule {
		if ds, ok := e.(*expr.Dynset); ok {
			return ds
		}
	}
	return nil
}

func findObjrefCounter19216(rule []expr.Any) string {
	for _, e := range rule {
		if ref, ok := e.(*expr.Objref); ok && ref.Type == nftObjTypeCounter {
			return ref.Name
		}
	}
	return ""
}

func findInvertedICMPTypeSet19216(p *nlPlan, rule []expr.Any, wantKey gnft.SetDatatype) ([]uint8, bool) {
	for i := 0; i+1 < len(rule); i++ {
		pl, ok := rule[i].(*expr.Payload)
		if !ok || pl.Base != expr.PayloadBaseTransportHeader || pl.Offset != 0 || pl.Len != 1 {
			continue
		}
		lk, ok := rule[i+1].(*expr.Lookup)
		if !ok || !lk.Invert || lk.SourceRegister != pl.DestRegister {
			continue
		}
		def := p.setDefs[lk.SetID]
		if def == nil || def.KeyType != wantKey {
			continue
		}
		els := p.sets[lk.SetID]
		vals := make([]uint8, 0, len(els))
		for _, el := range els {
			if len(el.Key) != 1 {
				return nil, false
			}
			vals = append(vals, el.Key[0])
		}
		sort.Slice(vals, func(a, b int) bool { return vals[a] < vals[b] })
		return vals, true
	}
	return nil, false
}

// TestHostInboundICMPFloodPreservesNDPMTUDAndEchoReplyInKernel19216 runs inside
// an isolated Linux network namespace with a real veth pair and the real
// netlink-installed `inet xpf_hostinbound` table. It saturates the zone-wide 8x
// ICMP and ICMPv6 aggregate flood buckets with spoofed-source echo requests and
// verifies:
//   - Excess echo requests ARE dropped (proving the aggregate meter is saturated).
//   - ICMPv4 PMTUD/dest-unreach (type 3) still reaches the mandatory accept.
//   - ICMPv6 PMTUD/packet-too-big (type 2) still reaches the mandatory accept.
//   - ICMPv6 Neighbor Discovery NS/NA (types 135/136) still reach the mandatory
//     ND accept.
//   - Firewall-originated IPv4 and IPv6 echo replies (reply-direction established,
//     e.g. HA RG ip-monitoring probes) still reach the firewall unharmed.
func TestHostInboundICMPFloodPreservesNDPMTUDAndEchoReplyInKernel19216(t *testing.T) {
	views := []HostInboundZoneView{{
		Zone:               "wan",
		SystemServices:     []string{"ping"},
		V4Addrs:            []string{"192.0.2.1"},
		V6Addrs:            []string{"2001:db8:9216::1"},
		IngressNetdevs:     []string{"xpf19216fw"},
		ICMPFloodThreshold: 1, // per-source 1/s, 8x aggregate 8/s
	}}

	for _, shape := range []struct {
		name     string
		programs []JunosHostProgram
	}{
		{name: "plain"},
		{
			name: "junos-host",
			programs: []JunosHostProgram{{
				Zone:           "wan",
				IngressIfnames: []string{"xpf19216fw"},
				RulesV4: []JunosHostDenyRule{
					{Family: "ip", SrcAny: true, DstAny: true, Verdict: config.JunosHostDrop},
				},
				RulesV6: []JunosHostDenyRule{
					{Family: "ip6", SrcAny: true, DstAny: true, Verdict: config.JunosHostDrop},
				},
			}},
		},
	} {
		t.Run(shape.name, func(t *testing.T) {
			enterPrivateNetns(t)
			parentNS, err := netns.Get()
			if err != nil {
				t.Fatalf("read parent netns: %v", err)
			}
			defer parentNS.Close()
			clientNS, err := netns.New()
			if err != nil {
				t.Fatalf("cannot create client netns: %v", err)
			}
			t.Cleanup(func() { _ = clientNS.Close() })
			if err := netns.Set(parentNS); err != nil {
				t.Fatalf("restore parent netns: %v", err)
			}

			linkAttrs := netlink.NewLinkAttrs()
			linkAttrs.Name = "xpf19216fw"
			if err := netlink.LinkAdd(&netlink.Veth{LinkAttrs: linkAttrs, PeerName: "xpf19216cl"}); err != nil {
				t.Fatalf("cannot create veth pair: %v", err)
			}
			fw, err := netlink.LinkByName("xpf19216fw")
			if err != nil {
				t.Fatalf("find firewall veth: %v", err)
			}
			client, err := netlink.LinkByName("xpf19216cl")
			if err != nil {
				t.Fatalf("find client veth: %v", err)
			}
			fwMAC := fw.Attrs().HardwareAddr
			clientMAC := client.Attrs().HardwareAddr

			if err := netlink.LinkSetNsFd(client, int(clientNS)); err != nil {
				t.Fatalf("cannot move client veth into its namespace: %v", err)
			}

			addAddrNoDAD := func(link netlink.Link, cidr string) {
				t.Helper()
				a, err := netlink.ParseAddr(cidr)
				if err != nil {
					t.Fatalf("parse addr %s: %v", cidr, err)
				}
				if a.IP.To4() == nil {
					a.Flags = unix.IFA_F_NODAD
				}
				if err := netlink.AddrAdd(link, a); err != nil {
					t.Fatalf("add addr %s: %v", cidr, err)
				}
			}

			addAddrNoDAD(fw, "192.0.2.1/24")
			addAddrNoDAD(fw, "2001:db8:9216::1/64")
			if err := netlink.LinkSetUp(fw); err != nil {
				t.Fatalf("bring up firewall veth: %v", err)
			}
			// Seed static neighbor entries for the legitimate peer so firewall-originated
			// ping probes do not stall on ARP/ND timing during the saturated-window check.
			for _, ipStr := range []string{"192.0.2.2", "2001:db8:9216::2"} {
				if err := netlink.NeighSet(&netlink.Neigh{
					LinkIndex:    fw.Attrs().Index,
					State:        netlink.NUD_PERMANENT,
					IP:           net.ParseIP(ipStr),
					HardwareAddr: clientMAC,
				}); err != nil {
					t.Fatalf("set fw neigh %s: %v", ipStr, err)
				}
			}

			var clientIfIndex int
			withFloodNetns11087(t, clientNS, func() {
				cl, err := netlink.LinkByName("xpf19216cl")
				if err != nil {
					t.Fatalf("find client veth: %v", err)
				}
				clientIfIndex = cl.Attrs().Index
				addAddrNoDAD(cl, "192.0.2.2/24")
				addAddrNoDAD(cl, "2001:db8:9216::2/64")
				if err := netlink.LinkSetUp(cl); err != nil {
					t.Fatalf("bring up client veth: %v", err)
				}
				for _, ipStr := range []string{"192.0.2.1", "2001:db8:9216::1"} {
					if err := netlink.NeighSet(&netlink.Neigh{
						LinkIndex:    cl.Attrs().Index,
						State:        netlink.NUD_PERMANENT,
						IP:           net.ParseIP(ipStr),
						HardwareAddr: fwMAC,
					}); err != nil {
						t.Fatalf("set client neigh %s: %v", ipStr, err)
					}
				}
			})

			if err := NewNetlinkInstaller().InstallHostInbound(HostInboundSpec{
				Views:          views,
				Programs:       shape.programs,
				DataplaneFresh: true,
			}); err != nil {
				t.Fatalf("install host-inbound table: %v", err)
			}

			var v4AggCounter, v6AggCounter string
			for _, r := range HostInboundScreenFloodRules(views) {
				switch r.Protocol {
				case "icmp":
					v4AggCounter = HostInboundScreenFloodCounterName(r, false)
				case "icmpv6":
					v6AggCounter = HostInboundScreenFloodCounterName(r, false)
				}
			}
			if v4AggCounter == "" || v6AggCounter == "" {
				t.Fatalf("missing aggregate flood counter names: v4=%q v6=%q", v4AggCounter, v6AggCounter)
			}

			readCounters := func() map[string]uint64 {
				t.Helper()
				objs, present, err := readNamedCountersWith(newBoundedNetlinkConn, gnft.TableFamilyINet, HostInboundTableName)
				if err != nil || !present {
					t.Fatalf("readNamedCountersWith: present=%v err=%v", present, err)
				}
				m := make(map[string]uint64, len(objs))
				for _, o := range objs {
					m[o.Name] = o.Packets
				}
				return m
			}

			sendClientFrames := func(frames [][]byte) {
				t.Helper()
				errCh := make(chan error, 1)
				go func() {
					thread, err := testguard.LockThreadNetns()
					if err != nil {
						errCh <- err
						return
					}
					defer func() { _ = thread.Release() }()
					if err := netns.Set(clientNS); err != nil {
						errCh <- err
						return
					}
					fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW, int(htons19216(unix.ETH_P_ALL)))
					if err != nil {
						errCh <- fmt.Errorf("AF_PACKET socket: %w", err)
						return
					}
					defer unix.Close(fd)
					sa := &unix.SockaddrLinklayer{Ifindex: clientIfIndex}
					for _, frame := range frames {
						if err := unix.Sendto(fd, frame, 0, sa); err != nil {
							errCh <- fmt.Errorf("sendto: %w", err)
							return
						}
					}
					errCh <- nil
				}()
				if err := <-errCh; err != nil {
					t.Fatalf("send client frames: %v", err)
				}
			}

			// --- IPv4: saturate 8x aggregate bucket with 24 distinct spoofed echo requests ---
			beforeV4 := readCounters()
			var v4Flood [][]byte
			for i := 0; i < 24; i++ {
				src := net.IPv4(192, 0, 2, byte(10+i)).To4()
				dst := net.IPv4(192, 0, 2, 1).To4()
				icmp := buildICMPv4Packet19216(8, 0, uint16(0x2000+i), 1, []byte("flood"))
				v4Flood = append(v4Flood, buildEthIPv4Frame19216(clientMAC, fwMAC, src, dst, unix.IPPROTO_ICMP, icmp))
			}
			// Immediately follow with 3 ICMPv4 PMTUD / Frag-Needed (type 3, code 4) packets
			// from distinct spoofed sources so they hit original-direction rules while saturated.
			for i := 0; i < 3; i++ {
				src := net.IPv4(192, 0, 2, byte(100+i)).To4()
				dst := net.IPv4(192, 0, 2, 1).To4()
				inner := make([]byte, 28)
				inner[0] = 0x45
				binary.BigEndian.PutUint16(inner[2:4], 28)
				inner[8] = 64
				inner[9] = unix.IPPROTO_TCP
				copy(inner[12:16], dst)
				copy(inner[16:20], src)
				icmp := buildICMPv4Packet19216(3, 4, 0, 1280, inner)
				v4Flood = append(v4Flood, buildEthIPv4Frame19216(clientMAC, fwMAC, src, dst, unix.IPPROTO_ICMP, icmp))
			}
			sendClientFrames(v4Flood)

			// Immediately send a firewall-originated IPv4 echo request to 192.0.2.2
			// (simulating an HA RG ip-monitoring probe) while the aggregate bucket is saturated.
			if err := pingOnceV419216("192.0.2.2", 0x1921, 1); err != nil {
				t.Errorf("firewall-originated IPv4 echo reply dropped while ICMP flood aggregate bucket saturated: %v", err)
			}

			afterV4 := readCounters()
			v4AggDrops := afterV4[v4AggCounter] - beforeV4[v4AggCounter]
			if v4AggDrops == 0 {
				t.Fatalf("expected IPv4 aggregate flood drops > 0 to prove bucket saturation, got 0 (counters=%v)", afterV4)
			}
			v4ErrKey := HostInboundAcceptCounterName(HostInboundAcceptICMP4Error)
			if got := afterV4[v4ErrKey] - beforeV4[v4ErrKey]; got < 3 {
				t.Errorf("ICMPv4 PMTUD/error packets starved during echo-request flood: accepted=%d, want >= 3", got)
			}

			// --- IPv6: saturate 8x aggregate bucket with 24 distinct spoofed echo requests ---
			beforeV6 := readCounters()
			fwIP6 := net.ParseIP("2001:db8:9216::1").To16()
			var v6Flood [][]byte
			for i := 0; i < 24; i++ {
				src := net.ParseIP(fmt.Sprintf("2001:db8:9216::%x", 0x10+i)).To16()
				icmp6 := buildICMPv6Packet19216(src, fwIP6, 128, 0, uint16(0x3000+i), 1, []byte("flood6"))
				v6Flood = append(v6Flood, buildEthIPv6Frame19216(clientMAC, fwMAC, src, fwIP6, 64, icmp6))
			}
			// Immediately follow with 3 ICMPv6 Packet Too Big (type 2, PMTUD) packets.
			for i := 0; i < 3; i++ {
				src := net.ParseIP(fmt.Sprintf("2001:db8:9216::%x", 0x100+i)).To16()
				inner := make([]byte, 48)
				inner[0] = 0x60
				inner[6] = unix.IPPROTO_TCP
				inner[7] = 64
				copy(inner[8:24], fwIP6)
				copy(inner[24:40], src)
				icmp6 := buildICMPv6Raw19216(src, fwIP6, 2, 0, 1280, inner)
				v6Flood = append(v6Flood, buildEthIPv6Frame19216(clientMAC, fwMAC, src, fwIP6, 64, icmp6))
			}
			// Immediately follow with 2 NS (type 135) and 2 NA (type 136) packets (hop limit 255).
			for i := 0; i < 2; i++ {
				src := net.ParseIP(fmt.Sprintf("2001:db8:9216::%x", 0x200+i)).To16()
				ns := buildICMPv6Raw19216(src, fwIP6, 135, 0, 0, fwIP6)
				v6Flood = append(v6Flood, buildEthIPv6Frame19216(clientMAC, fwMAC, src, fwIP6, 255, ns))
				na := buildICMPv6Raw19216(src, fwIP6, 136, 0, 0x60000000, fwIP6)
				v6Flood = append(v6Flood, buildEthIPv6Frame19216(clientMAC, fwMAC, src, fwIP6, 255, na))
			}
			sendClientFrames(v6Flood)

			// Immediately send a firewall-originated IPv6 echo request to 2001:db8:9216::2
			// while the IPv6 aggregate bucket is saturated.
			if err := pingOnceV619216("2001:db8:9216::2", 0x1926, 1); err != nil {
				t.Errorf("firewall-originated IPv6 echo reply dropped while ICMPv6 flood aggregate bucket saturated: %v", err)
			}

			afterV6 := readCounters()
			v6AggDrops := afterV6[v6AggCounter] - beforeV6[v6AggCounter]
			if v6AggDrops == 0 {
				t.Fatalf("expected IPv6 aggregate flood drops > 0 to prove bucket saturation, got 0 (counters=%v)", afterV6)
			}
			v6ErrKey := HostInboundAcceptCounterName(HostInboundAcceptICMP6Error)
			if got := afterV6[v6ErrKey] - beforeV6[v6ErrKey]; got < 3 {
				t.Errorf("ICMPv6 PMTUD/error packets starved during echo-request flood: accepted=%d, want >= 3", got)
			}
			v6NDKey := HostInboundAcceptCounterName(HostInboundAcceptICMP6ND)
			if got := afterV6[v6NDKey] - beforeV6[v6NDKey]; got < 4 {
				t.Errorf("ICMPv6 ND (NS/NA) packets starved during echo-request flood: accepted=%d, want >= 4", got)
			}
		})
	}
}

func htons19216(v uint16) uint16 {
	return (v<<8)&0xff00 | (v>>8)&0x00ff
}

func inetChecksum19216(b []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(b[i : i+2]))
	}
	if len(b)%2 == 1 {
		sum += uint32(b[len(b)-1]) << 8
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

func buildICMPv4Packet19216(typ, code uint8, id, seq uint16, payload []byte) []byte {
	pkt := make([]byte, 8+len(payload))
	pkt[0] = typ
	pkt[1] = code
	binary.BigEndian.PutUint16(pkt[4:6], id)
	binary.BigEndian.PutUint16(pkt[6:8], seq)
	copy(pkt[8:], payload)
	binary.BigEndian.PutUint16(pkt[2:4], inetChecksum19216(pkt))
	return pkt
}

func buildEthIPv4Frame19216(srcMAC, dstMAC net.HardwareAddr, srcIP, dstIP net.IP, proto uint8, payload []byte) []byte {
	ipLen := 20 + len(payload)
	frame := make([]byte, 14+ipLen)
	copy(frame[0:6], dstMAC)
	copy(frame[6:12], srcMAC)
	binary.BigEndian.PutUint16(frame[12:14], unix.ETH_P_IP)
	ip := frame[14:]
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:4], uint16(ipLen))
	ip[8] = 64
	ip[9] = proto
	copy(ip[12:16], srcIP.To4())
	copy(ip[16:20], dstIP.To4())
	binary.BigEndian.PutUint16(ip[10:12], inetChecksum19216(ip[:20]))
	copy(ip[20:], payload)
	return frame
}

func buildICMPv6Packet19216(srcIP, dstIP net.IP, typ, code uint8, id, seq uint16, payload []byte) []byte {
	rest := uint32(id)<<16 | uint32(seq)
	return buildICMPv6Raw19216(srcIP, dstIP, typ, code, rest, payload)
}

func buildICMPv6Raw19216(srcIP, dstIP net.IP, typ, code uint8, hdrWord uint32, body []byte) []byte {
	pkt := make([]byte, 8+len(body))
	pkt[0] = typ
	pkt[1] = code
	binary.BigEndian.PutUint32(pkt[4:8], hdrWord)
	copy(pkt[8:], body)

	pseudo := make([]byte, 40+len(pkt))
	copy(pseudo[0:16], srcIP.To16())
	copy(pseudo[16:32], dstIP.To16())
	binary.BigEndian.PutUint32(pseudo[32:36], uint32(len(pkt)))
	pseudo[39] = unix.IPPROTO_ICMPV6
	copy(pseudo[40:], pkt)
	binary.BigEndian.PutUint16(pkt[2:4], inetChecksum19216(pseudo))
	return pkt
}

func buildEthIPv6Frame19216(srcMAC, dstMAC net.HardwareAddr, srcIP, dstIP net.IP, hopLimit uint8, icmp6 []byte) []byte {
	frame := make([]byte, 14+40+len(icmp6))
	copy(frame[0:6], dstMAC)
	copy(frame[6:12], srcMAC)
	binary.BigEndian.PutUint16(frame[12:14], unix.ETH_P_IPV6)
	ip6 := frame[14:]
	ip6[0] = 0x60
	binary.BigEndian.PutUint16(ip6[4:6], uint16(len(icmp6)))
	ip6[6] = unix.IPPROTO_ICMPV6
	ip6[7] = hopLimit
	copy(ip6[8:24], srcIP.To16())
	copy(ip6[24:40], dstIP.To16())
	copy(ip6[40:], icmp6)
	return frame
}

func pingOnceV419216(dst string, id, seq uint16) error {
	conn, err := net.ListenPacket("ip4:icmp", "192.0.2.1")
	if err != nil {
		return fmt.Errorf("listen ip4:icmp: %w", err)
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(500 * time.Millisecond)); err != nil {
		return err
	}
	req := buildICMPv4Packet19216(8, 0, id, seq, []byte("probe"))
	if _, err := conn.WriteTo(req, &net.IPAddr{IP: net.ParseIP(dst)}); err != nil {
		return fmt.Errorf("write echo request: %w", err)
	}
	buf := make([]byte, 256)
	for {
		n, _, err := conn.ReadFrom(buf)
		if err != nil {
			return fmt.Errorf("read echo reply: %w", err)
		}
		if n >= 8 && buf[0] == 0 && binary.BigEndian.Uint16(buf[4:6]) == id && binary.BigEndian.Uint16(buf[6:8]) == seq {
			return nil
		}
	}
}

func pingOnceV619216(dst string, id, seq uint16) error {
	conn, err := net.ListenPacket("ip6:ipv6-icmp", "2001:db8:9216::1")
	if err != nil {
		return fmt.Errorf("listen ip6:ipv6-icmp: %w", err)
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(500 * time.Millisecond)); err != nil {
		return err
	}
	// Kernel fills ICMPv6 checksum on ip6:ipv6-icmp raw sockets.
	req := make([]byte, 14)
	req[0] = 128
	binary.BigEndian.PutUint16(req[4:6], id)
	binary.BigEndian.PutUint16(req[6:8], seq)
	copy(req[8:], "probe6")
	if _, err := conn.WriteTo(req, &net.IPAddr{IP: net.ParseIP(dst)}); err != nil {
		return fmt.Errorf("write v6 echo request: %w", err)
	}
	buf := make([]byte, 256)
	for {
		n, _, err := conn.ReadFrom(buf)
		if err != nil {
			return fmt.Errorf("read v6 echo reply: %w", err)
		}
		if n >= 8 && buf[0] == 129 && binary.BigEndian.Uint16(buf[4:6]) == id && binary.BigEndian.Uint16(buf[6:8]) == seq && bytes.Equal(buf[8:14], []byte("probe6")) {
			return nil
		}
	}
}
