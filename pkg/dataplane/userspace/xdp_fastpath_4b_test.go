package userspace

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unsafe"

	"github.com/cilium/ebpf"
	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/dataplane"
)

func TestLocalBloomBitForBitParity4B(t *testing.T) {
	t.Parallel()

	if got := unsafe.Sizeof(userspaceLocalBloomValue{}); got != 40 {
		t.Fatalf("sizeof(userspaceLocalBloomValue) = %d, want 40 (matches UserspaceLocalBloom in lib.rs)", got)
	}

	// Pin the exact SplitMix64 mixing constants against the Rust shim source so
	// Go and Rust cannot drift silently.
	rustSrc, err := os.ReadFile(filepath.Join("..", "..", "..", "userspace-xdp", "src", "local_bloom.rs"))
	if err != nil {
		t.Fatalf("read userspace-xdp/src/local_bloom.rs: %v", err)
	}
	for _, constant := range []string{
		"0x9e37_79b9_7f4a_7c15",
		"0xbf58_476d_1ce4_e5b9",
		"0x94d0_49bb_1331_11eb",
	} {
		if !strings.Contains(string(rustSrc), constant) {
			t.Fatalf("userspace-xdp/src/local_bloom.rs missing expected constant %s", constant)
		}
	}

	// Build a bloom filter containing non-palindromic IPv4 and IPv6 addresses
	// and verify every inserted address tests positive while distinct transit
	// addresses test overwhelmingly negative (and byte-order reversed IPv4 does
	// NOT alias).
	v4Locals := [][4]byte{
		{192, 0, 2, 1},
		{10, 1, 2, 3},
		{172, 16, 42, 99},
	}
	v6Locals := [][16]byte{
		{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1},
		{0xfd, 0x00, 0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0, 0, 0, 0, 0, 0, 0xde, 0xf0},
	}

	desiredV4 := make(map[userspaceLocalV4Key]struct{}, len(v4Locals))
	for _, ip := range v4Locals {
		desiredV4[userspaceLocalV4Key{Domain: 0, Addr: binary.BigEndian.Uint32(ip[:])}] = struct{}{}
	}
	desiredV6 := make(map[userspaceShimLocalV6Key]struct{}, len(v6Locals))
	for _, ip := range v6Locals {
		desiredV6[userspaceShimLocalV6Key{Domain: 0, Addr: ip}] = struct{}{}
	}

	bloom := buildUserspaceLocalBloom(desiredV4, desiredV6)
	if bloom.Populated != 1 {
		t.Fatalf("bloom.Populated = %d, want 1", bloom.Populated)
	}

	for _, ip := range v4Locals {
		var addr [16]byte
		copy(addr[:4], ip[:])
		if !localBloomMayContain(bloom.Words, localBloomAFInet, addr) {
			t.Fatalf("IPv4 local %v missed bloom filter", ip)
		}
	}
	for _, ip := range v6Locals {
		if !localBloomMayContain(bloom.Words, localBloomAFInet6, ip) {
			t.Fatalf("IPv6 local %x missed bloom filter", ip)
		}
	}

	// Verify address-family separation: the same 16-byte buffer with AF_INET6
	// vs AF_INET produces distinct hash bits.
	var v4As16 [16]byte
	copy(v4As16[:4], v4Locals[0][:])
	b1v4, b2v4 := localBloomBits(localBloomAFInet, v4As16)
	b1v6, b2v6 := localBloomBits(localBloomAFInet6, v4As16)
	if b1v4 == b1v6 && b2v4 == b2v6 {
		t.Fatalf("AF_INET and AF_INET6 produced identical bloom bits (%d, %d)", b1v4, b2v4)
	}

	// Sanity check false-positive rate across 100 transit IPv4s (< 5%).
	fps := 0
	for i := 1; i <= 100; i++ {
		var addr [16]byte
		addr[0], addr[1], addr[2], addr[3] = 203, 0, 113, byte(i)
		if localBloomMayContain(bloom.Words, localBloomAFInet, addr) {
			fps++
		}
	}
	if fps > 5 {
		t.Fatalf("bloom false positives = %d/100 for 5 local IPs, want <= 5", fps)
	}
}

func TestSnapshotNoPassToKernelAndBloomOrdering4B(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		snap *ConfigSnapshot
		want bool
	}{
		{name: "nil snapshot", snap: nil, want: false},
		{name: "empty snapshot", snap: &ConfigSnapshot{}, want: false},
		{
			name: "single zone no routing domains",
			snap: &ConfigSnapshot{
				Zones: []ZoneSnapshot{{Name: "trust", ID: 1}},
				Interfaces: []InterfaceSnapshot{
					{Name: "ge-0/0/0.0", Ifindex: 5, RoutingDomain: 0},
				},
			},
			want: false,
		},
		{
			name: "single zone plus reserved zone id",
			snap: &ConfigSnapshot{
				Zones: []ZoneSnapshot{
					{Name: "trust", ID: 1},
					{Name: "junos-host", ID: config.ZoneIDReservedMin},
				},
			},
			want: false,
		},
		{
			name: "single zone plus management VRF interface",
			snap: &ConfigSnapshot{
				Zones: []ZoneSnapshot{{Name: "trust", ID: 1}},
				Interfaces: []InterfaceSnapshot{
					{Name: "fxp0.0", LinuxName: "fxp0", Ifindex: 2, RoutingInstance: "mgmt_junos", RoutingDomain: 999},
				},
			},
			want: false,
		},
		{
			name: "multi-zone config",
			snap: &ConfigSnapshot{
				Zones: []ZoneSnapshot{
					{Name: "trust", ID: 1},
					{Name: "untrust", ID: 2},
				},
			},
			want: true,
		},
		{
			name: "single zone with active VRF routing domain",
			snap: &ConfigSnapshot{
				Zones: []ZoneSnapshot{{Name: "trust", ID: 1}},
				Interfaces: []InterfaceSnapshot{
					{Name: "ge-0/0/1.0", Ifindex: 6, RoutingInstance: "vrf-a", RoutingDomain: 100001},
				},
			},
			want: true,
		},
		{
			name: "single zone with admin-disabled VRF interface",
			snap: &ConfigSnapshot{
				Zones: []ZoneSnapshot{{Name: "trust", ID: 1}},
				Interfaces: []InterfaceSnapshot{
					{Name: "ge-0/0/1.0", Ifindex: 6, RoutingInstance: "vrf-a", RoutingDomain: 100001, AdminDisabled: true},
				},
			},
			want: false,
		},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := snapshotNoPassToKernel(tc.snap); got != tc.want {
				t.Fatalf("snapshotNoPassToKernel() = %v, want %v", got, tc.want)
			}
		})
	}

	// Verify Manager.helperCtrlFlagsLocked gates userspaceCtrlFlagNoPassToKernel
	// strictly on m.localBloomSynced so the fast-transit bypass never activates
	// before userspace_local_bloom has been populated.
	m := &Manager{
		bpfShim: dataplane.New(),
		lastSnapshot: &ConfigSnapshot{
			Zones: []ZoneSnapshot{
				{Name: "trust", ID: 1},
				{Name: "untrust", ID: 2},
			},
		},
	}
	flagsBefore, _, _ := m.helperCtrlFlagsLocked()
	if flagsBefore&userspaceCtrlFlagNoPassToKernel != 0 {
		t.Fatalf("helperCtrlFlagsLocked set NO_PASS_TO_KERNEL before localBloomSynced: flags=%#x", flagsBefore)
	}
	m.localBloomSynced = true
	flagsAfter, _, _ := m.helperCtrlFlagsLocked()
	if flagsAfter&userspaceCtrlFlagNoPassToKernel == 0 {
		t.Fatalf("helperCtrlFlagsLocked did not set NO_PASS_TO_KERNEL after localBloomSynced: flags=%#x", flagsAfter)
	}
}

func TestXDPFastTransitBypassAndFastIngressLiveBPF4B(t *testing.T) {
	srcV4 := [4]byte{198, 51, 100, 10}
	localV4 := [4]byte{192, 0, 2, 1}
	transitV4 := [4]byte{203, 0, 113, 20}

	srcV6 := [16]byte{0x20, 0x01, 0x0d, 0xb8, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10}
	localV6 := [16]byte{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01}
	transitV6 := [16]byte{0x20, 0x01, 0x0d, 0xb8, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x20}

	localBloom := buildUserspaceLocalBloom(
		map[userspaceLocalV4Key]struct{}{
			{Domain: 0, Addr: binary.BigEndian.Uint32(localV4[:])}: {},
		},
		map[userspaceShimLocalV6Key]struct{}{
			{Domain: 0, Addr: localV6}: {},
		},
	)
	// Confirm our chosen transit test destinations do not collide in the bloom.
	var tv4, tv6 [16]byte
	copy(tv4[:4], transitV4[:])
	tv6 = transitV6
	if localBloomMayContain(localBloom.Words, localBloomAFInet, tv4) {
		t.Fatalf("test fixture broken: transitV4 collided with localBloom")
	}
	if localBloomMayContain(localBloom.Words, localBloomAFInet6, tv6) {
		t.Fatalf("test fixture broken: transitV6 collided with localBloom")
	}

	seedBase := func(t *testing.T, coll *ebpf.Collection, flags uint32) uint32 {
		t.Helper()
		updateUserspaceXDPTestCtrl(t, coll, userspaceCtrlValue{
			Enabled:            1,
			MetadataVersion:    userspaceMetadataVersion,
			Workers:            1,
			QueueCount:         1,
			Flags:              flags,
			HeartbeatTimeoutMS: userspaceHeartbeatTimeoutMS,
		})
		ifindex := userspaceXDPTestRunIfindex(t)
		updateUserspaceXDPTestIngress(t, coll, ifindex)
		updateUserspaceXDPTestBinding(t, coll, userspaceXDPTestRunBindingIndex(t, 0), userspaceBindingValue{
			Slot:  0,
			Flags: userspaceBindingReady,
		})
		updateUserspaceXDPTestHeartbeat(t, coll, 0)
		return ifindex
	}

	// Poison a PASS_TO_KERNEL (action=2) row in userspace_sessions for transit
	// traffic. If the XDP shim executes USERSPACE_SESSIONS lookup, it returns
	// XDP_PASS (2). If the fast-transit bypass fires, it SKIPS USERSPACE_SESSIONS
	// and hits USERSPACE_XSK_MAP.redirect (which returns XDP_DROP + redirect_err
	// on an empty XSK map).
	poisonSessionV4 := func(t *testing.T, coll *ebpf.Collection) {
		t.Helper()
		key := fragSessionKey{
			AddrFamily: localBloomAFInet,
			Protocol:   6,
			SrcPort:    12345,
			DstPort:    443,
		}
		copy(key.SrcAddr[:4], srcV4[:])
		copy(key.DstAddr[:4], transitV4[:])
		updateUserspaceXDPTestMap(t, coll, "userspace_sessions", key, uint8(2))
	}
	poisonSessionV6 := func(t *testing.T, coll *ebpf.Collection) {
		t.Helper()
		key := fragSessionKey{
			AddrFamily: localBloomAFInet6,
			Protocol:   6,
			SrcPort:    12345,
			DstPort:    443,
			SrcAddr:    srcV6,
			DstAddr:    transitV6,
		}
		updateUserspaceXDPTestMap(t, coll, "userspace_sessions", key, uint8(2))
	}

	t.Run("IPv4 transit bypasses userspace_sessions when NO_PASS_TO_KERNEL set and TRACE off", func(t *testing.T) {
		coll := loadUserspaceXDPTestCollection(t)
		seedBase(t, coll, userspaceCtrlFlagNoPassToKernel)
		updateUserspaceXDPTestMap(t, coll, "userspace_local_bloom", uint32(0), localBloom)
		poisonSessionV4(t, coll)

		pkt := xdpDispatchIPv4TCPPacket10864(srcV4, transitV4, 12345, 443)
		action := runUserspaceXDPTestPacket(t, coll, pkt)
		if action != xdpActionDrop {
			t.Fatalf("action = %d, want XDP_DROP (%d) via XSK redirect bypass (got PASS means userspace_sessions was not bypassed)", action, xdpActionDrop)
		}
		assertUserspaceXDPDegradedPathStat(t, coll, "redirect_err")
		assertUserspaceXDPDegradedPathStatAbsent(t, coll, "pass_to_kernel")
	})

	t.Run("IPv6 transit bypasses userspace_sessions when NO_PASS_TO_KERNEL set and TRACE off", func(t *testing.T) {
		coll := loadUserspaceXDPTestCollection(t)
		seedBase(t, coll, userspaceCtrlFlagNoPassToKernel)
		updateUserspaceXDPTestMap(t, coll, "userspace_local_bloom", uint32(0), localBloom)
		poisonSessionV6(t, coll)

		pkt := xdpFastPathIPv6TCPPacket4B(srcV6, transitV6, 12345, 443)
		action := runUserspaceXDPTestPacket(t, coll, pkt)
		if action != xdpActionDrop {
			t.Fatalf("action = %d, want XDP_DROP (%d) via XSK redirect bypass", action, xdpActionDrop)
		}
		assertUserspaceXDPDegradedPathStat(t, coll, "redirect_err")
		assertUserspaceXDPDegradedPathStatAbsent(t, coll, "pass_to_kernel")
	})

	t.Run("IPv4 and IPv6 local destinations hit bloom and still pass to kernel", func(t *testing.T) {
		coll := loadUserspaceXDPTestCollection(t)
		ifindex := seedBase(t, coll, userspaceCtrlFlagNoPassToKernel)
		updateUserspaceXDPTestMap(t, coll, "userspace_local_bloom", uint32(0), localBloom)
		updateUserspaceXDPTestIngressDomain(t, coll, ifindex, 0)
		updateUserspaceXDPTestMap(t, coll, "userspace_local_v4_domain", userspaceLocalV4Key{
			Domain: 0,
			Addr:   binary.BigEndian.Uint32(localV4[:]),
		}, uint8(1))
		updateUserspaceXDPTestMap(t, coll, "userspace_local_v6_domain", userspaceShimLocalV6Key{
			Domain: 0,
			Addr:   localV6,
		}, uint8(1))

		pktV4 := xdpDispatchIPv4TCPPacket10864(srcV4, localV4, 12345, 22)
		if action := runUserspaceXDPTestPacket(t, coll, pktV4); action != xdpActionPass {
			t.Fatalf("local IPv4 action = %d, want XDP_PASS (%d)", action, xdpActionPass)
		}
		pktV6 := xdpFastPathIPv6TCPPacket4B(srcV6, localV6, 12345, 22)
		if action := runUserspaceXDPTestPacket(t, coll, pktV6); action != xdpActionPass {
			t.Fatalf("local IPv6 action = %d, want XDP_PASS (%d)", action, xdpActionPass)
		}
	})

	t.Run("TRACE flag disables fast-transit bypass and consults userspace_sessions", func(t *testing.T) {
		coll := loadUserspaceXDPTestCollection(t)
		seedBase(t, coll, userspaceCtrlFlagNoPassToKernel|userspaceCtrlFlagTrace)
		updateUserspaceXDPTestMap(t, coll, "userspace_local_bloom", uint32(0), localBloom)
		poisonSessionV4(t, coll)

		pkt := xdpDispatchIPv4TCPPacket10864(srcV4, transitV4, 12345, 443)
		if action := runUserspaceXDPTestPacket(t, coll, pkt); action != xdpActionPass {
			t.Fatalf("with TRACE on, action = %d, want XDP_PASS (%d) from userspace_sessions", action, xdpActionPass)
		}
		assertXDPBranchStat(t, coll, "session_hit_pass_kernel")
	})

	t.Run("NO_PASS_TO_KERNEL clear consults userspace_sessions", func(t *testing.T) {
		coll := loadUserspaceXDPTestCollection(t)
		seedBase(t, coll, 0)
		updateUserspaceXDPTestMap(t, coll, "userspace_local_bloom", uint32(0), localBloom)
		poisonSessionV4(t, coll)

		pkt := xdpDispatchIPv4TCPPacket10864(srcV4, transitV4, 12345, 443)
		if action := runUserspaceXDPTestPacket(t, coll, pkt); action != xdpActionPass {
			t.Fatalf("with NO_PASS_TO_KERNEL clear, action = %d, want XDP_PASS (%d) from userspace_sessions", action, xdpActionPass)
		}
	})

	t.Run("unpopulated bloom (Populated=0) fails safe and consults userspace_sessions", func(t *testing.T) {
		coll := loadUserspaceXDPTestCollection(t)
		seedBase(t, coll, userspaceCtrlFlagNoPassToKernel)
		// Deliberately leave userspace_local_bloom at zero (Populated=0).
		poisonSessionV4(t, coll)

		pkt := xdpDispatchIPv4TCPPacket10864(srcV4, transitV4, 12345, 443)
		if action := runUserspaceXDPTestPacket(t, coll, pkt); action != xdpActionPass {
			t.Fatalf("with Populated=0, action = %d, want XDP_PASS (%d) from userspace_sessions", action, xdpActionPass)
		}
	})

	t.Run("userspace_ingress_ifaces_fast O(1) array adjudicates without HashMap and falls back when zero", func(t *testing.T) {
		coll := loadUserspaceXDPTestCollection(t)
		updateUserspaceXDPTestCtrl(t, coll, userspaceCtrlValue{
			Enabled:            1,
			MetadataVersion:    userspaceMetadataVersion,
			Workers:            1,
			QueueCount:         1,
			Flags:              userspaceCtrlFlagNoPassToKernel,
			HeartbeatTimeoutMS: userspaceHeartbeatTimeoutMS,
		})
		ifindex := userspaceXDPTestRunIfindex(t)
		updateUserspaceXDPTestBinding(t, coll, userspaceXDPTestRunBindingIndex(t, 0), userspaceBindingValue{
			Slot:  0,
			Flags: userspaceBindingReady,
		})
		updateUserspaceXDPTestHeartbeat(t, coll, 0)
		updateUserspaceXDPTestMap(t, coll, "userspace_local_bloom", uint32(0), localBloom)

		pkt := xdpDispatchIPv4TCPPacket10864(srcV4, transitV4, 12345, 443)

		// 1) HashMap empty + fast array valid+adjudicated => adjudicated (XDP_DROP via redirect_err).
		updateUserspaceXDPTestMap(t, coll, "userspace_ingress_ifaces_fast", ifindex, userspaceIngressIfaceFastValid|userspaceIngressIfaceFlagAdjudicated)
		if action := runUserspaceXDPTestPacket(t, coll, pkt); action != xdpActionDrop {
			t.Fatalf("fast-array adjudicated action = %d, want XDP_DROP (%d)", action, xdpActionDrop)
		}

		// 2) Fast array valid+NOT-adjudicated overrides HashMap => XDP_PASS.
		updateUserspaceXDPTestIngress(t, coll, ifindex)
		updateUserspaceXDPTestMap(t, coll, "userspace_ingress_ifaces_fast", ifindex, userspaceIngressIfaceFastValid)
		if action := runUserspaceXDPTestPacket(t, coll, pkt); action != xdpActionPass {
			t.Fatalf("fast-array non-adjudicated action = %d, want XDP_PASS (%d)", action, xdpActionPass)
		}

		// 3) Fast array uninitialized (0x00) falls back to HashMap (adjudicated) => XDP_DROP.
		updateUserspaceXDPTestMap(t, coll, "userspace_ingress_ifaces_fast", ifindex, uint8(0))
		if action := runUserspaceXDPTestPacket(t, coll, pkt); action != xdpActionDrop {
			t.Fatalf("fast-array zero fallback action = %d, want XDP_DROP (%d)", action, xdpActionDrop)
		}
	})
}

func xdpFastPathIPv6TCPPacket4B(src, dst [16]byte, sport, dport uint16) []byte {
	pkt := make([]byte, 14+40+20)
	// Ethernet: IPv6 (0x86dd)
	pkt[12], pkt[13] = 0x86, 0xdd
	// IPv6 header
	pkt[14] = 0x60
	binary.BigEndian.PutUint16(pkt[18:20], 20) // payload len = 20 (TCP hdr)
	pkt[20] = 6                                // next header = TCP
	pkt[21] = 64                               // hop limit
	copy(pkt[22:38], src[:])
	copy(pkt[38:54], dst[:])
	// TCP header (data offset = 5 words = 20 bytes)
	binary.BigEndian.PutUint16(pkt[54:56], sport)
	binary.BigEndian.PutUint16(pkt[56:58], dport)
	pkt[66] = 0x50 // data offset = 5
	pkt[67] = 0x10 // ACK
	return pkt
}

func TestSyncLocalBloomIncompleteEnumOrderingAndLookupError4B(t *testing.T) {
	newBloomMap := func(t *testing.T) *ebpf.Map {
		t.Helper()
		bm, err := ebpf.NewMap(&ebpf.MapSpec{
			Type:       ebpf.Array,
			KeySize:    4,
			ValueSize:  uint32(unsafe.Sizeof(userspaceLocalBloomValue{})),
			MaxEntries: 1,
		})
		if err != nil {
			skipIfBPFMapUnavailable(t, "new userspace_local_bloom map", err)
		}
		t.Cleanup(func() { bm.Close() })
		return bm
	}

	t.Run("incomplete enum publishes union bloom BEFORE mutating localV4/localV6", func(t *testing.T) {
		m := New()
		// MaxEntries=1 pre-filled with oldIP so adding newIP fails with E2BIG.
		localV4Map, err := ebpf.NewMap(&ebpf.MapSpec{
			Type:       ebpf.Hash,
			KeySize:    uint32(unsafe.Sizeof(userspaceLocalV4Key{})),
			ValueSize:  1,
			MaxEntries: 1,
		})
		if err != nil {
			skipIfBPFMapUnavailable(t, "new userspace_local_v4 map", err)
		}
		t.Cleanup(func() { localV4Map.Close() })
		localV6Map, err := ebpf.NewMap(&ebpf.MapSpec{
			Type:       ebpf.Hash,
			KeySize:    uint32(unsafe.Sizeof(userspaceShimLocalV6Key{})),
			ValueSize:  1,
			MaxEntries: 4,
		})
		if err != nil {
			skipIfBPFMapUnavailable(t, "new userspace_local_v6 map", err)
		}
		t.Cleanup(func() { localV6Map.Close() })
		bloomMap := newBloomMap(t)

		injectShimMap(t, m.bpfShim, mapNameUserspaceLocalV4, localV4Map)
		injectShimMap(t, m.bpfShim, mapNameUserspaceLocalV6, localV6Map)
		injectShimMap(t, m.bpfShim, mapNameUserspaceLocalBloom, bloomMap)

		oldIP := [4]byte{192, 0, 2, 10}
		newIP := [4]byte{198, 51, 100, 20}
		oldKey := userspaceLocalV4Key{Domain: 0, Addr: binary.BigEndian.Uint32(oldIP[:])}
		newKey := userspaceLocalV4Key{Domain: 0, Addr: binary.BigEndian.Uint32(newIP[:])}

		if err := localV4Map.Update(oldKey, uint8(1), ebpf.UpdateAny); err != nil {
			t.Fatalf("seed old localV4: %v", err)
		}
		oldBloom := buildUserspaceLocalBloom(map[userspaceLocalV4Key]struct{}{oldKey: {}}, nil)
		if err := bloomMap.Update(uint32(0), oldBloom, ebpf.UpdateAny); err != nil {
			t.Fatalf("seed old bloom: %v", err)
		}

		// Incomplete enum with newKey: localV4Map.Update(newKey) MUST fail (full),
		// proving that unionBloom was written BEFORE localV4Map mutation.
		err = m.syncLocalAddressMapsWithSetsLocked(
			map[userspaceLocalV4Key]struct{}{newKey: {}},
			nil,
			false,
		)
		if err == nil {
			t.Fatal("expected E2BIG error when inserting newKey into 1-entry localV4Map")
		}

		var gotBloom userspaceLocalBloomValue
		if err := bloomMap.Lookup(uint32(0), &gotBloom); err != nil {
			t.Fatalf("lookup bloom after failed incomplete-enum update: %v", err)
		}
		if gotBloom.Populated != 1 {
			t.Fatalf("gotBloom.Populated = %d, want 1", gotBloom.Populated)
		}
		var oldAddr, newAddr [16]byte
		copy(oldAddr[:4], oldIP[:])
		copy(newAddr[:4], newIP[:])
		if !localBloomMayContain(gotBloom.Words, localBloomAFInet, oldAddr) {
			t.Fatalf("union bloom dropped oldIP bits before localV4Map mutation")
		}
		if !localBloomMayContain(gotBloom.Words, localBloomAFInet, newAddr) {
			t.Fatalf("union bloom did not publish newIP bits BEFORE localV4Map mutation on !enumComplete")
		}
	})

	t.Run("bloom lookup error is propagated and aborts before localV4/localV6 mutation", func(t *testing.T) {
		for _, enumComplete := range []bool{false, true} {
			m := New()
			localV4Map, err := ebpf.NewMap(&ebpf.MapSpec{
				Type:       ebpf.Hash,
				KeySize:    uint32(unsafe.Sizeof(userspaceLocalV4Key{})),
				ValueSize:  1,
				MaxEntries: 4,
			})
			if err != nil {
				skipIfBPFMapUnavailable(t, "new userspace_local_v4 map", err)
			}
			t.Cleanup(func() { localV4Map.Close() })
			localV6Map, err := ebpf.NewMap(&ebpf.MapSpec{
				Type:       ebpf.Hash,
				KeySize:    uint32(unsafe.Sizeof(userspaceShimLocalV6Key{})),
				ValueSize:  1,
				MaxEntries: 4,
			})
			if err != nil {
				skipIfBPFMapUnavailable(t, "new userspace_local_v6 map", err)
			}
			t.Cleanup(func() { localV6Map.Close() })
			bloomMap := newBloomMap(t)

			injectShimMap(t, m.bpfShim, mapNameUserspaceLocalV4, localV4Map)
			injectShimMap(t, m.bpfShim, mapNameUserspaceLocalV6, localV6Map)
			injectShimMap(t, m.bpfShim, mapNameUserspaceLocalBloom, bloomMap)

			// Force bloomMap.Lookup to fail.
			if err := bloomMap.Close(); err != nil {
				t.Fatalf("close bloomMap: %v", err)
			}

			key := userspaceLocalV4Key{Domain: 0, Addr: binary.BigEndian.Uint32([]byte{198, 51, 100, 99})}
			err = m.syncLocalAddressMapsWithSetsLocked(
				map[userspaceLocalV4Key]struct{}{key: {}},
				nil,
				enumComplete,
			)
			if err == nil {
				t.Fatalf("enumComplete=%v: expected bloomMap.Lookup error, got nil", enumComplete)
			}
			if !strings.Contains(err.Error(), "lookup userspace_local_bloom") {
				t.Fatalf("enumComplete=%v: err = %v, want substring %q", enumComplete, err, "lookup userspace_local_bloom")
			}
			var got uint8
			if lookupErr := localV4Map.Lookup(key, &got); lookupErr == nil {
				t.Fatalf("enumComplete=%v: localV4Map was mutated despite bloomMap.Lookup failure", enumComplete)
			}
		}
	})
}

func TestSyncIngressFastMapOrderingAndLifecycleResets4B(t *testing.T) {
	t.Run("fast map is synced before syncIngressDomainMapLocked failure", func(t *testing.T) {
		m, ifaceMap := newIngressManager(t, ebpf.Hash, 16)
		fastMap, err := ebpf.NewMap(&ebpf.MapSpec{
			Type:       ebpf.Array,
			KeySize:    4,
			ValueSize:  1,
			MaxEntries: 64,
		})
		if err != nil {
			skipIfBPFMapUnavailable(t, "new userspace_ingress_ifaces_fast map", err)
		}
		t.Cleanup(func() { fastMap.Close() })
		injectShimMap(t, m.bpfShim, mapNameUserspaceIngressIfacesFast, fastMap)

		domainMap := m.bpfShim.Map(mapNameUserspaceIngressDomains)
		if err := domainMap.Close(); err != nil {
			t.Fatalf("close domainMap to force domain sync error: %v", err)
		}

		if err := m.syncIngressIfaceMapLocked(ingressSnapshot(10)); err == nil {
			t.Fatal("expected domain map sync error, got nil")
		}
		var ifaceVal, fastVal uint8
		if err := ifaceMap.Lookup(uint32(10), &ifaceVal); err != nil {
			t.Fatalf("ifaceMap missing ifindex 10: %v", err)
		}
		if err := fastMap.Lookup(uint32(10), &fastVal); err != nil {
			t.Fatalf("fastMap lookup 10: %v", err)
		}
		wantFast := userspaceIngressIfaceFastValid | userspaceIngressIfaceFlagAdjudicated
		if fastVal != wantFast {
			t.Fatalf("fastMap[10] = %#x, want %#x (must sync BEFORE syncIngressDomainMapLocked)", fastVal, wantFast)
		}
	})

	t.Run("Close Teardown and Load reset ingressFastInitialized and localBloomSynced", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			fn   func(*Manager) error
		}{
			{name: "Close", fn: (*Manager).Close},
			{name: "Teardown", fn: (*Manager).Teardown},
			{name: "Load", fn: (*Manager).Load},
		} {
			m := &Manager{
				ingressFastInitialized: true,
				localBloomSynced:       true,
			}
			if err := tc.fn(m); err != nil {
				t.Fatalf("%s() returned unexpected error with nil bpfShim: %v", tc.name, err)
			}
			if m.ingressFastInitialized {
				t.Fatalf("%s() did not reset ingressFastInitialized", tc.name)
			}
			if m.localBloomSynced {
				t.Fatalf("%s() did not reset localBloomSynced", tc.name)
			}
		}
	})
}
