// #19352: gRPC GetSessions, GetSessionSummary, ClearSessions, and HA peer
// fan-out must match corroborated untagged unit-0 sessions when filtered by
// explicit "<ifd>.0" as well as bare "<ifd>", without matching sibling tagged
// units ("<ifd>.<vid>"), prefix-overlapping IFDs, or breaking #16065 shared-TUN
// refused-key narrowing ("wg0.0" must still not delete "wg0.1" sessions).
//
// FAIL-ON-REVERT: restoring one-way `sessionIfaceMatches` makes all untagged
// unit-0 ".0" assertions below go RED.
package grpcapi

import (
	"context"
	"net"
	"path/filepath"
	"testing"

	"github.com/psaab/xpf/pkg/cluster"
	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/dataplane"
	pb "github.com/psaab/xpf/pkg/grpcapi/xpfv1"
)

const (
	unit0GRPCTrust19352   uint16 = 1
	unit0GRPCUntrust19352 uint16 = 2
)

func unit0GRPCServer19352(t *testing.T, dp *ifaceIdentity6960DP) *Server {
	t.Helper()
	dp.Manager = dataplane.New()
	dp.apply = &dataplane.ApplyResult{
		ZoneIDs: map[string]uint32{
			"trust":   uint32(unit0GRPCTrust19352),
			"untrust": uint32(unit0GRPCUntrust19352),
		},
	}
	store := newConfigStore(t, filepath.Join(t.TempDir(), "xpf.conf"))
	if err := store.EnterConfigure(); err != nil {
		t.Fatalf("EnterConfigure: %v", err)
	}
	if _, err := store.LoadSet(`set system host-name fw-grpc-19352
set chassis cluster cluster-id 1 node 0
set chassis cluster reth-count 2
set chassis cluster no-private-rg-election
set chassis cluster redundancy-group 1 node 0 priority 200
set chassis cluster redundancy-group 1 node 1 priority 100
set chassis cluster authentication-key test-cluster-psk-19352-abcdef0123456789
set interfaces ge-0/0/0 gigether-options redundant-parent reth1
set interfaces ge-0/0/1 unit 0 family inet address 10.0.2.1/24
set interfaces reth1 redundant-ether-options redundancy-group 1
set interfaces reth1 vlan-tagging
set interfaces reth1 unit 0 family inet address 10.0.1.1/24
set interfaces reth1 unit 50 vlan-id 50
set interfaces reth1 unit 50 family inet address 10.0.50.1/24
set interfaces reth1 unit 100 vlan-id 100
set interfaces reth1 unit 100 family inet address 10.0.100.1/24
set security zones security-zone trust interfaces reth1.0
set security zones security-zone trust interfaces reth1.50
set security zones security-zone trust interfaces reth1.100
set security zones security-zone untrust interfaces ge-0/0/1.0
set security policies default-policy deny-all`); err != nil {
		t.Fatalf("LoadSet: %v", err)
	}
	if _, err := store.Commit(); err != nil {
		t.Fatalf("Commit: %v", err)
	}
	cfg := store.ActiveConfig()
	cfg.Interfaces.Interfaces["reth10"] = &config.InterfaceConfig{
		Name:  "reth10",
		Units: map[int]*config.InterfaceUnit{0: {Number: 0}},
	}
	cfg.Interfaces.Interfaces["eth0.10"] = &config.InterfaceConfig{
		Name:  "eth0.10",
		Units: map[int]*config.InterfaceUnit{0: {Number: 0}},
	}
	cfg.Security.Zones["trust"].Interfaces = append(cfg.Security.Zones["trust"].Interfaces, "reth10.0", "eth0.10.0")

	return &Server{
		store: store,
		dp:    dp,
		ifindexByName: func(name string) (int, error) {
			switch name {
			case "ge-0-0-0":
				return 11, nil
			case "ge-0-0-0.50":
				return 15, nil
			case "ge-0-0-0.100":
				return 16, nil
			case "ge-0-0-1":
				return 12, nil
			case "reth10":
				return 21, nil
			case "eth0.10":
				return 22, nil
			}
			return 0, net.UnknownNetworkError(name)
		},
	}
}

func TestUntaggedUnitZeroGRPCGetSummaryAndClear_19352(t *testing.T) {
	kUnit0 := dataplane.SessionKey{Protocol: 6, SrcPort: hostToNetwork16(43000), DstPort: hostToNetwork16(443)}
	copy(kUnit0.SrcIP[:], net.IPv4(10, 0, 1, 10).To4())
	copy(kUnit0.DstIP[:], net.IPv4(10, 0, 2, 10).To4())

	kVlan50 := dataplane.SessionKey{Protocol: 6, SrcPort: hostToNetwork16(43050), DstPort: hostToNetwork16(443)}
	copy(kVlan50.SrcIP[:], net.IPv4(10, 0, 50, 10).To4())
	copy(kVlan50.DstIP[:], net.IPv4(10, 0, 2, 20).To4())

	kReth10 := dataplane.SessionKey{Protocol: 6, SrcPort: hostToNetwork16(43010), DstPort: hostToNetwork16(443)}
	copy(kReth10.SrcIP[:], net.IPv4(10, 0, 10, 10).To4())
	copy(kReth10.DstIP[:], net.IPv4(10, 0, 2, 30).To4())

	kDotted := dataplane.SessionKey{Protocol: 6, SrcPort: hostToNetwork16(43022), DstPort: hostToNetwork16(443)}
	copy(kDotted.SrcIP[:], net.IPv4(10, 0, 22, 10).To4())
	copy(kDotted.DstIP[:], net.IPv4(10, 0, 2, 40).To4())

	kUnit0V6 := dataplane.SessionKeyV6{Protocol: 6, SrcPort: hostToNetwork16(43000), DstPort: hostToNetwork16(443)}
	copy(kUnit0V6.SrcIP[:], net.ParseIP("2001:db8:1::10").To16())
	copy(kUnit0V6.DstIP[:], net.ParseIP("2001:db8:2::10").To16())

	kVlan100V6 := dataplane.SessionKeyV6{Protocol: 6, SrcPort: hostToNetwork16(43100), DstPort: hostToNetwork16(443)}
	copy(kVlan100V6.SrcIP[:], net.ParseIP("2001:db8:100::10").To16())
	copy(kVlan100V6.DstIP[:], net.ParseIP("2001:db8:2::20").To16())

	// Userspace forward row shape: ingress stamped, fib_ifindex=0, fib_vlan_id=0.
	dp := &ifaceIdentity6960DP{
		sessions: map[dataplane.SessionKey]dataplane.SessionValue{
			kUnit0:  {IngressZone: unit0GRPCTrust19352, EgressZone: unit0GRPCUntrust19352, IngressIfindex: 11, IngressVlanID: 0, FibIfindex: 0},
			kVlan50: {IngressZone: unit0GRPCTrust19352, EgressZone: unit0GRPCUntrust19352, IngressIfindex: 11, IngressVlanID: 50, FibIfindex: 0},
			kReth10: {IngressZone: unit0GRPCTrust19352, EgressZone: unit0GRPCUntrust19352, IngressIfindex: 21, IngressVlanID: 0, FibIfindex: 0},
			kDotted: {IngressZone: unit0GRPCTrust19352, EgressZone: unit0GRPCUntrust19352, IngressIfindex: 22, IngressVlanID: 0, FibIfindex: 0},
		},
		v6: map[dataplane.SessionKeyV6]dataplane.SessionValueV6{
			kUnit0V6:   {IngressZone: unit0GRPCTrust19352, EgressZone: unit0GRPCUntrust19352, IngressIfindex: 11, IngressVlanID: 0, FibIfindex: 0},
			kVlan100V6: {IngressZone: unit0GRPCTrust19352, EgressZone: unit0GRPCUntrust19352, IngressIfindex: 11, IngressVlanID: 100, FibIfindex: 0},
		},
	}
	s := unit0GRPCServer19352(t, dp)

	// Non-vacuous premise: untagged unit 0 renders bare "reth1" in the name table,
	// and declared dotted IFD "eth0.10" unit 0 is recorded in untaggedUnitZeroKeys.
	probe := s.buildSessionFilter(&pb.GetSessionsRequest{InterfaceFilter: "reth1.0"})
	if got := probe.egressIfaces[sessionEgressKey{Ifindex: 11, VlanID: 0}]; got != "reth1" {
		t.Fatalf("premise: {11,0} = %q, want bare reth1 (table=%v)", got, probe.egressIfaces)
	}
	if _, ok := probe.untaggedUnitZeroKeys[sessionEgressKey{Ifindex: 22, VlanID: 0}]; !ok {
		t.Fatalf("premise: {22,0} (eth0.10 unit 0) must be wired into untaggedUnitZeroKeys")
	}

	// Declared dotted IFD eth0.10 untagged unit 0: pins f.untaggedUnitZeroKeys wiring
	// fail-on-revert (without UntaggedUnitZero, "eth0.10" contains a dot and misses "eth0.10.0").
	dotResp, err := s.GetSessions(context.Background(), &pb.GetSessionsRequest{InterfaceFilter: "eth0.10.0"})
	if err != nil {
		t.Fatalf("GetSessions(eth0.10.0): %v", err)
	}
	if dotResp.Total != 1 || len(dotResp.Sessions) != 1 || dotResp.Sessions[0].SrcPort != 43022 {
		t.Fatalf("GetSessions(eth0.10.0): total=%d entries=%+v, want only eth0.10 unit-0 row (port 43022)",
			dotResp.Total, dotResp.Sessions)
	}

	// FIB egress untagged unit-0 match (FibIfindex=12 -> bare ge-0/0/1; ingress is reth1.50).
	egrFilter := s.buildSessionFilter(&pb.GetSessionsRequest{InterfaceFilter: "ge-0/0/1.0"})
	egrVal4 := dataplane.SessionValue{
		IngressZone: unit0GRPCTrust19352, EgressZone: unit0GRPCUntrust19352,
		IngressIfindex: 11, IngressVlanID: 50, FibIfindex: 12, FibVlanID: 0,
	}
	egrVal6 := dataplane.SessionValueV6{
		IngressZone: unit0GRPCTrust19352, EgressZone: unit0GRPCUntrust19352,
		IngressIfindex: 11, IngressVlanID: 50, FibIfindex: 12, FibVlanID: 0,
	}
	if !egrFilter.matchV4(kVlan50, egrVal4) || !egrFilter.matchV6(kVlan100V6, egrVal6) {
		t.Fatal("gRPC FIB egress untagged unit 0 (FibIfindex=12) must match filter ge-0/0/1.0 (v4+v6)")
	}
	egrWrongFilter := s.buildSessionFilter(&pb.GetSessionsRequest{InterfaceFilter: "ge-0/0/1.50"})
	if egrWrongFilter.matchV4(kVlan50, egrVal4) || egrWrongFilter.matchV6(kVlan100V6, egrVal6) {
		t.Fatal("gRPC FIB egress untagged unit 0 must not match sibling filter ge-0/0/1.50")
	}

	// GetSessions(InterfaceFilter: "reth1.0"): must return ONLY untagged unit-0 v4+v6 (2 total).
	resp, err := s.GetSessions(context.Background(), &pb.GetSessionsRequest{InterfaceFilter: "reth1.0"})
	if err != nil {
		t.Fatalf("GetSessions(reth1.0): %v", err)
	}
	if resp.Total != 2 || len(resp.Sessions) != 2 {
		t.Fatalf("GetSessions(reth1.0): total=%d len=%d, want 2 (v4+v6 untagged unit 0 only); entries=%+v",
			resp.Total, len(resp.Sessions), resp.Sessions)
	}
	for _, se := range resp.Sessions {
		if se.SrcPort != 43000 {
			t.Errorf("GetSessions(reth1.0) returned non-unit0 session: %+v", se)
		}
	}

	// GetSessions(InterfaceFilter: "reth1"): bare IFD matches all reth1 units (4 total, not reth10).
	bareResp, err := s.GetSessions(context.Background(), &pb.GetSessionsRequest{InterfaceFilter: "reth1"})
	if err != nil {
		t.Fatalf("GetSessions(reth1): %v", err)
	}
	if bareResp.Total != 4 {
		t.Fatalf("GetSessions(reth1): total=%d, want 4 (reth1.0 v4/v6 + reth1.50 + reth1.100, excluding reth10)", bareResp.Total)
	}

	// GetSessionSummary(InterfaceFilter: "reth1.0"): must count 2 forward sessions.
	sumResp, err := s.GetSessionSummary(context.Background(), &pb.GetSessionSummaryRequest{InterfaceFilter: "reth1.0"})
	if err != nil {
		t.Fatalf("GetSessionSummary(reth1.0): %v", err)
	}
	if sumResp.ForwardOnly != 2 || sumResp.Ipv4Sessions != 1 || sumResp.Ipv6Sessions != 1 {
		t.Fatalf("GetSessionSummary(reth1.0) = {fwd=%d v4=%d v6=%d}, want {2, 1, 1}",
			sumResp.ForwardOnly, sumResp.Ipv4Sessions, sumResp.Ipv6Sessions)
	}

	// ClearSessions(Interface: "reth1.0"): deletes ONLY untagged unit-0 v4+v6, spares .50, .100, reth10.
	clrResp, err := s.ClearSessions(context.Background(), &pb.ClearSessionsRequest{Interface: "reth1.0"})
	if err != nil {
		t.Fatalf("ClearSessions(reth1.0): %v", err)
	}
	if clrResp.Ipv4Cleared != 1 || clrResp.Ipv6Cleared != 1 {
		t.Fatalf("ClearSessions(reth1.0): cleared v4=%d v6=%d, want 1/1", clrResp.Ipv4Cleared, clrResp.Ipv6Cleared)
	}
	if len(dp.deleted) != 1 || dp.deleted[0] != kUnit0 {
		t.Fatalf("v4 deleted = %v, want [%v]", dp.deleted, kUnit0)
	}
	if len(dp.deletedV6) != 1 || dp.deletedV6[0] != kUnit0V6 {
		t.Fatalf("v6 deleted = %v, want [%v]", dp.deletedV6, kUnit0V6)
	}
}

func TestUntaggedUnitZeroGRPCPeerClearAndSharedWGGuard_19352(t *testing.T) {
	// 1. True local-to-peer HA ClearSessions fan-out: localSrv clears its own
	// untagged unit-0 session and forwards Interface="reth1.0" through
	// clearPeerSessions -> dialPeer to peerSrv, clearing peerSrv's untagged
	// unit-0 session while sparing both nodes' vlan-50 sessions.
	kLocalUnit0 := dataplane.SessionKey{Protocol: 6, SrcPort: hostToNetwork16(44100), DstPort: hostToNetwork16(443)}
	kLocalVlan50 := dataplane.SessionKey{Protocol: 6, SrcPort: hostToNetwork16(44150), DstPort: hostToNetwork16(443)}
	localDP := &ifaceIdentity6960DP{
		sessions: map[dataplane.SessionKey]dataplane.SessionValue{
			kLocalUnit0:  {IngressZone: unit0GRPCTrust19352, EgressZone: unit0GRPCUntrust19352, IngressIfindex: 11, IngressVlanID: 0},
			kLocalVlan50: {IngressZone: unit0GRPCTrust19352, EgressZone: unit0GRPCUntrust19352, IngressIfindex: 11, IngressVlanID: 50},
		},
	}
	kPeerUnit0 := dataplane.SessionKey{Protocol: 6, SrcPort: hostToNetwork16(44000), DstPort: hostToNetwork16(443)}
	kPeerVlan50 := dataplane.SessionKey{Protocol: 6, SrcPort: hostToNetwork16(44050), DstPort: hostToNetwork16(443)}
	peerDP := &ifaceIdentity6960DP{
		sessions: map[dataplane.SessionKey]dataplane.SessionValue{
			kPeerUnit0:  {IngressZone: unit0GRPCTrust19352, EgressZone: unit0GRPCUntrust19352, IngressIfindex: 11, IngressVlanID: 0},
			kPeerVlan50: {IngressZone: unit0GRPCTrust19352, EgressZone: unit0GRPCUntrust19352, IngressIfindex: 11, IngressVlanID: 50},
		},
	}
	peerSrv := unit0GRPCServer19352(t, peerDP)
	peerHost := startClearPeer19353(t, peerSrv)

	localSrv := unit0GRPCServer19352(t, localDP)
	localSrv.cluster = cluster.NewManager(0, 1)
	localSrv.fabricPeerAddrFn = func() []string { return []string{peerHost} }

	resp, err := localSrv.ClearSessions(context.Background(), &pb.ClearSessionsRequest{Interface: "reth1.0"})
	if err != nil {
		t.Fatalf("local ClearSessions(reth1.0): %v", err)
	}
	if resp.Failures != 0 {
		t.Fatalf("local ClearSessions(reth1.0) reported failures=%d summary=%q", resp.Failures, resp.FailureSummary)
	}
	if resp.Ipv4Cleared != 1 || len(localDP.deleted) != 1 || localDP.deleted[0] != kLocalUnit0 {
		t.Fatalf("local ClearSessions(reth1.0) cleared=%d deleted=%v, want 1 / [%v]",
			resp.Ipv4Cleared, localDP.deleted, kLocalUnit0)
	}
	if len(peerDP.deleted) != 1 || peerDP.deleted[0] != kPeerUnit0 {
		t.Fatalf("peer fan-out ClearSessions(reth1.0) deleted=%v, want [%v] (sparing vlan 50)",
			peerDP.deleted, kPeerUnit0)
	}

	// 2. #16065 F2 preservation: shared-TUN wg0.0/wg0.1 refused key MUST NOT match "wg0.0" or "wg0.1",
	// while bare parent "wg0" MUST still match.
	const wgPriv = "21a8e89546569ec63441fbc82a72e6a59c0528cb39896d0adf84e77c4758e6b3"
	const wgPeer = "00bedd4ed26623ab2f765d16af2dcba4f6dbe17c284a66c6494b48b823f4c654"
	store := newConfigStore(t, filepath.Join(t.TempDir(), "wg.conf"))
	if err := store.EnterConfigure(); err != nil {
		t.Fatalf("EnterConfigure: %v", err)
	}
	if _, err := store.LoadSet(`set interfaces wg0 tunnel mode wireguard
set interfaces wg0 tunnel wireguard listen-port 51820
set interfaces wg0 tunnel wireguard private-key ` + wgPriv + `
set interfaces wg0 tunnel wireguard peer ` + wgPeer + ` allowed-ips 10.100.0.0/24
set interfaces wg0 unit 0 family inet address 10.66.0.1/24
set interfaces wg0 unit 1 family inet address 10.66.1.1/24
set interfaces ge-0/0/1 unit 0 family inet address 10.0.2.10/24
set security zones security-zone trust interfaces wg0.0
set security zones security-zone trust interfaces wg0.1
set security zones security-zone untrust interfaces ge-0/0/1.0
set security policies default-policy deny-all`); err != nil {
		t.Fatalf("LoadSet: %v", err)
	}
	if _, err := store.Commit(); err != nil {
		t.Fatalf("Commit: %v", err)
	}
	wgKey := dataplane.SessionKey{Protocol: 6, SrcPort: hostToNetwork16(45000)}
	wgDP := &ifaceIdentity6960DP{
		sessions: map[dataplane.SessionKey]dataplane.SessionValue{
			wgKey: {IngressZone: unit0GRPCTrust19352, EgressZone: unit0GRPCUntrust19352, IngressIfindex: 20, IngressVlanID: 0, FibIfindex: 12},
		},
	}
	wgDP.Manager = dataplane.New()
	wgDP.apply = &dataplane.ApplyResult{ZoneIDs: map[string]uint32{
		"trust": uint32(unit0GRPCTrust19352), "untrust": uint32(unit0GRPCUntrust19352),
	}}
	wgSrv := &Server{
		store: store,
		dp:    wgDP,
		ifindexByName: func(name string) (int, error) {
			switch name {
			case "wg0":
				return 20, nil
			case "ge-0-0-1":
				return 12, nil
			}
			return 0, net.UnknownNetworkError(name)
		},
	}
	for _, unitFilter := range []string{"wg0.0", "wg0.1"} {
		wgDP.deleted = nil
		if _, err := wgSrv.ClearSessions(context.Background(), &pb.ClearSessionsRequest{Interface: unitFilter}); err != nil {
			t.Fatalf("ClearSessions(%q): %v", unitFilter, err)
		}
		if len(wgDP.deleted) != 0 {
			t.Fatalf("ClearSessions(%q) deleted shared-TUN session %v — #16065 F2 regression!", unitFilter, wgDP.deleted)
		}
	}
	if _, err := wgSrv.ClearSessions(context.Background(), &pb.ClearSessionsRequest{Interface: "wg0"}); err != nil {
		t.Fatalf("ClearSessions(wg0): %v", err)
	}
	if len(wgDP.deleted) != 1 || wgDP.deleted[0] != wgKey {
		t.Fatalf("ClearSessions(wg0) deleted=%v, want [%v] (bare parent must still reach ambiguous TUN)", wgDP.deleted, wgKey)
	}
}
