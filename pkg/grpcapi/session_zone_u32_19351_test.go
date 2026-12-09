// #19351: zone-scoped session show/summary/clear over gRPC must accept full
// 32-bit StableZoneID values (> 65535 since #16557) while rejecting unknown
// u32 IDs (including ones sharing low 16 bits with a real zone), guarding
// against low-16 == 0 wildcard degradation, and preventing cross-matching
// between two surviving zones that share low 16 bits.
//
// FAIL-ON-REVERT:
//   - Restoring `if req.Zone > 65535` in buildSessionFilter turns
//     TestGetSessionsAndSummaryZoneStableIDOver65535_19351 and
//     TestClearSessionsZoneStableIDOver65535LocalAndPeer_19351 RED.
//   - Blindly truncating `uint16(req.Zone)` without validating against
//     surviving zones or guarding low-16 collisions/zero turns
//     TestSessionFilterRejectsUnknownU32ZoneAndLow16CollisionNegativeControl_19351 RED.
package grpcapi

import (
	"context"
	"fmt"
	"path/filepath"
	"sync"
	"testing"

	"github.com/psaab/xpf/pkg/cluster"
	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/dataplane"
	pb "github.com/psaab/xpf/pkg/grpcapi/xpfv1"
	"github.com/psaab/xpf/pkg/logging"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// zoneSessionDP19351 is an in-memory dataplane supporting GetSessions (both
// legacy and cursor paths), GetSessionSummary, and ClearSessions with a real
// LastApplyResult carrying u32 StableZoneIDs.
type zoneSessionDP19351 struct {
	*dataplane.Manager

	mu     sync.Mutex
	result *dataplane.ApplyResult
	v4     map[dataplane.SessionKey]dataplane.SessionValue
	v6     map[dataplane.SessionKeyV6]dataplane.SessionValueV6
}

func (d *zoneSessionDP19351) IsLoaded() bool { return true }

func (d *zoneSessionDP19351) LastApplyResult() *dataplane.ApplyResult {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.result == nil {
		return nil
	}
	return d.result.Clone()
}

func (d *zoneSessionDP19351) IterateSessions(fn func(dataplane.SessionKey, dataplane.SessionValue) bool) error {
	d.mu.Lock()
	snap := make(map[dataplane.SessionKey]dataplane.SessionValue, len(d.v4))
	for k, v := range d.v4 {
		snap[k] = v
	}
	d.mu.Unlock()
	for k, v := range snap {
		if !fn(k, v) {
			break
		}
	}
	return nil
}

func (d *zoneSessionDP19351) IterateSessionsV6(fn func(dataplane.SessionKeyV6, dataplane.SessionValueV6) bool) error {
	d.mu.Lock()
	snap := make(map[dataplane.SessionKeyV6]dataplane.SessionValueV6, len(d.v6))
	for k, v := range d.v6 {
		snap[k] = v
	}
	d.mu.Unlock()
	for k, v := range snap {
		if !fn(k, v) {
			break
		}
	}
	return nil
}

func (d *zoneSessionDP19351) IterateSessionsFrom(_ *dataplane.SessionKey, fn func(dataplane.SessionKey, dataplane.SessionValue) bool) error {
	return d.IterateSessions(fn)
}

func (d *zoneSessionDP19351) IterateSessionsV6From(_ *dataplane.SessionKeyV6, fn func(dataplane.SessionKeyV6, dataplane.SessionValueV6) bool) error {
	return d.IterateSessionsV6(fn)
}

func (d *zoneSessionDP19351) DeleteSession(key dataplane.SessionKey) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	delete(d.v4, key)
	return nil
}

func (d *zoneSessionDP19351) DeleteSessionV6(key dataplane.SessionKeyV6) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	delete(d.v6, key)
	return nil
}

func (d *zoneSessionDP19351) countForward() (v4, v6 int) {
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, v := range d.v4 {
		if v.IsReverse == 0 {
			v4++
		}
	}
	for _, v := range d.v6 {
		if v.IsReverse == 0 {
			v6++
		}
	}
	return v4, v6
}

func (d *zoneSessionDP19351) hasV4(key dataplane.SessionKey) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	_, ok := d.v4[key]
	return ok
}

func (d *zoneSessionDP19351) hasV6(key dataplane.SessionKeyV6) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	_, ok := d.v6[key]
	return ok
}

func seedZoneSessionPair19351(
	dp *zoneSessionDP19351,
	octet byte,
	inZone, outZone uint16,
	inIfindex uint32, inVlan uint16,
	fibIfindex uint32, fibVlan uint16,
) (dataplane.SessionKey, dataplane.SessionKey, dataplane.SessionKeyV6, dataplane.SessionKeyV6) {
	fwd4 := dataplane.SessionKey{
		SrcIP:    [4]byte{10, 1, 0, octet},
		DstIP:    [4]byte{198, 51, 100, octet},
		SrcPort:  10000 + uint16(octet),
		DstPort:  443,
		Protocol: 6,
	}
	rev4 := dataplane.SessionKey{
		SrcIP:    fwd4.DstIP,
		DstIP:    fwd4.SrcIP,
		SrcPort:  fwd4.DstPort,
		DstPort:  fwd4.SrcPort,
		Protocol: 6,
	}
	dp.v4[fwd4] = dataplane.SessionValue{
		State:          dataplane.SessStateEstablished,
		IngressZone:    inZone,
		EgressZone:     outZone,
		IngressIfindex: inIfindex,
		IngressVlanID:  inVlan,
		FibIfindex:     fibIfindex,
		FibVlanID:      fibVlan,
		ReverseKey:     rev4,
	}
	dp.v4[rev4] = dataplane.SessionValue{
		State:       dataplane.SessStateEstablished,
		IsReverse:   1,
		IngressZone: outZone,
		EgressZone:  inZone,
		ReverseKey:  fwd4,
	}

	fwd6 := dataplane.SessionKeyV6{
		SrcIP:    [16]byte{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, octet},
		DstIP:    [16]byte{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, octet},
		SrcPort:  20000 + uint16(octet),
		DstPort:  443,
		Protocol: 6,
	}
	rev6 := dataplane.SessionKeyV6{
		SrcIP:    fwd6.DstIP,
		DstIP:    fwd6.SrcIP,
		SrcPort:  fwd6.DstPort,
		DstPort:  fwd6.SrcPort,
		Protocol: 6,
	}
	dp.v6[fwd6] = dataplane.SessionValueV6{
		State:          dataplane.SessStateEstablished,
		IngressZone:    inZone,
		EgressZone:     outZone,
		IngressIfindex: inIfindex,
		IngressVlanID:  inVlan,
		FibIfindex:     fibIfindex,
		FibVlanID:      fibVlan,
		ReverseKey:     rev6,
	}
	dp.v6[rev6] = dataplane.SessionValueV6{
		State:       dataplane.SessStateEstablished,
		IsReverse:   1,
		IngressZone: outZone,
		EgressZone:  inZone,
		ReverseKey:  fwd6,
	}
	return fwd4, rev4, fwd6, rev6
}

// findLow16CollidingZonePair19351 deterministically finds two distinct zone
// names whose full u32 StableZoneIDs are both > 65535, distinct, and share the
// exact same non-zero low 16 bits.
func findLow16CollidingZonePair19351(t *testing.T) (nameA string, idA uint32, nameB string, idB uint32) {
	t.Helper()
	seen := make(map[uint16]struct {
		name string
		id   uint32
	})
	for i := 0; i < 200000; i++ {
		name := fmt.Sprintf("z19351-%d", i)
		id := config.StableZoneID(name)
		if id <= 65535 {
			continue
		}
		low := uint16(id)
		if low == 0 {
			continue
		}
		if prev, ok := seen[low]; ok && prev.id != id {
			return prev.name, prev.id, name, id
		}
		seen[low] = struct {
			name string
			id   uint32
		}{name: name, id: id}
	}
	t.Fatal("failed to find low-16 colliding StableZoneID pair")
	return "", 0, "", 0
}

func newZoneServer19351(t *testing.T, dp *zoneSessionDP19351, zones map[string]*config.ZoneConfig, ifaces map[string]*config.InterfaceConfig, lookup func(string) (int, error)) *Server {
	t.Helper()
	store := newConfigStore(t, filepath.Join(t.TempDir(), "xpf.conf"))
	cfg := store.ActiveConfig()
	if cfg == nil {
		// Seed a minimal active config so ActiveConfig() is non-nil.
		if err := store.EnterConfigure(); err != nil {
			t.Fatalf("EnterConfigure: %v", err)
		}
		if err := store.Set([]string{"system", "host-name", "fw19351"}); err != nil {
			t.Fatalf("Set: %v", err)
		}
		if _, err := store.Commit(); err != nil {
			t.Fatalf("Commit: %v", err)
		}
		cfg = store.ActiveConfig()
	}
	cfg.Security.Zones = zones
	if ifaces != nil {
		cfg.Interfaces.Interfaces = ifaces
	}
	return &Server{
		store:         store,
		dp:            dp,
		ifindexByName: lookup,
	}
}

func TestGetSessionsAndSummaryZoneStableIDOver65535_19351(t *testing.T) {
	trustID := config.StableZoneID("trust")
	untrustID := config.StableZoneID("untrust")
	dmzID := config.StableZoneID("dmz")
	if trustID <= 65535 || untrustID <= 65535 || dmzID <= 65535 {
		t.Fatalf("test premise broken: expected real zones > 65535, got trust=%d untrust=%d dmz=%d", trustID, untrustID, dmzID)
	}

	dp := &zoneSessionDP19351{
		Manager: dataplane.New(),
		result: &dataplane.ApplyResult{
			ZoneIDs: map[string]uint32{
				"trust":   trustID,
				"untrust": untrustID,
				"dmz":     dmzID,
			},
		},
		v4: make(map[dataplane.SessionKey]dataplane.SessionValue),
		v6: make(map[dataplane.SessionKeyV6]dataplane.SessionValueV6),
	}
	seedZoneSessionPair19351(dp, 1, uint16(trustID), uint16(untrustID), 0, 0, 0, 0)
	seedZoneSessionPair19351(dp, 2, uint16(dmzID), uint16(untrustID), 0, 0, 0, 0)

	s := newZoneServer19351(t, dp, map[string]*config.ZoneConfig{
		"trust":   {Name: "trust"},
		"untrust": {Name: "untrust"},
		"dmz":     {Name: "dmz"},
	}, nil, nil)

	// Legacy GetSessions path with full u32 StableZoneID > 65535.
	resp, err := s.GetSessions(context.Background(), &pb.GetSessionsRequest{
		Zone:     trustID,
		NoEnrich: true,
	})
	if err != nil {
		t.Fatalf("GetSessions(legacy, zone=trust/%d) failed: %v", trustID, err)
	}
	if resp.Total != 2 || len(resp.Sessions) != 2 {
		t.Fatalf("GetSessions(legacy, zone=trust): total=%d len=%d, want 2/2", resp.Total, len(resp.Sessions))
	}
	for _, se := range resp.Sessions {
		if se.IngressZone != uint32(uint16(trustID)) || se.IngressZoneName != "trust" {
			t.Fatalf("GetSessions(legacy, zone=trust) returned wrong zone row: %+v", se)
		}
		if se.SrcAddr != "10.1.0.1" && se.SrcAddr != "2001:db8:0:1::1" {
			t.Fatalf("GetSessions(legacy, zone=trust) returned non-trust tuple SrcAddr=%q", se.SrcAddr)
		}
	}

	// Cursor GetSessions path with full u32 StableZoneID > 65535.
	cursorResp, err := s.GetSessions(context.Background(), &pb.GetSessionsRequest{
		Zone:     dmzID,
		PageSize: 10,
		NoEnrich: true,
	})
	if err != nil {
		t.Fatalf("GetSessions(cursor, zone=dmz/%d) failed: %v", dmzID, err)
	}
	if cursorResp.Total != 2 || len(cursorResp.Sessions) != 2 {
		t.Fatalf("GetSessions(cursor, zone=dmz): total=%d len=%d, want 2/2", cursorResp.Total, len(cursorResp.Sessions))
	}
	for _, se := range cursorResp.Sessions {
		if se.IngressZone != uint32(uint16(dmzID)) || se.IngressZoneName != "dmz" {
			t.Fatalf("GetSessions(cursor, zone=dmz) returned wrong zone row: %+v", se)
		}
		if se.SrcAddr != "10.1.0.2" && se.SrcAddr != "2001:db8:0:1::2" {
			t.Fatalf("GetSessions(cursor, zone=dmz) returned non-dmz tuple SrcAddr=%q", se.SrcAddr)
		}
	}

	// GetSessionSummary with full u32 StableZoneID > 65535.
	sumResp, err := s.GetSessionSummary(context.Background(), &pb.GetSessionSummaryRequest{
		Zone: trustID,
	})
	if err != nil {
		t.Fatalf("GetSessionSummary(zone=trust/%d) failed: %v", trustID, err)
	}
	if sumResp.ForwardOnly != 2 || sumResp.Ipv4Sessions != 1 || sumResp.Ipv6Sessions != 1 {
		t.Fatalf("GetSessionSummary(zone=trust): fwd=%d v4=%d v6=%d, want 2/1/1",
			sumResp.ForwardOnly, sumResp.Ipv4Sessions, sumResp.Ipv6Sessions)
	}

	// Wildcard zone=0 still returns all 4 forward sessions.
	allResp, err := s.GetSessions(context.Background(), &pb.GetSessionsRequest{
		Zone:     0,
		NoEnrich: true,
	})
	if err != nil {
		t.Fatalf("GetSessions(zone=0) failed: %v", err)
	}
	if allResp.Total != 4 {
		t.Fatalf("GetSessions(zone=0): total=%d, want 4", allResp.Total)
	}

	// Legacy 16-bit numeric zone ID remains backward compatible.
	seedZoneSessionPair19351(dp, 3, 77, 88, 0, 0, 0, 0)
	legacyResp, err := s.GetSessions(context.Background(), &pb.GetSessionsRequest{
		Zone:     77,
		NoEnrich: true,
	})
	if err != nil {
		t.Fatalf("GetSessions(legacy u16 zone=77) failed: %v", err)
	}
	if legacyResp.Total != 2 {
		t.Fatalf("GetSessions(legacy u16 zone=77): total=%d, want 2", legacyResp.Total)
	}
}

func TestClearSessionsZoneStableIDOver65535LocalAndPeer_19351(t *testing.T) {
	trustID := config.StableZoneID("trust")
	untrustID := config.StableZoneID("untrust")
	dmzID := config.StableZoneID("dmz")
	if trustID <= 65535 || dmzID <= 65535 {
		t.Fatalf("test premise broken: trust=%d dmz=%d", trustID, dmzID)
	}

	makeNode := func(nodeID int) (*zoneSessionDP19351, *Server, dataplane.SessionKey, dataplane.SessionKey, dataplane.SessionKey, dataplane.SessionKeyV6, dataplane.SessionKeyV6) {
		dp := &zoneSessionDP19351{
			Manager: dataplane.New(),
			result: &dataplane.ApplyResult{
				ZoneIDs: map[string]uint32{
					"trust":    trustID,
					"untrust":  untrustID,
					"dmz":      dmzID,
					"zzq17760": config.StableZoneID("zzq17760"),
					"zzq8100":  config.StableZoneID("zzq8100"),
				},
			},
			v4: make(map[dataplane.SessionKey]dataplane.SessionValue),
			v6: make(map[dataplane.SessionKeyV6]dataplane.SessionValueV6),
		}
		trustFwd4, trustRev4, trustFwd6, trustRev6 := seedZoneSessionPair19351(dp, 10+byte(nodeID), uint16(trustID), uint16(untrustID), 0, 0, 0, 0)
		dmzFwd4, _, _, _ := seedZoneSessionPair19351(dp, 20+byte(nodeID), uint16(dmzID), uint16(untrustID), 0, 0, 0, 0)
		srv := newZoneServer19351(t, dp, map[string]*config.ZoneConfig{
			"trust":    {Name: "trust"},
			"untrust":  {Name: "untrust"},
			"dmz":      {Name: "dmz"},
			"zzq17760": {Name: "zzq17760"},
			"zzq8100":  {Name: "zzq8100"},
		}, nil, nil)
		srv.cluster = cluster.NewManager(nodeID, 1)
		return dp, srv, trustFwd4, trustRev4, dmzFwd4, trustFwd6, trustRev6
	}

	peerDP, peerSrv, peerTrust4, peerTrustRev4, peerDMZ4, peerTrust6, peerTrustRev6 := makeNode(1)
	peerHost := startClearPeer19353(t, peerSrv, grpc.UnaryInterceptor(peerMarkerUnaryInterceptor(true)))

	localDP, localSrv, localTrust4, localTrustRev4, localDMZ4, localTrust6, localTrustRev6 := makeNode(0)
	localSrv.fabricPeerAddrFn = func() []string { return []string{peerHost} }

	// Unknown zone must fail cleanly without touching local or peer tables.
	if _, err := localSrv.ClearSessions(context.Background(), &pb.ClearSessionsRequest{Zone: "no-such-zone"}); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("ClearSessions(no-such-zone) = %v (code %v), want InvalidArgument", err, status.Code(err))
	}
	// Quarantined collision loser must fail cleanly.
	if _, err := localSrv.ClearSessions(context.Background(), &pb.ClearSessionsRequest{Zone: "zzq8100"}); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("ClearSessions(quarantined zzq8100) = %v (code %v), want InvalidArgument", err, status.Code(err))
	}

	// Zone-scoped clear for real zone "trust" (StableZoneID > 65535) must clear
	// BOTH local and HA peer sessions while sparing "dmz" on both nodes.
	resp, err := localSrv.ClearSessions(context.Background(), &pb.ClearSessionsRequest{Zone: "trust"})
	if err != nil {
		t.Fatalf("ClearSessions(zone=trust) failed: %v", err)
	}
	if resp.Failures != 0 {
		t.Fatalf("ClearSessions(zone=trust) Failures=%d summary=%q, want 0 (both local and peer must succeed)",
			resp.Failures, resp.FailureSummary)
	}
	if resp.Ipv4Cleared != 1 || resp.Ipv6Cleared != 1 {
		t.Fatalf("local cleared v4=%d v6=%d, want 1/1", resp.Ipv4Cleared, resp.Ipv6Cleared)
	}

	if localDP.hasV4(localTrust4) || localDP.hasV4(localTrustRev4) || localDP.hasV6(localTrust6) || localDP.hasV6(localTrustRev6) {
		t.Fatalf("local trust sessions were not fully deleted")
	}
	if !localDP.hasV4(localDMZ4) {
		t.Fatalf("local dmz session was collateral-deleted by trust clear")
	}
	if peerDP.hasV4(peerTrust4) || peerDP.hasV4(peerTrustRev4) || peerDP.hasV6(peerTrust6) || peerDP.hasV6(peerTrustRev6) {
		t.Fatalf("HA peer trust sessions were not deleted by peer-clear fan-out")
	}
	if !peerDP.hasV4(peerDMZ4) {
		t.Fatalf("HA peer dmz session was collateral-deleted by trust clear")
	}
	if lv4, lv6 := localDP.countForward(); lv4 != 1 || lv6 != 1 {
		t.Fatalf("local remaining forward sessions v4=%d v6=%d, want 1/1", lv4, lv6)
	}
	if pv4, pv6 := peerDP.countForward(); pv4 != 1 || pv6 != 1 {
		t.Fatalf("peer remaining forward sessions v4=%d v6=%d, want 1/1", pv4, pv6)
	}
}

func TestSessionFilterRejectsUnknownU32ZoneAndLow16CollisionNegativeControl_19351(t *testing.T) {
	t.Run("unknown_u32_sharing_low16_and_reserved_rejected", func(t *testing.T) {
		trustID := config.StableZoneID("trust")
		untrustID := config.StableZoneID("untrust")
		dp := &zoneSessionDP19351{
			Manager: dataplane.New(),
			result: &dataplane.ApplyResult{
				ZoneIDs: map[string]uint32{
					"trust":   trustID,
					"untrust": untrustID,
				},
			},
			v4: make(map[dataplane.SessionKey]dataplane.SessionValue),
			v6: make(map[dataplane.SessionKeyV6]dataplane.SessionValueV6),
		}
		seedZoneSessionPair19351(dp, 1, uint16(trustID), uint16(untrustID), 0, 0, 0, 0)
		s := newZoneServer19351(t, dp, map[string]*config.ZoneConfig{
			"trust":   {Name: "trust"},
			"untrust": {Name: "untrust"},
		}, nil, nil)

		// Forge an unknown u32 ID with identical low 16 bits to trustID.
		bogusLow16Alias := trustID ^ 0x0001_0000
		if bogusLow16Alias <= 65535 || bogusLow16Alias == trustID || bogusLow16Alias >= config.ZoneIDReservedMin {
			bogusLow16Alias = (uint32(0x1234) << 16) | uint32(uint16(trustID))
		}
		for _, badID := range []uint32{
			bogusLow16Alias,
			65536,
			65537,
			config.ZoneIDReservedMin,
			0xFFFFFFFF,
		} {
			if _, err := s.GetSessions(context.Background(), &pb.GetSessionsRequest{Zone: badID, NoEnrich: true}); status.Code(err) != codes.InvalidArgument {
				t.Errorf("GetSessions(bad zone=%d) = %v (code %v), want InvalidArgument", badID, err, status.Code(err))
			}
			if _, err := s.GetSessionSummary(context.Background(), &pb.GetSessionSummaryRequest{Zone: badID}); status.Code(err) != codes.InvalidArgument {
				t.Errorf("GetSessionSummary(bad zone=%d) = %v (code %v), want InvalidArgument", badID, err, status.Code(err))
			}
		}
	})

	t.Run("two_surviving_zones_sharing_low16_do_not_cross_match", func(t *testing.T) {
		nameA, idA, nameB, idB := findLow16CollidingZonePair19351(t)
		untrustID := config.StableZoneID("untrust")

		dp := &zoneSessionDP19351{
			Manager: dataplane.New(),
			result: &dataplane.ApplyResult{
				ZoneIDs: map[string]uint32{
					nameA:     idA,
					nameB:     idB,
					"untrust": untrustID,
				},
			},
			v4: make(map[dataplane.SessionKey]dataplane.SessionValue),
			v6: make(map[dataplane.SessionKeyV6]dataplane.SessionValueV6),
		}

		// Session A arrives on ge-0/0/0.0 (ifindex 10, bound to nameA).
		fwdA4, _, fwdA6, _ := seedZoneSessionPair19351(dp, 1, uint16(idA), uint16(untrustID), 10, 0, 12, 0)
		// Session B arrives on ge-0/0/1.0 (ifindex 11, bound to nameB).
		fwdB4, _, fwdB6, _ := seedZoneSessionPair19351(dp, 2, uint16(idB), uint16(untrustID), 11, 0, 12, 0)
		// Session C has no interface identity (e.g. peer-synced) — must fail closed on both.
		fwdAmb4, _, _, _ := seedZoneSessionPair19351(dp, 3, uint16(idA), uint16(untrustID), 0, 0, 0, 0)
		// Trunk edge case: untagged unit 0 on ge-0/0/3 (bound to nameA) vs VLAN 20 on ge-0/0/3.20 (bound to nameB).
		fwdTrunkA4, _, _, _ := seedZoneSessionPair19351(dp, 4, uint16(idA), uint16(untrustID), 13, 0, 12, 0)
		fwdTrunkB4, _, _, _ := seedZoneSessionPair19351(dp, 5, uint16(idB), uint16(untrustID), 13, 20, 12, 0)
		// Egress-only corroboration: untrust -> nameA (FibIfindex=10 bound to nameA) vs untrust -> nameB (FibIfindex=11 bound to nameB).
		fwdEgressA4, _, _, _ := seedZoneSessionPair19351(dp, 6, uint16(untrustID), uint16(idA), 12, 0, 10, 0)
		fwdEgressB4, _, _, _ := seedZoneSessionPair19351(dp, 7, uint16(untrustID), uint16(idB), 12, 0, 11, 0)
		// Parent-vs-unit overlap: nameA binds bare parent "ge-0/0/5" while colliding nameB binds "ge-0/0/5.20";
		// both overlapping claims must be excluded so neither cross-matches or cross-deletes the other's rows.
		fwdOverlap4, _, _, _ := seedZoneSessionPair19351(dp, 8, uint16(idB), uint16(untrustID), 15, 20, 12, 0)

		ifaces := map[string]*config.InterfaceConfig{
			"ge-0/0/0": {Name: "ge-0/0/0", Units: map[int]*config.InterfaceUnit{0: {Number: 0}}},
			"ge-0/0/1": {Name: "ge-0/0/1", Units: map[int]*config.InterfaceUnit{0: {Number: 0}}},
			"ge-0/0/2": {Name: "ge-0/0/2", Units: map[int]*config.InterfaceUnit{0: {Number: 0}}},
			"ge-0/0/3": {Name: "ge-0/0/3", Units: map[int]*config.InterfaceUnit{
				0:  {Number: 0},
				20: {Number: 20, VlanID: 20},
			}},
			"ge-0/0/5": {Name: "ge-0/0/5", Units: map[int]*config.InterfaceUnit{
				20: {Number: 20, VlanID: 20},
			}},
		}
		lookup := func(name string) (int, error) {
			switch name {
			case "ge-0-0-0", "ge-0/0/0":
				return 10, nil
			case "ge-0-0-1", "ge-0/0/1":
				return 11, nil
			case "ge-0-0-2", "ge-0/0/2":
				return 12, nil
			case "ge-0-0-3", "ge-0/0/3":
				return 13, nil
			case "ge-0-0-3.20", "ge-0/0/3.20":
				return 14, nil
			case "ge-0-0-5", "ge-0/0/5":
				return 15, nil
			case "ge-0-0-5.20", "ge-0/0/5.20":
				return 16, nil
			default:
				return 0, fmt.Errorf("unknown iface %s", name)
			}
		}
		s := newZoneServer19351(t, dp, map[string]*config.ZoneConfig{
			nameA:     {Name: nameA, Interfaces: []string{"ge-0/0/0.0", "ge-0/0/3.0", "ge-0/0/5"}},
			nameB:     {Name: nameB, Interfaces: []string{"ge-0/0/1.0", "ge-0/0/3.20", "ge-0/0/5.20"}},
			"untrust": {Name: "untrust", Interfaces: []string{"ge-0/0/2.0"}},
		}, ifaces, lookup)

		// Show zone nameA: must return ONLY nameA's sessions (fwdA4/6, fwdTrunkA4/6, fwdEgressA4/6 = 6),
		// never nameB, fwdTrunkB, fwdEgressB, fwdOverlap, or ambiguous.
		respA, err := s.GetSessions(context.Background(), &pb.GetSessionsRequest{Zone: idA, NoEnrich: true})
		if err != nil {
			t.Fatalf("GetSessions(zone=%s/%d): %v", nameA, idA, err)
		}
		if respA.Total != 6 {
			t.Fatalf("GetSessions(zone=%s): total=%d, want 6 (no cross-match with %s, overlap, or unattributable row)", nameA, respA.Total, nameB)
		}

		// Show zone nameB: must return ONLY nameB's sessions (fwdB4/6, fwdTrunkB4/6, fwdEgressB4/6 = 6),
		// never nameA, trunk unit 0, egressA, fwdOverlap, or ambiguous.
		respB, err := s.GetSessions(context.Background(), &pb.GetSessionsRequest{Zone: idB, NoEnrich: true})
		if err != nil {
			t.Fatalf("GetSessions(zone=%s/%d): %v", nameB, idB, err)
		}
		if respB.Total != 6 {
			t.Fatalf("GetSessions(zone=%s): total=%d, want 6 (no cross-match with %s, untagged unit 0, or overlap)", nameB, respB.Total, nameA)
		}

		// Raw ambiguous 16-bit ID must fail closed (0 matches).
		respRaw16, err := s.GetSessions(context.Background(), &pb.GetSessionsRequest{Zone: uint32(uint16(idA)), NoEnrich: true})
		if err != nil {
			t.Fatalf("GetSessions(raw16=%d): %v", uint16(idA), err)
		}
		if respRaw16.Total != 0 {
			t.Fatalf("GetSessions(ambiguous raw16=%d): total=%d, want 0 (fail closed)", uint16(idA), respRaw16.Total)
		}

		// Clear zone nameA: must clear ONLY nameA's 3 v4 + 3 v6 sessions, sparing nameB, overlap, and unattributable rows.
		clrResp, err := s.ClearSessions(context.Background(), &pb.ClearSessionsRequest{Zone: nameA})
		if err != nil {
			t.Fatalf("ClearSessions(zone=%s): %v", nameA, err)
		}
		if clrResp.Ipv4Cleared != 3 || clrResp.Ipv6Cleared != 3 {
			t.Fatalf("ClearSessions(zone=%s): cleared v4=%d v6=%d, want 3/3", nameA, clrResp.Ipv4Cleared, clrResp.Ipv6Cleared)
		}
		if dp.hasV4(fwdA4) || dp.hasV6(fwdA6) || dp.hasV4(fwdTrunkA4) || dp.hasV4(fwdEgressA4) {
			t.Fatalf("nameA sessions were not deleted")
		}
		if !dp.hasV4(fwdB4) || !dp.hasV6(fwdB6) || !dp.hasV4(fwdTrunkB4) || !dp.hasV4(fwdEgressB4) {
			t.Fatalf("nameB sessions were cross-deleted by clearing %s", nameA)
		}
		if !dp.hasV4(fwdOverlap4) {
			t.Fatalf("parent-vs-unit overlapping session was cross-deleted by clearing %s", nameA)
		}
		if !dp.hasV4(fwdAmb4) {
			t.Fatalf("unattributable colliding session was deleted instead of failing closed")
		}
	})

	t.Run("low16_zero_zone_never_degrades_to_wildcard", func(t *testing.T) {
		const zeroLow16ID uint32 = 0x0002_0000 // > 65535 and uint16 == 0
		trustID := config.StableZoneID("trust")
		untrustID := config.StableZoneID("untrust")

		dp := &zoneSessionDP19351{
			Manager: dataplane.New(),
			result: &dataplane.ApplyResult{
				ZoneIDs: map[string]uint32{
					"zero16":  zeroLow16ID,
					"trust":   trustID,
					"untrust": untrustID,
				},
			},
			v4: make(map[dataplane.SessionKey]dataplane.SessionValue),
			v6: make(map[dataplane.SessionKeyV6]dataplane.SessionValueV6),
		}
		// Unassigned-zone row (IngressZone=0, EgressZone=0, no ifindex).
		unassigned4, _, _, _ := seedZoneSessionPair19351(dp, 1, 0, 0, 0, 0, 0, 0)
		// Trust row (unrelated zone).
		trust4, _, _, _ := seedZoneSessionPair19351(dp, 2, uint16(trustID), uint16(untrustID), 10, 0, 12, 0)
		// Corroborated zero16 row (wire zone 0 + ifindex 14 bound to zero16).
		zero4, _, zero6, _ := seedZoneSessionPair19351(dp, 3, 0, uint16(untrustID), 14, 0, 12, 0)

		ifaces := map[string]*config.InterfaceConfig{
			"ge-0/0/4": {Name: "ge-0/0/4", Units: map[int]*config.InterfaceUnit{0: {Number: 0}}},
		}
		lookup := func(name string) (int, error) {
			if name == "ge-0-0-4" || name == "ge-0/0/4" {
				return 14, nil
			}
			return 0, fmt.Errorf("unknown iface %s", name)
		}
		s := newZoneServer19351(t, dp, map[string]*config.ZoneConfig{
			"zero16":  {Name: "zero16", Interfaces: []string{"ge-0/0/4.0"}},
			"trust":   {Name: "trust"},
			"untrust": {Name: "untrust"},
		}, ifaces, lookup)

		resp, err := s.GetSessions(context.Background(), &pb.GetSessionsRequest{Zone: zeroLow16ID, NoEnrich: true})
		if err != nil {
			t.Fatalf("GetSessions(zero16): %v", err)
		}
		if resp.Total != 2 {
			t.Fatalf("GetSessions(zero16): total=%d, want 2 (must not degrade to wildcard or match unassigned row)", resp.Total)
		}

		clrResp, err := s.ClearSessions(context.Background(), &pb.ClearSessionsRequest{Zone: "zero16"})
		if err != nil {
			t.Fatalf("ClearSessions(zero16): %v", err)
		}
		if clrResp.Ipv4Cleared != 1 || clrResp.Ipv6Cleared != 1 {
			t.Fatalf("ClearSessions(zero16): cleared v4=%d v6=%d, want 1/1", clrResp.Ipv4Cleared, clrResp.Ipv6Cleared)
		}
		if dp.hasV4(zero4) || dp.hasV6(zero6) {
			t.Fatalf("zero16 sessions were not cleared")
		}
		if !dp.hasV4(trust4) {
			t.Fatalf("trust session was wiped — low-16==0 degraded to wildcard clear-all!")
		}
		if !dp.hasV4(unassigned4) {
			t.Fatalf("unassigned-zone session was collateral-cleared by zero16")
		}
	})
}

func TestGetEventsZoneStableIDOver65535AndCollision_19351(t *testing.T) {
	trustID := config.StableZoneID("trust")
	untrustID := config.StableZoneID("untrust")
	nameA, idA, nameB, idB := findLow16CollidingZonePair19351(t)
	const zeroLow16ID uint32 = 0x0002_0000

	dp := &zoneSessionDP19351{
		Manager: dataplane.New(),
		result: &dataplane.ApplyResult{
			ZoneIDs: map[string]uint32{
				"trust":   trustID,
				"untrust": untrustID,
				nameA:     idA,
				nameB:     idB,
				"zero16":  zeroLow16ID,
			},
		},
	}
	eb := logging.NewEventBuffer(32)
	eb.Add(logging.EventRecord{Type: "SESSION_OPEN", SrcAddr: "10.0.0.1:1", InZone: uint16(trustID), OutZone: uint16(untrustID), InZoneName: "trust", OutZoneName: "untrust"})
	eb.Add(logging.EventRecord{Type: "SESSION_OPEN", SrcAddr: "10.0.0.2:1", InZone: uint16(idA), OutZone: uint16(untrustID), InZoneName: nameA, OutZoneName: "untrust"})
	eb.Add(logging.EventRecord{Type: "SESSION_OPEN", SrcAddr: "10.0.0.3:1", InZone: uint16(idB), OutZone: uint16(untrustID), InZoneName: nameB, OutZoneName: "untrust"})
	eb.Add(logging.EventRecord{Type: "SESSION_OPEN", SrcAddr: "10.0.0.4:1", InZone: uint16(idA), OutZone: uint16(untrustID)}) // unlabelled colliding row
	eb.Add(logging.EventRecord{Type: "POLICY_DENY", SrcAddr: "10.0.0.5:1", InZone: 0, OutZone: 0})                            // unassigned zone 0
	eb.Add(logging.EventRecord{Type: "SESSION_OPEN", SrcAddr: "10.0.0.6:1", InZone: 0, OutZone: uint16(untrustID), InZoneName: "zero16", OutZoneName: "untrust"})

	s := newZoneServer19351(t, dp, map[string]*config.ZoneConfig{
		"trust":   {Name: "trust"},
		"untrust": {Name: "untrust"},
		nameA:     {Name: nameA},
		nameB:     {Name: nameB},
		"zero16":  {Name: "zero16"},
	}, nil, nil)
	s.eventBuf = eb

	// Real u32 StableZoneID > 65535 succeeds and returns only trust event.
	respTrust, err := s.GetEvents(context.Background(), &pb.GetEventsRequest{Zone: trustID})
	if err != nil {
		t.Fatalf("GetEvents(trust/%d): %v", trustID, err)
	}
	if len(respTrust.Events) != 1 || respTrust.Events[0].SrcAddr != "10.0.0.1:1" {
		t.Fatalf("GetEvents(trust) = %+v, want only 10.0.0.1:1", respTrust.Events)
	}

	// Colliding low-16 zones do not cross-match and unlabelled row fails closed.
	respA, err := s.GetEvents(context.Background(), &pb.GetEventsRequest{Zone: idA})
	if err != nil {
		t.Fatalf("GetEvents(%s/%d): %v", nameA, idA, err)
	}
	if len(respA.Events) != 1 || respA.Events[0].SrcAddr != "10.0.0.2:1" {
		t.Fatalf("GetEvents(%s) = %+v, want only 10.0.0.2:1", nameA, respA.Events)
	}
	respB, err := s.GetEvents(context.Background(), &pb.GetEventsRequest{Zone: idB})
	if err != nil {
		t.Fatalf("GetEvents(%s/%d): %v", nameB, idB, err)
	}
	if len(respB.Events) != 1 || respB.Events[0].SrcAddr != "10.0.0.3:1" {
		t.Fatalf("GetEvents(%s) = %+v, want only 10.0.0.3:1", nameB, respB.Events)
	}

	// Low-16 == 0 zone matches only zero16 event, never unassigned zone-0 row.
	respZero16, err := s.GetEvents(context.Background(), &pb.GetEventsRequest{Zone: zeroLow16ID})
	if err != nil {
		t.Fatalf("GetEvents(zero16): %v", err)
	}
	if len(respZero16.Events) != 1 || respZero16.Events[0].SrcAddr != "10.0.0.6:1" {
		t.Fatalf("GetEvents(zero16) = %+v, want only 10.0.0.6:1", respZero16.Events)
	}

	// Explicit HasZone:true + Zone:0 still selects zone-0 events (#3338).
	respZ0, err := s.GetEvents(context.Background(), &pb.GetEventsRequest{Zone: 0, HasZone: true})
	if err != nil {
		t.Fatalf("GetEvents(zone=0, has_zone=true): %v", err)
	}
	if len(respZ0.Events) < 1 {
		t.Fatalf("GetEvents(zone=0, has_zone=true) returned 0 events")
	}

	// Unknown >65535 (including low-16 alias of trust and 65536) rejected.
	for _, bad := range []uint32{trustID ^ 0x0001_0000, 65536, 65537, config.ZoneIDReservedMin} {
		if _, err := s.GetEvents(context.Background(), &pb.GetEventsRequest{Zone: bad}); status.Code(err) != codes.InvalidArgument {
			t.Errorf("GetEvents(bad=%d) = %v (code %v), want InvalidArgument", bad, err, status.Code(err))
		}
	}
}
