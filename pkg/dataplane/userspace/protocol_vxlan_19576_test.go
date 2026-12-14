package userspace

import (
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/config"
)

func TestBuildBridgeVXLANSnapshotAndFormatters19576(t *testing.T) {
	cfg := &config.Config{
		Interfaces: config.InterfacesConfig{
			Interfaces: map[string]*config.InterfaceConfig{
				"lo0": {
					Name: "lo0",
					Units: map[int]*config.InterfaceUnit{
						0: {Addresses: []string{"10.255.0.1/32"}},
					},
				},
			},
		},
		RoutingInstances: []*config.RoutingInstanceConfig{
			{Name: "underlay", InstanceType: "virtual-router"},
		},
		BridgeDomains: []*config.BridgeDomainConfig{
			{
				Name: "bd100",
				VXLAN: &config.BridgeVXLANConfig{
					VNI:                     10100,
					SourceInterface:         "lo0.0",
					UnderlayRoutingInstance: "underlay",
					IngressNodeReplication:  true,
					EVPN:                    true,
					StaticRemoteVTEPs:       []string{"10.255.0.2"},
				},
			},
		},
	}

	ifaces := []InterfaceSnapshot{
		{Name: "lo0.0", Ifindex: 1, RedundancyGroup: 2},
	}
	snaps := buildBridgeDomainSnapshots(cfg, ifaces)
	if len(snaps) != 1 || snaps[0].VXLAN == nil {
		t.Fatalf("expected 1 bridge domain with VXLAN snapshot, got %+v", snaps)
	}
	vx := snaps[0].VXLAN
	if vx.VNI != 10100 || vx.LocalVtep != "10.255.0.1" || vx.DstPort != 4789 {
		t.Fatalf("unexpected VXLAN snapshot: %+v", vx)
	}
	if vx.UnderlayRoutingInstance != "underlay" || vx.UnderlayRoutingDomain == 0 || vx.UnderlayRG != 2 {
		t.Fatalf("unexpected underlay routing/HA fields: %+v", vx)
	}
	if !vx.EVPNEnabled || !vx.IngressNodeReplication {
		t.Fatalf("expected EVPNEnabled + IngressNodeReplication")
	}

	// Verify termsafe sanitization on rendered EVPN/VXLAN output.
	evpnOut := FormatEvpnDatabase([]EvpnDatabaseEntryStatus{
		{
			BridgeDomain: "bd100\x1b[31m",
			VNI:          10100,
			MAC:          "02:ee:00:00:00:01",
			RemoteVtep:   "10.255.0.2",
			Origin:       "evpn-type2",
			AgeSeconds:   10,
		},
	}, "bd100")
	if strings.Contains(evpnOut, "\x1b") {
		t.Fatalf("FormatEvpnDatabase leaked raw ANSI escape sequence: %q", evpnOut)
	}
	if !strings.Contains(evpnOut, "02:ee:00:00:00:01") || !strings.Contains(evpnOut, "10.255.0.2") {
		t.Fatalf("FormatEvpnDatabase missing expected entry:\n%s", evpnOut)
	}

	vtepOut := FormatVxlanVteps(BuildConfigFallbackVxlanVteps(cfg), &VxlanStatsStatus{
		EncapPackets: 42,
		DecapPackets: 40,
		PMTUICMPSent: 3,
	})
	if !strings.Contains(vtepOut, "10100") || !strings.Contains(vtepOut, "10.255.0.2") || !strings.Contains(vtepOut, "icmp-sent=3") {
		t.Fatalf("FormatVxlanVteps missing expected fields:\n%s", vtepOut)
	}

	// Verify bare `reth0` source-interface resolves canonical `reth0.0` UnderlayRG,
	// and cached EVPN domains merge cleanly into rebuilt ConfigSnapshots.
	cfgBare := &config.Config{
		Interfaces: config.InterfacesConfig{
			Interfaces: map[string]*config.InterfaceConfig{
				"reth0": {
					Name: "reth0",
					Units: map[int]*config.InterfaceUnit{
						0: {Addresses: []string{"10.255.1.1/32"}},
					},
				},
			},
		},
		BridgeDomains: []*config.BridgeDomainConfig{
			{
				Name: "bd200",
				VXLAN: &config.BridgeVXLANConfig{
					VNI:             10200,
					SourceInterface: "reth0",
					EVPN:            true,
				},
			},
		},
	}
	bareSnaps := buildBridgeDomainSnapshots(cfgBare, []InterfaceSnapshot{
		{Name: "reth0.0", Ifindex: 5, RedundancyGroup: 3},
	})
	if len(bareSnaps) != 1 || bareSnaps[0].VXLAN == nil || bareSnaps[0].VXLAN.UnderlayRG != 3 {
		t.Fatalf("bare source-interface reth0 failed to resolve canonical UnderlayRG=3: %+v", bareSnaps)
	}
	mgr := &Manager{
		lastEvpnDomains: []EvpnDomainSyncSnapshot{
			{
				BridgeDomain: "bd200",
				VNI:          10200,
				RemoteVteps:  []string{"10.255.1.2"},
				RemoteMACs:   []EvpnRemoteMacSnapshot{{MAC: "02:aa:bb:cc:dd:01", RemoteVtep: "10.255.1.2", VNI: 10200}},
			},
		},
	}
	snap := &ConfigSnapshot{BridgeDomains: bareSnaps}
	mgr.mergeCachedEVPNIntoSnapshotLocked(snap)
	if len(snap.BridgeDomains[0].VXLAN.EVPNRemoteVteps) != 1 || len(snap.BridgeDomains[0].VXLAN.EVPNRemoteMACs) != 1 {
		t.Fatalf("mergeCachedEVPNIntoSnapshotLocked did not populate EVPN fields: %+v", snap.BridgeDomains[0].VXLAN)
	}

	// #19662: changing bd200's VNI from 10200 to 10300 must NOT merge cached VNI-10200 peers/MACs.
	snapNewVNI := &ConfigSnapshot{
		BridgeDomains: []BridgeDomainSnapshot{
			{
				Name: "bd200",
				VXLAN: &BridgeVXLANSnapshot{
					VNI:         10300,
					LocalVtep:   "10.255.1.1",
					EVPNEnabled: true,
				},
			},
		},
	}
	mgr.mergeCachedEVPNIntoSnapshotLocked(snapNewVNI)
	if len(snapNewVNI.BridgeDomains[0].VXLAN.EVPNRemoteVteps) != 0 || len(snapNewVNI.BridgeDomains[0].VXLAN.EVPNRemoteMACs) != 0 {
		t.Fatalf("VNI change must not merge stale cached EVPN rows from old VNI: %+v", snapNewVNI.BridgeDomains[0].VXLAN)
	}
}
