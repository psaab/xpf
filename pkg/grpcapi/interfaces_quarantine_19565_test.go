package grpcapi

import (
	"context"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/config"
	pb "github.com/psaab/xpf/pkg/grpcapi/xpfv1"
	"google.golang.org/protobuf/proto"
)

func compileLenientServer19565(t *testing.T, text string) *Server {
	t.Helper()
	tree, errs := config.NewParser(text).Parse()
	if len(errs) != 0 {
		t.Fatalf("Parse() errors = %v", errs)
	}
	cfg, err := config.CompileConfigLenient(tree)
	if err != nil {
		t.Fatalf("CompileConfigLenient: %v", err)
	}
	store := newConfigStore(t, filepath.Join(t.TempDir(), "xpf.conf"))
	store.SetCompiledForTesting(cfg)
	return &Server{store: store}
}

func grpcInterfaceByName19565(t *testing.T, resp *pb.GetInterfacesResponse, name string) *pb.InterfaceInfo {
	t.Helper()
	for _, ii := range resp.Interfaces {
		if ii.Name == name {
			return ii
		}
	}
	t.Fatalf("GetInterfaces omitted interface %q: %+v", name, resp.Interfaces)
	return nil
}

func TestGetInterfacesDuplicateMembershipQuarantine19565(t *testing.T) {
	s := compileLenientServer19565(t, `
interfaces {
    ge-0/0/0 { unit 0 { family inet { address 10.0.0.1/24; } } }
    ge-0/0/1 { unit 0 { family inet { address 10.0.1.1/24; } } }
    ge-0/0/2 { unit 0 { family inet { address 10.0.2.1/24; } } }
}
security {
    zones {
        security-zone trust { interfaces [ ge-0/0/0.0 ge-0/0/1.0 ]; }
        security-zone untrust { interfaces [ ge-0/0/0.0 ]; }
    }
}
`)

	for iter := 0; iter < 50; iter++ {
		resp, err := s.GetInterfaces(context.Background(), &pb.GetInterfacesRequest{})
		if err != nil {
			t.Fatalf("iter %d: GetInterfaces: %v", iter, err)
		}

		dup := grpcInterfaceByName19565(t, resp, "ge-0/0/0")
		if dup.Zone != "" {
			t.Fatalf("iter %d: duplicate-membership ge-0/0/0 Zone = %q, want empty (unbound)", iter, dup.Zone)
		}
		if dup.ZoneQuarantineState != pb.InterfaceZoneQuarantineState_INTERFACE_ZONE_QUARANTINE_STATE_DUPLICATE_MEMBERSHIP {
			t.Fatalf("iter %d: duplicate-membership ge-0/0/0 ZoneQuarantineState = %v, want DUPLICATE_MEMBERSHIP", iter, dup.ZoneQuarantineState)
		}
		if !reflect.DeepEqual(dup.ZoneQuarantineClaimants, []string{"trust", "untrust"}) {
			t.Fatalf("iter %d: duplicate-membership ge-0/0/0 claimants = %v, want [trust untrust]", iter, dup.ZoneQuarantineClaimants)
		}
		if !strings.Contains(dup.ZoneQuarantineReason, "trust and untrust") {
			t.Fatalf("iter %d: duplicate-membership ge-0/0/0 reason = %q, want claimant detail", iter, dup.ZoneQuarantineReason)
		}

		bound := grpcInterfaceByName19565(t, resp, "ge-0/0/1")
		if bound.Zone != "trust" {
			t.Fatalf("iter %d: control ge-0/0/1 Zone = %q, want trust", iter, bound.Zone)
		}
		if bound.ZoneQuarantineState != pb.InterfaceZoneQuarantineState_INTERFACE_ZONE_QUARANTINE_STATE_NOT_QUARANTINED {
			t.Fatalf("iter %d: control ge-0/0/1 ZoneQuarantineState = %v, want NOT_QUARANTINED", iter, bound.ZoneQuarantineState)
		}
		if len(bound.ZoneQuarantineClaimants) != 0 || bound.ZoneQuarantineReason != "" {
			t.Fatalf("iter %d: control ge-0/0/1 carried quarantine detail: claimants=%v reason=%q",
				iter, bound.ZoneQuarantineClaimants, bound.ZoneQuarantineReason)
		}

		unzoned := grpcInterfaceByName19565(t, resp, "ge-0/0/2")
		if unzoned.Zone != "" {
			t.Fatalf("iter %d: unzoned ge-0/0/2 Zone = %q, want empty", iter, unzoned.Zone)
		}
		if unzoned.ZoneQuarantineState != pb.InterfaceZoneQuarantineState_INTERFACE_ZONE_QUARANTINE_STATE_NOT_QUARANTINED {
			t.Fatalf("iter %d: unzoned ge-0/0/2 ZoneQuarantineState = %v, want NOT_QUARANTINED", iter, unzoned.ZoneQuarantineState)
		}
		if len(unzoned.ZoneQuarantineClaimants) != 0 || unzoned.ZoneQuarantineReason != "" {
			t.Fatalf("iter %d: unzoned ge-0/0/2 carried quarantine detail: claimants=%v reason=%q",
				iter, unzoned.ZoneQuarantineClaimants, unzoned.ZoneQuarantineReason)
		}
	}
}

func TestGetInterfacesQuarantinedZoneCollisionAndPoison19565(t *testing.T) {
	if config.StableZoneID("zzq17760") != config.StableZoneID("zzq8100") {
		t.Fatal("test premise broken: zzq17760/zzq8100 no longer collide")
	}
	s := compileLenientServer19565(t, `
interfaces {
    ge-0/0/0 { unit 0 { family inet { address 10.0.0.1/24; } } }
    ge-0/0/1 { unit 0 { family inet { address 10.0.1.1/24; } } }
    ge-0/0/2 { unit 0 { family inet { address 10.0.2.1/24; } } }
    ge-0/0/3 { unit 0 { family inet { address 10.0.3.1/24; } } }
}
security {
    zones {
        security-zone zzq17760 { interfaces [ ge-0/0/0.0 ]; }
        security-zone zzq8100 { interfaces [ ge-0/0/1.0 ]; }
        security-zone poisoned {
            unknown-enforcement-knob 1;
            interfaces [ ge-0/0/2.0 ge-0/0/3.0 ge-0/0/9.0 ];
        }
        security-zone trust { interfaces [ ge-0/0/3.0 ]; }
    }
}
`)

	for iter := 0; iter < 50; iter++ {
		resp, err := s.GetInterfaces(context.Background(), &pb.GetInterfacesRequest{})
		if err != nil {
			t.Fatalf("iter %d: GetInterfaces: %v", iter, err)
		}

		survivor := grpcInterfaceByName19565(t, resp, "ge-0/0/0")
		if survivor.Zone != "zzq17760" ||
			survivor.ZoneQuarantineState != pb.InterfaceZoneQuarantineState_INTERFACE_ZONE_QUARANTINE_STATE_NOT_QUARANTINED {
			t.Fatalf("iter %d: survivor ge-0/0/0 = (zone=%q, state=%v), want zzq17760 / NOT_QUARANTINED",
				iter, survivor.Zone, survivor.ZoneQuarantineState)
		}

		loser := grpcInterfaceByName19565(t, resp, "ge-0/0/1")
		if loser.Zone != "" ||
			loser.ZoneQuarantineState != pb.InterfaceZoneQuarantineState_INTERFACE_ZONE_QUARANTINE_STATE_QUARANTINED_ZONE ||
			!reflect.DeepEqual(loser.ZoneQuarantineClaimants, []string{"zzq8100"}) ||
			!strings.Contains(loser.ZoneQuarantineReason, "zzq17760") {
			t.Fatalf("iter %d: collision-loser ge-0/0/1 = (zone=%q, state=%v, claimants=%v, reason=%q)",
				iter, loser.Zone, loser.ZoneQuarantineState, loser.ZoneQuarantineClaimants, loser.ZoneQuarantineReason)
		}

		poisonOnly := grpcInterfaceByName19565(t, resp, "ge-0/0/2")
		if poisonOnly.Zone != "" ||
			poisonOnly.ZoneQuarantineState != pb.InterfaceZoneQuarantineState_INTERFACE_ZONE_QUARANTINE_STATE_QUARANTINED_ZONE ||
			!reflect.DeepEqual(poisonOnly.ZoneQuarantineClaimants, []string{"poisoned"}) ||
			!strings.Contains(poisonOnly.ZoneQuarantineReason, "DroppedEnforcementChild") {
			t.Fatalf("iter %d: poisoned-zone ge-0/0/2 = (zone=%q, state=%v, claimants=%v, reason=%q)",
				iter, poisonOnly.Zone, poisonOnly.ZoneQuarantineState, poisonOnly.ZoneQuarantineClaimants, poisonOnly.ZoneQuarantineReason)
		}

		// Zone-only member of a poisoned zone stays visible as unbound/quarantined.
		poisonZoneOnly := grpcInterfaceByName19565(t, resp, "ge-0/0/9")
		if poisonZoneOnly.Zone != "" ||
			poisonZoneOnly.ZoneQuarantineState != pb.InterfaceZoneQuarantineState_INTERFACE_ZONE_QUARANTINE_STATE_QUARANTINED_ZONE ||
			!reflect.DeepEqual(poisonZoneOnly.ZoneQuarantineClaimants, []string{"poisoned"}) {
			t.Fatalf("iter %d: zone-only poisoned ge-0/0/9 = (zone=%q, state=%v, claimants=%v)",
				iter, poisonZoneOnly.Zone, poisonZoneOnly.ZoneQuarantineState, poisonZoneOnly.ZoneQuarantineClaimants)
		}

		poisonContested := grpcInterfaceByName19565(t, resp, "ge-0/0/3")
		if poisonContested.Zone != "" ||
			poisonContested.ZoneQuarantineState != pb.InterfaceZoneQuarantineState_INTERFACE_ZONE_QUARANTINE_STATE_DUPLICATE_MEMBERSHIP ||
			!reflect.DeepEqual(poisonContested.ZoneQuarantineClaimants, []string{"poisoned", "trust"}) ||
			poisonContested.ZoneQuarantineReason == "" {
			t.Fatalf("iter %d: poisoned-contested ge-0/0/3 = (zone=%q, state=%v, claimants=%v, reason=%q)",
				iter, poisonContested.Zone, poisonContested.ZoneQuarantineState, poisonContested.ZoneQuarantineClaimants, poisonContested.ZoneQuarantineReason)
		}
	}
}

func TestGetInterfacesQuarantineProtoSkewUnknown19565(t *testing.T) {
	// An older server omitting field 9 must decode as UNKNOWN=0, never NOT_QUARANTINED.
	raw, err := proto.Marshal(&pb.InterfaceInfo{Name: "ge-0/0/0", Zone: "trust"})
	if err != nil {
		t.Fatalf("proto.Marshal: %v", err)
	}
	var decoded pb.InterfaceInfo
	if err := proto.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("proto.Unmarshal: %v", err)
	}
	if decoded.ZoneQuarantineState != pb.InterfaceZoneQuarantineState_INTERFACE_ZONE_QUARANTINE_STATE_UNKNOWN {
		t.Fatalf("omitted zone_quarantine_state decoded as %v, want UNKNOWN (0)", decoded.ZoneQuarantineState)
	}
}
