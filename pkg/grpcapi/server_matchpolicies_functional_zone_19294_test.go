package grpcapi

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/configstore"
	pb "github.com/psaab/xpf/pkg/grpcapi/xpfv1"
	"github.com/psaab/xpf/pkg/policymatch"
)

func functionalZoneStore19294(t *testing.T) *configstore.Store {
	t.Helper()
	store := newConfigStore(t, filepath.Join(t.TempDir(), "xpf.conf"))
	if err := store.EnterConfigure(); err != nil {
		t.Fatalf("EnterConfigure: %v", err)
	}
	if err := store.LoadOverride(`
interfaces {
    ge-0/0/0 { unit 0 { family inet { address 10.0.1.1/24; } } }
    ge-0/0/1 { unit 0 { family inet { address 10.0.2.1/24; } } }
    ge-0/0/2 { unit 0 { family inet { address 192.168.100.1/24; } } }
}
security {
    zones {
        functional-zone management {
            host-inbound-traffic { system-services { ssh; } }
            interfaces { ge-0/0/2.0; }
        }
        security-zone trust { interfaces { ge-0/0/0.0; } }
        security-zone untrust { interfaces { ge-0/0/1.0; } }
    }
    policies {
        default-policy permit-all;
        from-zone any to-zone any {
            policy wild-allow {
                match { source-address any; destination-address any; application any; }
                then { permit; }
            }
        }
        from-zone any to-zone junos-host {
            policy host-deny {
                match { source-address any; destination-address any; application any; }
                then { deny; }
            }
        }
        global {
            policy g-host-deny {
                match { to-zone junos-host; source-address any; destination-address any; application any; }
                then { deny; }
            }
        }
    }
}
`); err != nil {
		t.Fatalf("LoadOverride: %v", err)
	}
	if _, err := store.Commit(); err != nil {
		t.Fatalf("Commit: %v", err)
	}
	return store
}

// TestMatchPoliciesFunctionalZone19294 pins #19294 on both gRPC MatchPolicies
// and gRPC ShowText (`test-policy:`).
func TestMatchPoliciesFunctionalZone19294(t *testing.T) {
	s := &Server{store: functionalZoneStore19294(t)}

	for _, pair := range [][2]string{{"management", "untrust"}, {"trust", "management"}} {
		resp, err := s.MatchPolicies(context.Background(), &pb.MatchPoliciesRequest{
			FromZone: pair[0], ToZone: pair[1], Protocol: "tcp",
		})
		if err != nil {
			t.Fatalf("MatchPolicies(%s->%s) error = %v", pair[0], pair[1], err)
		}
		if !resp.FunctionalZoneTransit || resp.Matched || resp.DefaultUsed || resp.UnzonedIngress || resp.UnzonedEgress || resp.HostOriginated {
			t.Fatalf("MatchPolicies(%s->%s) must set FunctionalZoneTransit only, got %+v", pair[0], pair[1], resp)
		}
		if resp.Action != policymatch.FunctionalZoneTransitActionString {
			t.Fatalf("MatchPolicies(%s->%s) Action = %q, want FunctionalZoneTransitActionString", pair[0], pair[1], resp.Action)
		}
	}

	// GetZones exposes ZoneInfo.Functional for remote CLI parity.
	zResp, err := s.GetZones(context.Background(), &pb.GetZonesRequest{})
	if err != nil {
		t.Fatalf("GetZones error = %v", err)
	}
	foundMgmt, foundTrust := false, false
	for _, z := range zResp.Zones {
		switch z.Name {
		case "management":
			foundMgmt = true
			if !z.Functional {
				t.Fatalf("GetZones management Functional = false, want true")
			}
		case "trust":
			foundTrust = true
			if z.Functional {
				t.Fatalf("GetZones trust Functional = true, want false")
			}
		}
	}
	if !foundMgmt || !foundTrust {
		t.Fatalf("GetZones missing management (%v) or trust (%v)", foundMgmt, foundTrust)
	}

	// Host-inbound from functional management is exempt from `any -> junos-host` deny.
	hi, err := s.MatchPolicies(context.Background(), &pb.MatchPoliciesRequest{
		FromZone: "management", ToZone: "junos-host", Protocol: "tcp",
	})
	if err != nil {
		t.Fatalf("MatchPolicies(management->junos-host) error = %v", err)
	}
	if hi.Matched || !hi.HostInboundUnmatched || hi.Action != policymatch.HostInboundActionString {
		t.Fatalf("management -> junos-host must be HostInboundUnmatched, got %+v", hi)
	}

	// ShowText test-policy renders the dedicated functional-zone transit deny.
	txt, err := s.ShowText(context.Background(), &pb.ShowTextRequest{
		Topic: "test-policy:from=management,to=untrust,proto=tcp,port=80",
	})
	if err != nil {
		t.Fatalf("ShowText error = %v", err)
	}
	if !strings.Contains(txt.Output, "Functional zone transit denied (management -> untrust)") || !strings.Contains(txt.Output, policymatch.FunctionalZoneTransitShowLine) {
		t.Fatalf("ShowText test-policy output = %q, want functional-zone transit deny", txt.Output)
	}

	// ShowText filtered policies (detail + hit-count) for management -> junos-host
	// must hide both wildcard `any -> junos-host` and global `match to-zone junos-host`.
	for _, topic := range []string{"policies-detail", "policies-hit-count"} {
		polTxt, err := s.ShowText(context.Background(), &pb.ShowTextRequest{
			Topic:  topic,
			Filter: "from-zone management to-zone junos-host",
		})
		if err != nil {
			t.Fatalf("ShowText(%s) error = %v", topic, err)
		}
		if strings.Contains(polTxt.Output, "host-deny") || strings.Contains(polTxt.Output, "g-host-deny") {
			t.Fatalf("ShowText(%s, management->junos-host) leaked host policy:\n%s", topic, polTxt.Output)
		}
	}
}
