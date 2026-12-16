package grpcapi

import (
	"context"
	"net"
	"strings"
	"testing"

	pb "github.com/psaab/xpf/pkg/grpcapi/xpfv1"
)

// TestShowInterfacesDetailSummaryFilterBoundaries20555 verifies that gRPC
// ShowInterfacesDetail matches interface filters on physical/unit boundaries
// and accepts both slash-authored and kernel dash spellings:
//   - "reth0.5" does NOT match "reth0.50" (returns not found);
//   - "ge-0/0/1" matches "ge-0/0/1.0" and "ge-0/0/1.50", NOT "ge-0/0/10.0";
//   - "ge-0-0-1" and "ge-0-0-1.50" select the matching authored rows (#20555).
func TestShowInterfacesDetailSummaryFilterBoundaries20555(t *testing.T) {
	origByName := netInterfaceByNameGRPC
	origAddrs := ifaceAddrsGRPC
	t.Cleanup(func() {
		netInterfaceByNameGRPC = origByName
		ifaceAddrsGRPC = origAddrs
	})
	netInterfaceByNameGRPC = func(name string) (*net.Interface, error) {
		return &net.Interface{Index: 1, Name: name, MTU: 1500, Flags: net.FlagUp}, nil
	}
	ifaceAddrsGRPC = func(*net.Interface) ([]net.Addr, error) { return nil, nil }

	s := interfaces13244Server(t, `interfaces {
  ge-0/0/1 {
    vlan-tagging;
    unit 0 { family inet { address 10.0.1.1/24; } }
    unit 50 { vlan-id 50; family inet { address 10.0.50.1/24; } }
  }
  ge-0/0/10 {
    unit 0 { family inet { address 10.0.10.1/24; } }
  }
  reth0 {
    vlan-tagging;
    redundant-ether-options { redundancy-group 1; }
    unit 50 { vlan-id 50; family inet { address 10.50.0.1/24; } }
  }
}
security {
  zones {
    security-zone trust {
      interfaces { ge-0/0/1.0; ge-0/0/1.50; ge-0/0/10.0; reth0.50; }
    }
  }
}
`)

	t.Run("reth0.5_does_not_overmatch_reth0.50", func(t *testing.T) {
		resp, err := s.ShowInterfacesDetail(context.Background(), &pb.ShowInterfacesDetailRequest{Filter: "reth0.5"})
		if err != nil {
			t.Fatalf("ShowInterfacesDetail(reth0.5): %v", err)
		}
		if !strings.Contains(resp.GetOutput(), "interface reth0.5 not found") || strings.Contains(resp.GetOutput(), "reth0.50") {
			t.Fatalf("reth0.5 overmatched reth0.50:\n%s", resp.GetOutput())
		}
	})

	t.Run("ge-0/0/1_matches_units_not_ge-0/0/10", func(t *testing.T) {
		resp, err := s.ShowInterfacesDetail(context.Background(), &pb.ShowInterfacesDetailRequest{Filter: "ge-0/0/1"})
		if err != nil {
			t.Fatalf("ShowInterfacesDetail(ge-0/0/1): %v", err)
		}
		out := resp.GetOutput()
		if !strings.Contains(out, "Logical interface ge-0/0/1.0") || !strings.Contains(out, "Logical interface ge-0/0/1.50") {
			t.Errorf("ge-0/0/1 missed its own units:\n%s", out)
		}
		if strings.Contains(out, "ge-0/0/10") {
			t.Errorf("ge-0/0/1 overmatched ge-0/0/10:\n%s", out)
		}
	})

	t.Run("dash_spelling_matches_authored_row", func(t *testing.T) {
		resp, err := s.ShowInterfacesDetail(context.Background(), &pb.ShowInterfacesDetailRequest{Filter: "ge-0-0-1.50"})
		if err != nil {
			t.Fatalf("ShowInterfacesDetail(ge-0-0-1.50): %v", err)
		}
		out := resp.GetOutput()
		if !strings.Contains(out, "Logical interface ge-0/0/1.50") {
			t.Errorf("dash selector ge-0-0-1.50 missed ge-0/0/1.50:\n%s", out)
		}
		if strings.Contains(out, "Logical interface ge-0/0/1.0") || strings.Contains(out, "ge-0/0/10") {
			t.Errorf("dash selector ge-0-0-1.50 leaked sibling units:\n%s", out)
		}
	})

	t.Run("terse_ge-0/0/1_does_not_overmatch_ge-0/0/10", func(t *testing.T) {
		resp, err := s.ShowInterfacesDetail(context.Background(), &pb.ShowInterfacesDetailRequest{
			Filter: "ge-0/0/1",
			Terse:  true,
		})
		if err != nil {
			t.Fatalf("ShowInterfacesDetail(ge-0/0/1, terse): %v", err)
		}
		out := resp.GetOutput()
		if !strings.Contains(out, "ge-0/0/1.0") || !strings.Contains(out, "ge-0/0/1.50") {
			t.Errorf("terse ge-0/0/1 missed its own units:\n%s", out)
		}
		if strings.Contains(out, "ge-0/0/10") {
			t.Errorf("terse ge-0/0/1 overmatched ge-0/0/10:\n%s", out)
		}
	})
}
