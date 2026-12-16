package grpcapi

import (
	"context"
	"errors"
	"net"
	"strings"
	"testing"

	pb "github.com/psaab/xpf/pkg/grpcapi/xpfv1"
)

// TestShowInterfacesDetailAbsentTaggedVLANDoesNotBorrowParent20244 verifies
// that non-terse gRPC ShowInterfacesDetail never falls back to the parent
// netdev's addresses when a tagged VLAN child device is absent, while keeping
// untagged unit 0 and present tagged VLAN units intact (#20244).
func TestShowInterfacesDetailAbsentTaggedVLANDoesNotBorrowParent20244(t *testing.T) {
	origByName := netInterfaceByNameGRPC
	origAddrs := ifaceAddrsGRPC
	t.Cleanup(func() {
		netInterfaceByNameGRPC = origByName
		ifaceAddrsGRPC = origAddrs
	})

	parentIf := &net.Interface{Index: 10, Name: "ge-0-0-1", MTU: 1500, Flags: net.FlagUp}
	vlan60If := &net.Interface{Index: 11, Name: "ge-0-0-1.60", MTU: 1500, Flags: net.FlagUp}

	netInterfaceByNameGRPC = func(name string) (*net.Interface, error) {
		switch name {
		case "ge-0-0-1":
			return parentIf, nil
		case "ge-0-0-1.60":
			return vlan60If, nil
		default:
			return nil, errors.New("no such network interface")
		}
	}
	ifaceAddrsGRPC = func(ifi *net.Interface) ([]net.Addr, error) {
		switch ifi.Name {
		case "ge-0-0-1":
			return []net.Addr{
				&net.IPNet{IP: net.IPv4(10, 0, 1, 1), Mask: net.CIDRMask(24, 32)},
			}, nil
		case "ge-0-0-1.60":
			return []net.Addr{
				&net.IPNet{IP: net.IPv4(10, 0, 60, 1), Mask: net.CIDRMask(24, 32)},
			}, nil
		default:
			return nil, nil
		}
	}

	s := interfaces13244Server(t, `interfaces {
  ge-0/0/1 {
    vlan-tagging;
    unit 0 { family inet { address 10.0.1.1/24; } }
    unit 50 { vlan-id 50; family inet { address 10.0.50.1/24; } }
    unit 60 { vlan-id 60; family inet { address 10.0.60.1/24; } }
  }
}
security {
  zones {
    security-zone trust {
      interfaces { ge-0/0/1.0; ge-0/0/1.50; ge-0/0/1.60; }
    }
  }
}
`)

	resp, err := s.ShowInterfacesDetail(context.Background(), &pb.ShowInterfacesDetailRequest{Filter: "ge-0/0/1"})
	if err != nil {
		t.Fatalf("ShowInterfacesDetail: %v", err)
	}
	out := resp.GetOutput()

	unitBlock := func(unit string) string {
		marker := "Logical interface ge-0/0/1." + unit
		idx := strings.Index(out, marker)
		if idx < 0 {
			t.Fatalf("missing %q in output:\n%s", marker, out)
		}
		rest := out[idx+len(marker):]
		if next := strings.Index(rest, "Logical interface "); next >= 0 {
			return rest[:next]
		}
		return rest
	}

	if b0 := unitBlock("0"); !strings.Contains(b0, "10.0.1.1/24") {
		t.Errorf("unit 0 missing parent address 10.0.1.1/24:\n%s", b0)
	}
	if b50 := unitBlock("50"); strings.Contains(b50, "10.0.1.1/24") {
		t.Errorf("absent tagged VLAN unit 50 borrowed parent address 10.0.1.1/24 (#20244):\n%s", b50)
	}
	if b60 := unitBlock("60"); !strings.Contains(b60, "10.0.60.1/24") || strings.Contains(b60, "10.0.1.1/24") {
		t.Errorf("present tagged VLAN unit 60 wrong addresses:\n%s", b60)
	}
}
