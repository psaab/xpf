package grpcapi

import (
	"context"
	"errors"
	"net"
	"strings"
	"testing"

	pb "github.com/psaab/xpf/pkg/grpcapi/xpfv1"
)

// TestShowInterfacesDetailTruthfulTotalsAndUnreadableSysfs20556 verifies that
// gRPC ShowInterfacesDetail labels cumulative since-boot kernel counts as
// totals (not rates) and suppresses statistics rather than printing fabricated
// zeros when sysfs is unreadable or a RETH member device is absent (#20556).
func TestShowInterfacesDetailTruthfulTotalsAndUnreadableSysfs20556(t *testing.T) {
	origByName := netInterfaceByNameGRPC
	origAddrs := ifaceAddrsGRPC
	origStat := readKernelStatGRPC
	t.Cleanup(func() {
		netInterfaceByNameGRPC = origByName
		ifaceAddrsGRPC = origAddrs
		readKernelStatGRPC = origStat
	})

	s := interfaces13244Server(t, `interfaces {
  ge-0/0/1 {
    unit 0 { family inet { address 10.0.1.1/24; } }
  }
  ge-0/0/2 {
    gigether-options { redundant-parent reth0; }
  }
  reth0 {
    redundant-ether-options { redundancy-group 1; }
    unit 0 { family inet { address 10.0.2.1/24; } }
  }
}
security {
  zones {
    security-zone trust {
      interfaces { ge-0/0/1.0; reth0.0; }
    }
  }
}
`)

	t.Run("readable_sysfs_prints_cumulative_totals_not_rates", func(t *testing.T) {
		netInterfaceByNameGRPC = func(name string) (*net.Interface, error) {
			if name == "ge-0-0-1" {
				return &net.Interface{Index: 5, Name: name, MTU: 1500, Flags: net.FlagUp}, nil
			}
			return nil, errors.New("no such device")
		}
		ifaceAddrsGRPC = func(*net.Interface) ([]net.Addr, error) { return nil, nil }
		readKernelStatGRPC = func(ifaceName, statName string) (uint64, error) {
			if ifaceName != "ge-0-0-1" {
				return 0, errors.New("enoent")
			}
			switch statName {
			case "rx_packets":
				return 1234, nil
			case "rx_bytes":
				return 567890, nil
			case "tx_packets":
				return 4321, nil
			case "tx_bytes":
				return 987654, nil
			default:
				return 0, nil
			}
		}

		resp, err := s.ShowInterfacesDetail(context.Background(), &pb.ShowInterfacesDetailRequest{Filter: "ge-0/0/1"})
		if err != nil {
			t.Fatalf("ShowInterfacesDetail(ge-0/0/1): %v", err)
		}
		out := resp.GetOutput()
		if !strings.Contains(out, "Input total    : 1234 packets, 567890 bytes") ||
			!strings.Contains(out, "Output total   : 4321 packets, 987654 bytes") {
			t.Errorf("expected cumulative total lines, got:\n%s", out)
		}
		if strings.Contains(out, "Input rate") || strings.Contains(out, "Output rate") {
			t.Errorf("cumulative totals mislabeled as rate:\n%s", out)
		}
	})

	t.Run("unreadable_sysfs_and_absent_reth_suppress_zero_totals", func(t *testing.T) {
		netInterfaceByNameGRPC = func(name string) (*net.Interface, error) {
			if name == "ge-0-0-1" {
				return &net.Interface{Index: 5, Name: name, MTU: 1500, Flags: net.FlagUp}, nil
			}
			return nil, errors.New("no such device")
		}
		ifaceAddrsGRPC = func(*net.Interface) ([]net.Addr, error) { return nil, nil }
		readKernelStatGRPC = func(string, string) (uint64, error) {
			return 0, errors.New("sysfs unreadable")
		}

		for _, filter := range []string{"ge-0/0/1", "reth0"} {
			resp, err := s.ShowInterfacesDetail(context.Background(), &pb.ShowInterfacesDetailRequest{Filter: filter})
			if err != nil {
				t.Fatalf("ShowInterfacesDetail(%s): %v", filter, err)
			}
			out := resp.GetOutput()
			if strings.Contains(out, "0 packets, 0 bytes") || strings.Contains(out, "Input total") || strings.Contains(out, "Input rate") {
				t.Errorf("%s fabricated zero counters on unreadable/absent sysfs:\n%s", filter, out)
			}
		}
	})
}
