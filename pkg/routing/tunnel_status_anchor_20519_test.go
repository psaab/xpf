package routing

import (
	"net"
	"testing"

	"github.com/psaab/xpf/pkg/config"
	"github.com/vishvananda/netlink"
)

// TestTunnelGetStatusReportsAnchorEndpoints20519 verifies that GetStatus
// reports configured Source and Destination for AnchorOnly TUN devices (the
// production userspace daemon tunnel representation) while preserving kernel
// endpoint decoding for kernel GRE/IPIP/ip6tnl links (#20519).
func TestTunnelGetStatusReportsAnchorEndpoints20519(t *testing.T) {
	ops := newFakeLinkOps()
	tm := &tunnelManager{ops: ops}

	err := tm.Apply([]*config.TunnelConfig{
		{
			Name:        "gr-0-0-0",
			Mode:        config.TunnelModeGRE,
			Source:      "198.51.100.1",
			Destination: "198.51.100.2",
			Addresses:   []string{"10.255.1.1/30"},
			AnchorOnly:  true,
		},
		{
			Name:        "gr-0-0-1",
			Mode:        config.TunnelModeGRE,
			Source:      "203.0.113.1",
			Destination: "203.0.113.2",
			Addresses:   []string{"10.255.2.1/30"},
			AnchorOnly:  false,
		},
	})
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}

	// Confirm gr-0-0-0 is indeed a *netlink.Tuntap anchor (matching daemon production).
	anchorLink, err := ops.LinkByName("gr-0-0-0")
	if err != nil {
		t.Fatalf("LinkByName(gr-0-0-0): %v", err)
	}
	if _, ok := anchorLink.(*netlink.Tuntap); !ok {
		t.Fatalf("gr-0-0-0 type = %T, want *netlink.Tuntap", anchorLink)
	}
	anchorLink.Attrs().Flags |= net.FlagUp
	if kernLink, err := ops.LinkByName("gr-0-0-1"); err == nil {
		kernLink.Attrs().Flags |= net.FlagUp
	}

	statuses, err := tm.GetStatus()
	if err != nil {
		t.Fatalf("GetStatus: %v", err)
	}
	byName := make(map[string]TunnelStatus, len(statuses))
	for _, st := range statuses {
		byName[st.Name] = st
	}

	anchorSt, ok := byName["gr-0-0-0"]
	if !ok {
		t.Fatalf("missing gr-0-0-0 in GetStatus: %+v", statuses)
	}
	if anchorSt.State != "up" || anchorSt.Source != "198.51.100.1" || anchorSt.Destination != "198.51.100.2" {
		t.Fatalf("anchor status = %+v, want state=up source=198.51.100.1 destination=198.51.100.2", anchorSt)
	}

	kernSt, ok := byName["gr-0-0-1"]
	if !ok {
		t.Fatalf("missing gr-0-0-1 in GetStatus: %+v", statuses)
	}
	if kernSt.State != "up" || kernSt.Source != "203.0.113.1" || kernSt.Destination != "203.0.113.2" {
		t.Fatalf("kernel GRE status = %+v, want state=up source=203.0.113.1 destination=203.0.113.2", kernSt)
	}
}
