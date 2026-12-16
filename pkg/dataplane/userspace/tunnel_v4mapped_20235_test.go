package userspace

import (
	"testing"

	"github.com/psaab/xpf/pkg/config"
)

// TestBuildTunnelEndpointSnapshotsCanonicalizesIPv4Mapped20235 verifies that
// even if a tolerant-loaded legacy config carries IPv4-mapped IPv6 literals on
// a GRE tunnel, buildTunnelEndpointSnapshots emits canonical IPv4 dotted-quad
// Source and Destination matching outer_family="inet" so Rust receives
// IpAddr::V4 under AF_INET (#20235).
func TestBuildTunnelEndpointSnapshotsCanonicalizesIPv4Mapped20235(t *testing.T) {
	cfg := &config.Config{
		Interfaces: config.InterfacesConfig{
			Interfaces: map[string]*config.InterfaceConfig{
				"gr-0/0/0": {
					Name: "gr-0/0/0",
					Units: map[int]*config.InterfaceUnit{
						0: {
							Number: 0,
							Tunnel: &config.TunnelConfig{
								Mode:        config.TunnelModeGRE,
								Source:      "::ffff:10.0.0.1",
								Destination: "::ffff:10.0.0.2",
							},
						},
					},
				},
			},
		},
	}
	linkUp := true
	ifaces := []InterfaceSnapshot{
		{
			Name:      "gr-0/0/0.0",
			LinuxName: "gr-0-0-0",
			Ifindex:   42,
			Zone:      "untrust",
			LinkUp:    &linkUp,
		},
	}

	eps := buildTunnelEndpointSnapshots(cfg, ifaces)
	if len(eps) != 1 {
		t.Fatalf("got %d tunnel endpoints, want 1: %+v", len(eps), eps)
	}
	ep := eps[0]
	if ep.OuterFamily != "inet" {
		t.Fatalf("OuterFamily = %q, want %q", ep.OuterFamily, "inet")
	}
	if ep.Source != "10.0.0.1" || ep.Destination != "10.0.0.2" {
		t.Fatalf("endpoints = (%q -> %q), want canonical IPv4 (10.0.0.1 -> 10.0.0.2)", ep.Source, ep.Destination)
	}
	if ep.TransportTable != "inet.0" {
		t.Fatalf("TransportTable = %q, want inet.0", ep.TransportTable)
	}
}
