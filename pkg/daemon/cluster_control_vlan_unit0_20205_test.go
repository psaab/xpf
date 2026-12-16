package daemon

import (
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/config"
)

func taggedUnit0ControlConfig20205(addr, peerAddr string) *config.Config {
	return &config.Config{
		Chassis: config.ChassisConfig{
			Cluster: &config.ClusterConfig{
				ClusterID:        1,
				ControlInterface: "ge-0/0/1.0",
				PeerAddress:      peerAddr,
			},
		},
		Interfaces: config.InterfacesConfig{
			Interfaces: map[string]*config.InterfaceConfig{
				"ge-0/0/1": {
					Name:        "ge-0/0/1",
					VlanTagging: true,
					Units: map[int]*config.InterfaceUnit{
						0: {
							Number:    0,
							VlanID:    100,
							Addresses: []string{addr},
						},
					},
				},
			},
		},
	}
}

// TestControlLinkStateTaggedUnit0Preflight20205 pins that a VLAN-tagged unit-0
// control link (e.g. ge-0/0/1.0 with vlan-id 100, which ResolveKernelIfName
// maps to ge-0-0-1.100) uses that unit's own rendered addresses instead of the
// bare parent fold, so live renumbering is refused instead of abstaining.
func TestControlLinkStateTaggedUnit0Preflight20205(t *testing.T) {
	running := taggedUnit0ControlConfig20205("10.99.14.1/30", "10.99.14.2")
	if got := running.ResolveKernelIfName("ge-0/0/1.0"); got != "ge-0-0-1.100" {
		t.Fatalf("premise: ResolveKernelIfName(ge-0/0/1.0) = %q, want ge-0-0-1.100", got)
	}

	state := controlLinkState18606(running, "ge-0/0/1.0")
	if len(state.addrs) != 1 || state.addrs[0] != "10.99.14.1/30" {
		t.Fatalf("controlLinkState18606(tagged unit 0) = %+v, want [10.99.14.1/30]", state)
	}

	// Local #18606 gate refuses a live renumber of the tagged unit-0 control IP.
	renumbered := taggedUnit0ControlConfig20205("10.99.14.5/30", "10.99.14.2")
	err := controlLocalAddressDecision18606("10.99.14.1",
		controlLinkState18606(running, "ge-0/0/1.0"),
		controlLinkState18606(renumbered, "ge-0/0/1.0"),
		"10.99.14.2", "10.99.14.2")
	if err == nil || !strings.Contains(err.Error(), "10.99.14.1") || !strings.Contains(err.Error(), "10.99.14.5") {
		t.Fatalf("local gate must refuse tagged unit-0 renumber, got: %v", err)
	}

	// Unrelated edit that keeps the bound address passes.
	unchanged := taggedUnit0ControlConfig20205("10.99.14.1/30", "10.99.14.2")
	if err := controlLocalAddressDecision18606("10.99.14.1",
		controlLinkState18606(running, "ge-0/0/1.0"),
		controlLinkState18606(unchanged, "ge-0/0/1.0"),
		"10.99.14.2", "10.99.14.2"); err != nil {
		t.Fatalf("unchanged tagged unit-0 control IP must pass, got: %v", err)
	}

	// Peer #18630 gate also uses controlLinkState18606 and refuses peer renumber.
	peerRunning := taggedUnit0ControlConfig20205("10.99.14.2/30", "10.99.14.1")
	peerRenumbered := taggedUnit0ControlConfig20205("10.99.14.6/30", "10.99.14.1")
	peerErr := peerControlAddressDecision18630(
		"10.99.14.2",
		controlLinkState18606(peerRunning, "ge-0/0/1.0"),
		controlLinkState18606(peerRenumbered, "ge-0/0/1.0"),
		"10.99.14.1", "10.99.14.1")
	if peerErr == nil || !strings.Contains(peerErr.Error(), "10.99.14.2") {
		t.Fatalf("peer gate must refuse tagged unit-0 renumber, got: %v", peerErr)
	}

	// Untagged unit 0 continues to fold onto the bare parent.
	untagged := &config.Config{
		Interfaces: config.InterfacesConfig{
			Interfaces: map[string]*config.InterfaceConfig{
				"ge-0/0/1": {
					Name: "ge-0/0/1",
					Units: map[int]*config.InterfaceUnit{
						0: {Number: 0, Addresses: []string{"10.99.14.1/30"}},
					},
				},
			},
		},
	}
	if got := controlLinkState18606(untagged, "ge-0/0/1.0"); len(got.addrs) != 1 || got.addrs[0] != "10.99.14.1/30" {
		t.Fatalf("untagged unit 0 state = %+v, want [10.99.14.1/30]", got)
	}
}
