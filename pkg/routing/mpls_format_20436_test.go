package routing

import (
	"net"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/config"
	"github.com/vishvananda/netlink"
)

// TestFormatMPLSInterfacesOperationalStates20436 verifies that
// FormatMPLSInterfaces never unconditionally prints "Up" and accurately
// distinguishes Dataplane unavailable, Not present, Down, Down (not active),
// and Up across kernel link state and live dataplane membership (#20436).
func TestFormatMPLSInterfacesOperationalStates20436(t *testing.T) {
	orig := mplsInterfaceLinkByNameFn
	t.Cleanup(func() { mplsInterfaceLinkByNameFn = orig })

	links := map[string]netlink.Link{
		"ge-0-0-0": &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "ge-0-0-0", Flags: net.FlagUp, OperState: netlink.OperUp}},
		"ge-0-0-1": &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "ge-0-0-1", Flags: 0, OperState: netlink.OperDown}},
		"ge-0-0-2": &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "ge-0-0-2", Flags: net.FlagUp, OperState: netlink.OperUp}},
	}
	mplsInterfaceLinkByNameFn = func(name string) (netlink.Link, error) {
		if l, ok := links[name]; ok {
			return l, nil
		}
		return nil, netlink.LinkNotFoundError{}
	}

	cfg := &config.Config{
		Protocols: config.ProtocolsConfig{
			MPLS: &config.MPLSConfig{
				Interfaces: []string{"ge-0/0/0.0", "ge-0/0/1.0", "ge-0/0/2.0", "ge-0/0/3.0"},
			},
		},
	}

	// 1. Live dataplane unavailable (nil): NO row may print "Up".
	unavail := FormatMPLSInterfaces(cfg, nil)
	for _, line := range strings.Split(unavail, "\n") {
		if strings.HasPrefix(line, "  ge-0/0/") {
			if !strings.Contains(line, "Dataplane unavailable") || strings.Contains(line, " Up") {
				t.Fatalf("nil live status row = %q, want Dataplane unavailable (never Up)", line)
			}
		}
	}

	// 2. Live dataplane fetched with ge-0/0/0.0 and ge-0/0/1.0 active:
	//    - ge-0/0/0.0: kernel up + in live -> Up
	//    - ge-0/0/1.0: kernel down + in live -> Down
	//    - ge-0/0/2.0: kernel up + NOT in live -> Down (not active)
	//    - ge-0/0/3.0: kernel missing -> Not present
	liveOut := FormatMPLSInterfaces(cfg, []string{"ge-0/0/0.0", "ge-0/0/1.0"})
	wantByIface := map[string]string{
		"ge-0/0/0.0": "Up",
		"ge-0/0/1.0": "Down",
		"ge-0/0/2.0": "Down (not active)",
		"ge-0/0/3.0": "Not present",
	}
	for iface, wantState := range wantByIface {
		found := false
		for _, line := range strings.Split(liveOut, "\n") {
			if strings.Contains(line, iface) {
				found = true
				fields := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line), iface))
				if fields != wantState {
					t.Fatalf("row for %s = %q (state=%q), want %q\nfull output:\n%s",
						iface, line, fields, wantState, liveOut)
				}
			}
		}
		if !found {
			t.Fatalf("missing row for %s in:\n%s", iface, liveOut)
		}
	}
}

// #20860: FormatMPLSInterfaces must include enabled family-mpls-only units
// when live status is nil or empty, omit disabled interfaces/units, and
// deduplicate dual-configured interfaces.
func TestFormatMPLSInterfacesFamilyOnlyUnits_20860(t *testing.T) {
	orig := mplsInterfaceLinkByNameFn
	t.Cleanup(func() { mplsInterfaceLinkByNameFn = orig })

	mplsInterfaceLinkByNameFn = func(name string) (netlink.Link, error) {
		return &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{
			Name:      name,
			Flags:     net.FlagUp,
			OperState: netlink.OperUp,
		}}, nil
	}

	cfg := &config.Config{
		Interfaces: config.InterfacesConfig{
			Interfaces: map[string]*config.InterfaceConfig{
				"ge-0/0/0": {
					Name: "ge-0/0/0",
					Units: map[int]*config.InterfaceUnit{
						0: {Number: 0, FamilyMPLS: true},
						1: {Number: 1, FamilyMPLS: true, Disable: true},
					},
				},
				"ge-0/0/1": {
					Name:    "ge-0/0/1",
					Disable: true,
					Units: map[int]*config.InterfaceUnit{
						0: {Number: 0, FamilyMPLS: true},
					},
				},
				"ge-0/0/2": {
					Name: "ge-0/0/2",
					Units: map[int]*config.InterfaceUnit{
						0: {Number: 0, FamilyMPLS: true},
					},
				},
			},
		},
		Protocols: config.ProtocolsConfig{
			MPLS: &config.MPLSConfig{
				// ge-0/0/2.0 appears in both family-mpls and protocols mpls: must deduplicate.
				Interfaces: []string{"ge-0/0/2.0"},
			},
		},
	}

	// Nil live status: both enabled units show Dataplane unavailable; disabled absent; no duplicate.
	nilOut := FormatMPLSInterfaces(cfg, nil)
	if strings.Contains(nilOut, "(no MPLS-enabled interfaces)") {
		t.Fatalf("nil live status hid family-mpls-only unit:\n%s", nilOut)
	}
	if strings.Count(nilOut, "ge-0/0/0.0") != 1 || !strings.Contains(nilOut, "Dataplane unavailable") {
		t.Fatalf("family-only unit ge-0/0/0.0 missing or wrong state in nil output:\n%s", nilOut)
	}
	if strings.Count(nilOut, "ge-0/0/2.0") != 1 {
		t.Fatalf("dual-configured ge-0/0/2.0 appeared %d times, want 1:\n%s", strings.Count(nilOut, "ge-0/0/2.0"), nilOut)
	}
	if strings.Contains(nilOut, "ge-0/0/0.1") || strings.Contains(nilOut, "ge-0/0/1.0") {
		t.Fatalf("disabled MPLS unit/interface leaked into output:\n%s", nilOut)
	}

	// Authoritative empty live list: enabled family-only unit shows Down (not active).
	emptyOut := FormatMPLSInterfaces(cfg, []string{})
	if !strings.Contains(emptyOut, "ge-0/0/0.0") || !strings.Contains(emptyOut, "Down (not active)") {
		t.Fatalf("empty live list did not mark family-only unit inactive:\n%s", emptyOut)
	}
}
