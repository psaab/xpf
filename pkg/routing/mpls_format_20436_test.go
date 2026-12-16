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
