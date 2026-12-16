package cli

import (
	"net"
	"path/filepath"
	"strings"
	"testing"
)

// TestShowInterfacesAbsentTaggedVLANNoParentAddrFallback20244 verifies #20244:
// when a tagged VLAN child netdev is absent but its parent netdev exists and
// carries addresses (here real kernel `lo` with 127.0.0.1/8, absent `lo.50`),
// non-terse `show interfaces` must NOT print the parent's addresses under the
// absent tagged VLAN logical unit, while keeping untagged unit 0 and present
// tagged child rendering intact.
func TestShowInterfacesAbsentTaggedVLANNoParentAddrFallback20244(t *testing.T) {
	store := newConfigStore(t, filepath.Join(t.TempDir(), "xpf.conf"))
	if err := store.EnterConfigure(); err != nil {
		t.Fatalf("EnterConfigure: %v", err)
	}
	if err := store.LoadOverride(`
interfaces {
    lo {
        vlan-tagging;
        unit 0 {
            family inet {
                address 127.0.0.1/8;
            }
        }
        unit 50 {
            vlan-id 50;
            family inet {
                address 192.0.2.50/24;
            }
        }
    }
}
security {
    zones {
        security-zone trust {
            interfaces {
                lo.0;
                lo.50;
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

	c := &CLI{store: store}

	t.Run("absent_tagged_child_omits_parent_addresses", func(t *testing.T) {
		out := captureStdout(t, func() {
			if err := c.showInterfaces([]string{"lo"}); err != nil {
				t.Fatalf("showInterfaces(lo): %v", err)
			}
		})

		u50Idx := strings.Index(out, "Logical interface lo.50 VLAN-Tag [ 0x8100.50 ]")
		if u50Idx < 0 {
			t.Fatalf("missing lo.50 section in output:\n%s", out)
		}
		// Extract the lo.50 section up to the next logical unit (if any).
		u50Section := out[u50Idx:]
		if nextIdx := strings.Index(u50Section[1:], "Logical interface "); nextIdx >= 0 {
			u50Section = u50Section[:nextIdx+1]
		}
		if strings.Contains(u50Section, "127.0.0.1") || strings.Contains(u50Section, "::1") {
			t.Fatalf("absent tagged VLAN unit lo.50 leaked parent lo addresses:\n%s", u50Section)
		}

		// Control: untagged unit 0 still shows lo's live kernel address.
		u0Idx := strings.Index(out, "Logical interface lo.0")
		if u0Idx < 0 {
			t.Fatalf("missing lo.0 section in output:\n%s", out)
		}
		u0Section := out[u0Idx:]
		if nextIdx := strings.Index(u0Section[1:], "Logical interface "); nextIdx >= 0 {
			u0Section = u0Section[:nextIdx+1]
		}
		if !strings.Contains(u0Section, "Local: 127.0.0.1/8") {
			t.Fatalf("untagged unit lo.0 missing live address:\n%s", u0Section)
		}
	})

	t.Run("present_tagged_child_renders_own_address", func(t *testing.T) {
		origLookup := terseLookupIface
		t.Cleanup(func() { terseLookupIface = origLookup })
		terseLookupIface = func(name string) (net.Flags, []net.Addr, bool) {
			if name == "lo.50" {
				ip, ipNet, _ := net.ParseCIDR("192.0.2.50/24")
				ipNet.IP = ip
				return net.FlagUp, []net.Addr{ipNet}, true
			}
			return origLookup(name)
		}

		out := captureStdout(t, func() {
			if err := c.showInterfaces([]string{"lo.50"}); err != nil {
				t.Fatalf("showInterfaces(lo.50): %v", err)
			}
		})
		if !strings.Contains(out, "Local: 192.0.2.50/24") {
			t.Fatalf("present tagged child lo.50 missing its own address:\n%s", out)
		}
		if strings.Contains(out, "127.0.0.1") {
			t.Fatalf("present tagged child lo.50 unexpectedly included parent address:\n%s", out)
		}
	})
}
