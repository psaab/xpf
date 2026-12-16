package cluster

import (
	"errors"
	"net"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/config"
)

// TestDuplicateIdentityWatcherArmsOnVLANTaggedAndAliasedControl20542 pins
// #20542: a VLAN-tagged control unit (e.g. ge-0/0/0.100) carries its control
// address on the VLAN netdev (<base>.<vlan>), not on the parent device.
// Stripping every numeric suffix caused duplicateIdentityBroadcastAddr to miss
// and silently disarm the duplicate-identity beacon on tagged control links.
//
// Fail-on-revert: stripping non-zero numeric suffixes in
// duplicateIdentityKernelName or ignoring SetHeartbeatControlKernelNameFunc
// sends lookups to "ge-0-0-0", fails with "no such device", and leaves
// prepareDuplicateIdentityWatcher returning nil.
func TestDuplicateIdentityWatcherArmsOnVLANTaggedAndAliasedControl20542(t *testing.T) {
	t.Cleanup(SetStateDirForTesting(t.TempDir()))

	const testLocalIP = "127.0.0.1"
	const testBroadcast = "127.0.0.255"

	cases := []struct {
		name           string
		authored       string
		resolver       func(string) string
		expectedKernel string
	}{
		{
			name:           "vlan_tagged_without_resolver",
			authored:       "ge-0/0/0.100",
			expectedKernel: "ge-0-0-0.100",
		},
		{
			name:     "vlan_tagged_distinct_vlan_id_via_resolver",
			authored: "ge-0/0/0.100",
			resolver: func(ref string) string {
				if ref == "ge-0/0/0.100" {
					return "ge-0-0-0.200"
				}
				return ref
			},
			expectedKernel: "ge-0-0-0.200",
		},
		{
			name:     "device_map_alias_via_resolver",
			authored: "em0.0",
			resolver: func(ref string) string {
				if ref == "em0.0" {
					return "enp1s0"
				}
				return ref
			},
			expectedKernel: "enp1s0",
		},
		{
			name:     "declared_dotted_zero_preserved_via_resolver",
			authored: "ctrl.0",
			resolver: func(ref string) string {
				if ref == "ctrl.0" {
					return "ctrl.0"
				}
				return ref
			},
			expectedKernel: "ctrl.0",
		},
		{
			name:           "untagged_unit_zero_without_resolver",
			authored:       "ge-0/0/0.0",
			expectedKernel: "ge-0-0-0",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var lookedUp []string
			prev := duplicateIdentityInterfaceByName
			t.Cleanup(func() { duplicateIdentityInterfaceByName = prev })
			duplicateIdentityInterfaceByName = func(kernelName string) ([]net.Addr, error) {
				lookedUp = append(lookedUp, kernelName)
				if kernelName != tc.expectedKernel {
					return nil, errors.New("no such device")
				}
				return []net.Addr{&net.IPNet{
					IP:   net.ParseIP(testLocalIP),
					Mask: net.CIDRMask(24, 32),
				}}, nil
			}

			m := NewManager(0, 1)
			m.UpdateConfig(&config.ClusterConfig{
				ControlInterface:   tc.authored,
				ControlLinkAuthKey: config.NewSecret("dupaddr-test-psk-20542"),
			})
			if tc.resolver != nil {
				m.SetHeartbeatControlKernelNameFunc(tc.resolver)
			}

			w := prepareDuplicateIdentityWatcher(m, tc.authored, testLocalIP, "", time.Second)
			if w == nil {
				t.Fatalf("prepareDuplicateIdentityWatcher(%q) = nil, want armed watcher (lookups=%v)",
					tc.authored, lookedUp)
			}
			defer w.stop()

			if len(lookedUp) != 1 || lookedUp[0] != tc.expectedKernel {
				t.Fatalf("kernel lookups = %v, want [%s]", lookedUp, tc.expectedKernel)
			}
			if w.broadcast == nil || w.broadcast.IP.String() != testBroadcast {
				t.Fatalf("watcher broadcast = %v, want %s", w.broadcast, testBroadcast)
			}
		})
	}
}
