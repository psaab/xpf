package userspace

import (
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/config"
)

// TestDNATSnapshotSuppressesCrossFamilyEntries20218 proves #20218 tolerant and
// runtime feed defense in depth: buildDestinationNATSnapshotsWithFeeds must
// suppress any destination entry whose address family disagrees with the
// target pool's family while retaining same-family entries.
func TestDNATSnapshotSuppressesCrossFamilyEntries20218(t *testing.T) {
	compileLenient := func(t *testing.T, cmds []string) *config.Config {
		t.Helper()
		tree := &config.ConfigTree{}
		for _, cmd := range cmds {
			if err := tree.SetPath(strings.Fields(cmd)[1:]); err != nil {
				t.Fatalf("SetPath(%q): %v", cmd, err)
			}
		}
		cfg, err := config.CompileConfigLenient(tree)
		if err != nil {
			t.Fatalf("CompileConfigLenient: %v", err)
		}
		return cfg
	}

	t.Run("lenient-v6-name-with-v4-pool-suppressed", func(t *testing.T) {
		cfg := compileLenient(t, []string{
			"set security zones security-zone untrust",
			"set security address-book global address vip6 2001:db8::1/128",
			"set security nat destination pool dp4 address 10.0.0.5/32",
			"set security nat destination rule-set rs1 from zone untrust",
			"set security nat destination rule-set rs1 rule r1 match destination-address-name vip6",
			"set security nat destination rule-set rs1 rule r1 then destination-nat pool dp4",
		})
		snaps := buildDestinationNATSnapshotsWithFeeds(cfg, nil, nil)
		if len(snaps) != 0 {
			t.Fatalf("cross-family DNAT entry must be suppressed, got %+v", snaps)
		}
	})

	t.Run("dual-family-feed-retains-only-pool-family", func(t *testing.T) {
		cfg := compileLenient(t, []string{
			"set security zones security-zone untrust",
			"set security dynamic-address feed-server fs url https://feeds.example.invalid/list.txt",
			"set security dynamic-address address-name feed-vips profile fs",
			"set security nat destination pool dp4 address 10.0.0.5/32",
			"set security nat destination rule-set rs1 from zone untrust",
			"set security nat destination rule-set rs1 rule r1 match destination-address-name feed-vips",
			"set security nat destination rule-set rs1 rule r1 then destination-nat pool dp4",
		})
		overlay := map[string][]string{
			"feed-vips": {"203.0.113.10/32", "2001:db8::10/128"},
		}
		snaps := buildDestinationNATSnapshotsWithFeeds(cfg, nil, overlay)
		if len(snaps) != 1 || snaps[0].DestinationAddress != "203.0.113.10" {
			t.Fatalf("expected only matching IPv4 DNAT snapshot, got %+v", snaps)
		}
	})
}
