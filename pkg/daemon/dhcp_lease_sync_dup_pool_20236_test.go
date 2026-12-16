package daemon

import (
	"testing"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/dhcpserver"
)

// TestDHCPLeaseScopeAuthoritiesDeduplicatesTolerantDuplicatePools20236 pins
// that tolerant configs with duplicate pool subnets in the same RG (within one
// group or across groups) emit a single canonical LeaseScopeAuthority per
// (family, rgID, cidr) so both dhcpLeaseAuthorityScopesMatchCurrent and the
// peer SessionSync receiver accept the snapshot.
func TestDHCPLeaseScopeAuthoritiesDeduplicatesTolerantDuplicatePools20236(t *testing.T) {
	cfg := &config.Config{
		Interfaces: config.InterfacesConfig{
			Interfaces: map[string]*config.InterfaceConfig{
				"reth1": {Name: "reth1", RedundancyGroup: 1},
				"reth2": {Name: "reth2", RedundancyGroup: 2},
			},
		},
		System: config.SystemConfig{
			DHCPServer: config.DHCPServerConfig{
				DHCPLocalServer: &config.DHCPLocalServerConfig{
					Groups: map[string]*config.DHCPServerGroup{
						"g1": {
							Interfaces: []string{"reth1.0"},
							Pools: []*config.DHCPPool{
								{Name: "p1", Subnet: "10.0.2.0/24"},
								{Name: "p2", Subnet: "10.0.2.1/24"}, // same canonical CIDR in same group
							},
						},
						"g2": {
							Interfaces: []string{"reth1.0"},
							Pools: []*config.DHCPPool{
								{Name: "p3", Subnet: "10.0.2.0/24"}, // same RG+CIDR in another group
							},
						},
						"g3": {
							Interfaces: []string{"reth2.0"},
							Pools: []*config.DHCPPool{
								{Name: "p4", Subnet: "10.0.2.0/24"}, // distinct RG keeps its own scope
							},
						},
					},
				},
			},
		},
	}

	scopes := dhcpLeaseScopeAuthorities(cfg, 4, 7, true, map[int]bool{1: true, 2: false})
	if len(scopes) != 2 {
		t.Fatalf("expected 2 deduplicated scopes (RG1 + RG2), got %+v", scopes)
	}
	if scopes[0] != (dhcpserver.LeaseScopeAuthority{Family: 4, CIDR: "10.0.2.0/24", RGID: 1, Generation: 7, Served: true, Applied: true}) {
		t.Fatalf("scope[0] = %+v, want RG1 served+applied", scopes[0])
	}
	if scopes[1] != (dhcpserver.LeaseScopeAuthority{Family: 4, CIDR: "10.0.2.0/24", RGID: 2, Generation: 7, Served: false, Applied: true}) {
		t.Fatalf("scope[1] = %+v, want RG2 unserved+applied", scopes[1])
	}
	if !dhcpLeaseAuthorityScopesMatchCurrent(scopes, scopes, 4, 7) {
		t.Fatal("deduplicated scopes must match themselves in dhcpLeaseAuthorityScopesMatchCurrent")
	}
}
