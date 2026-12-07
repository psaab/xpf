package frr

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/config"
)

// #19444 render-side tests covering G02-R1-F1 (IPv4-mapped IPv6 render belts),
// H30-R2-F4 (BGP neighbor canonical IP duplicate belt in ApplyFull), and
// FL10-R5-F2 (RIP cross-spelled contested interface parity).

func TestRenderBeltsRefuseIPv4MappedLiteralsAllSixLeaves19444(t *testing.T) {
	mapped := []string{"::ffff:10.0.0.1", "::ffff:0a00:0001"}
	m := New()

	for _, bad := range append(append([]string{}, mapped...), "::FFFF:10.0.0.1", "::ffff:10.0.0.1%eth0") {
		t.Run("direct-belts/"+bad, func(t *testing.T) {
			if validRouterID(bad) {
				t.Errorf("validRouterID(%q) = true, want false", bad)
			}
			if validClusterID(bad) {
				t.Errorf("validClusterID(%q) = true, want false", bad)
			}
		})
	}
	for _, bad := range mapped {

		t.Run("render-leaves/"+bad, func(t *testing.T) {
			// Leaves 2, 3, 4, 5, 6 directly via generateProtocols:
			// OSPF router-id (both router ospf stanzas), OSPFv3 router-id,
			// BGP router-id, BGP cluster-id, OSPF virtual-link neighbor.
			ospf := &config.OSPFConfig{
				RouterID: bad,
				Areas: []*config.OSPFArea{{
					ID: "0.0.0.1",
					Interfaces: []*config.OSPFInterface{
						{Name: "ge-0-0-0"},
					},
					VirtualLinks: []*config.OSPFVirtualLink{
						{NeighborID: bad, TransitArea: "0.0.0.1"},
						// Keep one valid VL so the trailing router ospf stanza
						// also renders and exercises its validRouterID guard.
						{NeighborID: "10.0.0.2", TransitArea: "0.0.0.1"},
					},
				}},
			}
			ospfv3 := &config.OSPFv3Config{RouterID: bad}
			bgp := &config.BGPConfig{
				LocalAS:   65001,
				RouterID:  bad,
				ClusterID: bad,
				Neighbors: []*config.BGPNeighbor{
					{Address: "10.0.3.1", PeerAS: 65002, FamilyInet: true},
				},
			}
			got := m.generateProtocols(ospf, ospfv3, bgp, nil, nil, "", 0, nil, nil)
			for _, forbidden := range []string{
				"ospf router-id " + bad,
				"ospf6 router-id " + bad,
				"bgp router-id " + bad,
				"bgp cluster-id " + bad,
				"virtual-link " + bad,
			} {
				if strings.Contains(got, forbidden) {
					t.Errorf("renderer emitted IPv4-mapped literal %q:\n%s", forbidden, got)
				}
			}
			// Positive control: the valid virtual-link still renders.
			if !strings.Contains(got, " area 0.0.0.1 virtual-link 10.0.0.2\n") {
				t.Errorf("valid virtual-link dropped:\n%s", got)
			}
		})

		t.Run("inherited-routing-options-router-id/"+bad, func(t *testing.T) {
			// Leaf 1: routing-options router-id compiled leniently and
			// inherited into OSPF, OSPFv3, and BGP must be omitted everywhere.
			tree := &config.ConfigTree{}
			for _, cmd := range []string{
				"set routing-options router-id " + bad,
				"set protocols ospf area 0.0.0.0 interface ge-0/0/0.0",
				"set protocols ospf3 area 0.0.0.0 interface ge-0/0/0.0",
				"set protocols bgp local-as 65001",
				"set protocols bgp group EXT neighbor 10.0.3.1 peer-as 65002",
			} {
				path, err := config.ParseSetCommand(cmd)
				if err != nil {
					t.Fatalf("ParseSetCommand(%q): %v", cmd, err)
				}
				if err := tree.SetPath(path); err != nil {
					t.Fatalf("SetPath(%q): %v", cmd, err)
				}
			}
			cfg, err := config.CompileConfigLenient(tree)
			if err != nil {
				t.Fatalf("CompileConfigLenient: %v", err)
			}
			got := m.buildManagedSection(&FullConfig{
				OSPF:   cfg.Protocols.OSPF,
				OSPFv3: cfg.Protocols.OSPFv3,
				BGP:    cfg.Protocols.BGP,
			})
			if strings.Contains(got, bad) {
				t.Errorf("inherited IPv4-mapped routing-options router-id %q leaked into frr.conf:\n%s", bad, got)
			}
		})

		t.Run("lenient-compiled-cluster-id-and-virtual-link/"+bad, func(t *testing.T) {
			// End-to-end lenient compile -> FRR render check for bgp cluster-id
			// and ospf virtual-link neighbor carrying IPv4-mapped IPv6 literals.
			tree := &config.ConfigTree{}
			for _, cmd := range []string{
				"set protocols bgp local-as 65001",
				"set protocols bgp cluster-id " + bad,
				"set protocols bgp group EXT neighbor 10.0.3.1 peer-as 65002",
				"set protocols ospf area 0.0.0.1 interface ge-0/0/0.0",
				"set protocols ospf area 0.0.0.1 virtual-link " + bad + " transit-area 0.0.0.1",
			} {
				path, err := config.ParseSetCommand(cmd)
				if err != nil {
					t.Fatalf("ParseSetCommand(%q): %v", cmd, err)
				}
				if err := tree.SetPath(path); err != nil {
					t.Fatalf("SetPath(%q): %v", cmd, err)
				}
			}
			cfg, err := config.CompileConfigLenient(tree)
			if err != nil {
				t.Fatalf("CompileConfigLenient: %v", err)
			}
			got := m.buildManagedSection(&FullConfig{
				OSPF:           cfg.Protocols.OSPF,
				BGP:            cfg.Protocols.BGP,
				IfNameResolver: cfg.ResolveKernelIfName,
			})
			if strings.Contains(got, bad) {
				t.Errorf("leniently-loaded IPv4-mapped cluster-id/virtual-link %q leaked into frr.conf:\n%s", bad, got)
			}
		})
	}

	// Positive control: valid dotted-quad IPv4 values render on every leaf.
	t.Run("positive-controls", func(t *testing.T) {
		ospf := &config.OSPFConfig{
			RouterID: "10.0.0.1",
			Areas: []*config.OSPFArea{{
				ID:           "0.0.0.1",
				Interfaces:   []*config.OSPFInterface{{Name: "ge-0-0-0"}},
				VirtualLinks: []*config.OSPFVirtualLink{{NeighborID: "10.0.0.2", TransitArea: "0.0.0.1"}},
			}},
		}
		ospfv3 := &config.OSPFv3Config{RouterID: "10.0.0.1"}
		bgp := &config.BGPConfig{
			LocalAS:   65001,
			RouterID:  "10.0.0.1",
			ClusterID: "10.0.0.1",
			Neighbors: []*config.BGPNeighbor{{Address: "10.0.3.1", PeerAS: 65002, FamilyInet: true}},
		}
		got := m.generateProtocols(ospf, ospfv3, bgp, nil, nil, "", 0, nil, nil)
		for _, want := range []string{
			" ospf router-id 10.0.0.1\n",
			" ospf6 router-id 10.0.0.1\n",
			" bgp router-id 10.0.0.1\n",
			" bgp cluster-id 10.0.0.1\n",
			" area 0.0.0.1 virtual-link 10.0.0.2\n",
		} {
			if !strings.Contains(got, want) {
				t.Errorf("valid line %q missing:\n%s", want, got)
			}
		}
	})
}

func TestApplyFullRejectsCanonicalIPv6DuplicateBGPNeighbors19444(t *testing.T) {
	cases := []struct {
		name       string
		a, b       string
		canon      string
		inInstance bool
	}{
		{"uppercase", "2001:db8::1", "2001:DB8::1", "2001:db8::1", false},
		{"leading-zeros", "2001:db8::1", "2001:0db8::0001", "2001:db8::1", false},
		{"uncompressed-zero", "2001:db8::1", "2001:db8:0::1", "2001:db8::1", false},
		{"mapped-hex-vs-dotted", "::ffff:192.0.2.9", "::ffff:c000:209", "::ffff:192.0.2.9", false},
		{"routing-instance-uppercase", "2001:db8::1", "2001:DB8::1", "2001:db8::1", true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			confPath := filepath.Join(t.TempDir(), "frr.conf")
			if err := os.WriteFile(confPath, []byte("log syslog informational\n"), 0644); err != nil {
				t.Fatal(err)
			}
			m := &Manager{frrConf: confPath, exec: &fakeExecutor{}}
			lastGoodFC := &FullConfig{BGP: &config.BGPConfig{
				LocalAS:   64512,
				Neighbors: []*config.BGPNeighbor{{Address: "198.51.100.1", PeerAS: 64513, FamilyInet: true}},
			}}
			if err := m.ApplyFull(lastGoodFC); err != nil {
				t.Fatalf("ApplyFull(last-good): %v", err)
			}
			lastGood, err := os.ReadFile(confPath)
			if err != nil {
				t.Fatal(err)
			}

			bgp := &config.BGPConfig{
				LocalAS: 65000,
				Neighbors: []*config.BGPNeighbor{
					{Address: tc.a, PeerAS: 65001, FamilyInet6: true, GroupName: "blue", AuthPassword: config.NewSecret("secretA")},
					{Address: tc.b, PeerAS: 65002, FamilyInet6: true, GroupName: "red", AuthPassword: config.NewSecret("secretB")},
				},
			}
			fc := &FullConfig{BGP: bgp}
			if tc.inInstance {
				fc.BGP = nil
				fc.Instances = []InstanceConfig{{Name: "tenant", VRFName: "vrf-tenant", BGP: bgp}}
			}

			err = m.ApplyFull(fc)
			if err == nil {
				t.Fatalf("ApplyFull accepted cross-group IPv6 spelling duplicate %s vs %s", tc.a, tc.b)
			}
			for _, want := range []string{tc.a, tc.b, tc.canon, "blue", "red"} {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("error %q missing %q", err.Error(), want)
				}
			}
			got, readErr := os.ReadFile(confPath)
			if readErr != nil {
				t.Fatal(readErr)
			}
			if string(got) != string(lastGood) {
				t.Fatalf("failed ApplyFull mutated last-good frr.conf")
			}
		})
	}

	// Positive control: same IPv6 peer with different spellings across
	// DIFFERENT routing instances must render cleanly in both VRFs.
	t.Run("same-peer-different-instances-allowed", func(t *testing.T) {
		confPath := filepath.Join(t.TempDir(), "frr.conf")
		if err := os.WriteFile(confPath, []byte("log syslog informational\n"), 0644); err != nil {
			t.Fatal(err)
		}
		m := &Manager{frrConf: confPath, exec: &fakeExecutor{}}
		fc := &FullConfig{
			BGP: &config.BGPConfig{
				LocalAS:   65000,
				Neighbors: []*config.BGPNeighbor{{Address: "2001:db8::1", PeerAS: 65001, FamilyInet6: true, GroupName: "blue"}},
			},
			Instances: []InstanceConfig{{
				Name:    "tenant",
				VRFName: "vrf-tenant",
				BGP: &config.BGPConfig{
					LocalAS:   65000,
					Neighbors: []*config.BGPNeighbor{{Address: "2001:DB8::1", PeerAS: 65002, FamilyInet6: true, GroupName: "red"}},
				},
			}},
		}
		if err := m.ApplyFull(fc); err != nil {
			t.Fatalf("ApplyFull rejected distinct-instance IPv6 spellings: %v", err)
		}
	})
}

func TestRIPCrossSpelledConflictLenientWithheldAtRender19444(t *testing.T) {
	tree := &config.ConfigTree{}
	for _, cmd := range []string{
		"set interfaces ge-0/0/1 unit 0 family inet address 10.0.1.1/24",
		"set interfaces ge-0/0/2 unit 0 family inet address 10.0.2.1/24",
		"set policy-options policy-statement P1 term t1 from route-filter 0.0.0.0/0 exact",
		"set policy-options policy-statement P1 term t1 then accept",
		"set policy-options policy-statement P2 term t1 from route-filter 192.168.50.0/24 exact",
		"set policy-options policy-statement P2 term t1 then accept",
		"set protocols rip group CUSTOMERS export P1",
		"set protocols rip group CUSTOMERS neighbor ge-0/0/1.0",
		"set protocols rip group CORE export P2",
		"set protocols rip group CORE neighbor ge-0-0-1.0",
		"set protocols rip group CORE neighbor ge-0/0/2.0",
	} {
		path, err := config.ParseSetCommand(cmd)
		if err != nil {
			t.Fatalf("ParseSetCommand(%q): %v", cmd, err)
		}
		if err := tree.SetPath(path); err != nil {
			t.Fatalf("SetPath(%q): %v", cmd, err)
		}
	}
	// Strict must reject; lenient boots with warning and renderer withholds ge-0-0-1.
	if _, err := config.CompileConfig(tree); err == nil {
		t.Fatal("CompileConfig accepted cross-spelled RIP multi-group export conflict")
	}
	cfg, err := config.CompileConfigLenient(tree)
	if err != nil {
		t.Fatalf("CompileConfigLenient: %v", err)
	}
	got := New().buildManagedSection(&FullConfig{
		RIP:            cfg.Protocols.RIP,
		PolicyOptions:  &cfg.PolicyOptions,
		IfNameResolver: cfg.ResolveKernelIfName,
	})
	if strings.Contains(got, "network ge-0-0-1\n") {
		t.Errorf("contested cross-spelled device ge-0-0-1 must be withheld on lenient render:\n%s", got)
	}
	if !strings.Contains(got, "network ge-0-0-2\n") {
		t.Errorf("uncontested device ge-0-0-2 must stay enrolled:\n%s", got)
	}
}
