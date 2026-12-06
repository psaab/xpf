package daemon

import (
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/ipsec"
)

// #19562 end-to-end HA attribution, re-initiation, and demotion sweep checks:
//   - Cross-RG gateway-vs-child collision (hq-dc on RG1 vs child hq-dc on RG2)
//     must fail strict commit, and on a tolerant/peer-synced load stays
//     fail-closed (excluded from single-RG re-initiate and demotion sweep).
//   - Inverse non-colliding named-gateway config (a-b+c on g1/RG1 vs a+b on
//     g2/RG2) must commit strict-clean and attribute cleanly per RG for both
//     re-initiation and demotion sweep.
//   - Same-RG tolerant-loaded gateway-vs-child collision must terminate the
//     IKE SA owning child hq-dc (gw-hq), not dc1's IKE hq-dc first.

func TestIPsecGatewayChildCollisionHAEndToEnd19562(t *testing.T) {
	collidingLines := append(append([]string{}, clusterTwoRethIPsec9511...),
		"set security ike gateway hq-dc address 198.51.100.10",
		"set security ike gateway hq-dc external-interface reth1.0",
		"set security ike gateway gw-hq address 198.51.100.11",
		"set security ike gateway gw-hq external-interface reth2.0",
		"set security ipsec vpn dc1 ike gateway hq-dc",
		"set security ipsec vpn dc1 pre-shared-key secret-dc1",
		"set security ipsec vpn dc1 bind-interface st0",
		"set security ipsec vpn hq ike gateway gw-hq",
		"set security ipsec vpn hq pre-shared-key secret-hq",
		"set security ipsec vpn hq bind-interface st1",
		"set security ipsec vpn hq traffic-selector dc local-ip 10.1.0.0/24",
		"set security ipsec vpn hq traffic-selector dc remote-ip 10.9.1.0/24",
	)

	tree := &config.ConfigTree{}
	for _, cmd := range collidingLines {
		path, err := config.ParseSetCommand(cmd)
		if err != nil {
			t.Fatalf("ParseSetCommand(%q): %v", cmd, err)
		}
		if err := tree.SetPath(path); err != nil {
			t.Fatalf("SetPath(%q): %v", cmd, err)
		}
	}
	if _, err := config.CompileConfig(tree); err == nil {
		t.Fatal("#19562: strict commit must reject cross-RG gateway hq-dc vs child hq-dc collision")
	} else if !strings.Contains(err.Error(), `"hq-dc"`) {
		t.Fatalf("#19562: strict commit error must name \"hq-dc\", got: %v", err)
	}

	// On tolerant/peer-synced load, attribution remains fail-closed across RG1/RG2.
	store := syncedStore9511(t, collidingLines)
	cfg := store.ActiveConfig()
	idx := ipsecSANameIndex(cfg)
	if got := idx.VPNs("hq-dc"); !reflect.DeepEqual(got, []string{"dc1", "hq"}) {
		t.Fatalf("FIXTURE: BuildSANameIndex[hq-dc] = %v, want [dc1 hq]", got)
	}
	if rgs := ipsecConnRedundancyGroups(cfg, idx, "hq-dc"); !reflect.DeepEqual(rgs, []int{1, 2}) {
		t.Fatalf("ipsecConnRedundancyGroups(hq-dc) = %v, want [1 2]", rgs)
	}
	dRG1 := &Daemon{cluster: clusterOwning9511(t, store, 1), store: store}
	if got := dRG1.ipsecSAsToReinitiateForRG([]string{"dc1", "hq-dc"}, 1); !reflect.DeepEqual(got, []string{"dc1"}) {
		t.Fatalf("RG1 takeover must re-initiate only dc1 (hq-dc ambiguous across RG1/RG2), got %v", got)
	}
	if got := dRG1.ipsecSAsForRG([]string{"dc1", "hq-dc"}, 1); !reflect.DeepEqual(got, []string{"dc1"}) {
		t.Fatalf("RG1 demotion sweep must include only dc1, got %v", got)
	}
	dRG2 := &Daemon{cluster: clusterOwning9511(t, store, 2), store: store}
	if got := dRG2.ipsecSAsToReinitiateForRG([]string{"dc1", "hq-dc"}, 2); len(got) != 0 {
		t.Fatalf("RG2 takeover must exclude ambiguous hq-dc, got %v", got)
	}
	if got := dRG2.ipsecSAsForRG([]string{"dc1", "hq-dc"}, 2); len(got) != 0 {
		t.Fatalf("RG2 demotion sweep must exclude ambiguous hq-dc, got %v", got)
	}
}

func TestIPsecNamedGatewayInverseNonCollisionHA19562(t *testing.T) {
	// Inverse drift: named-gateway VPN a-b (selector c, RG1) beside VPN a
	// (selector b, RG2) has zero SA-name collisions and must commit strict-clean
	// and attribute cleanly to RG1 and RG2.
	lines := append(append([]string{}, clusterTwoRethIPsec9511...),
		"set security ike gateway g1 address 198.51.100.20",
		"set security ike gateway g1 external-interface reth1.0",
		"set security ike gateway g2 address 198.51.100.21",
		"set security ike gateway g2 external-interface reth2.0",
		"set security ipsec vpn a-b ike gateway g1",
		"set security ipsec vpn a-b pre-shared-key secret-ab",
		"set security ipsec vpn a-b bind-interface st0",
		"set security ipsec vpn a-b traffic-selector c local-ip 10.1.0.0/24",
		"set security ipsec vpn a-b traffic-selector c remote-ip 10.9.1.0/24",
		"set security ipsec vpn a ike gateway g2",
		"set security ipsec vpn a pre-shared-key secret-a",
		"set security ipsec vpn a bind-interface st1",
		"set security ipsec vpn a traffic-selector b local-ip 10.2.0.0/24",
		"set security ipsec vpn a traffic-selector b remote-ip 10.9.2.0/24",
	)
	store := testStoreWithSetConfig(t, lines)
	cfg := store.ActiveConfig()
	idx := ipsecSANameIndex(cfg)
	if got := idx.VPNs("a-b"); !reflect.DeepEqual(got, []string{"a"}) {
		t.Fatalf("idx.VPNs(a-b) = %v, want [a]", got)
	}
	if got := idx.VPNs("a-b-c"); !reflect.DeepEqual(got, []string{"a-b"}) {
		t.Fatalf("idx.VPNs(a-b-c) = %v, want [a-b]", got)
	}
	dRG1 := &Daemon{cluster: clusterOwning9511(t, store, 1), store: store}
	if got := dRG1.ipsecSAsToReinitiateForRG([]string{"a-b", "a-b-c"}, 1); !reflect.DeepEqual(got, []string{"a-b-c"}) {
		t.Fatalf("RG1 takeover = %v, want [a-b-c]", got)
	}
	dRG2 := &Daemon{cluster: clusterOwning9511(t, store, 2), store: store}
	if got := dRG2.ipsecSAsToReinitiateForRG([]string{"a-b", "a-b-c"}, 2); !reflect.DeepEqual(got, []string{"a-b"}) {
		t.Fatalf("RG2 takeover = %v, want [a-b]", got)
	}
	if got := dRG2.ipsecSAsForRG([]string{"a-b", "a-b-c"}, 2); !reflect.DeepEqual(got, []string{"a-b"}) {
		t.Fatalf("RG2 demotion sweep = %v, want [a-b]", got)
	}
}

func TestIPsecSharedGatewayNoFalseCollisionAndCleanHA19562(t *testing.T) {
	// CONTROL (#15024 + #19562): two VPNs intentionally sharing one defined
	// gateway object on RG1 must commit strict-clean, report zero real
	// collisions via CollisionsFor, and attribute both children and the
	// shared gateway IKE name strictly to RG1.
	lines := append(append([]string{}, clusterTwoRethIPsec9511...),
		"set security ipsec vpn sh1 ike gateway gw-rg1",
		"set security ipsec vpn sh1 pre-shared-key shared-secret",
		"set security ipsec vpn sh1 bind-interface st0",
		"set security ipsec vpn sh1 traffic-selector lan local-ip 10.1.0.0/24",
		"set security ipsec vpn sh1 traffic-selector lan remote-ip 10.9.1.0/24",
		"set security ipsec vpn sh2 ike gateway gw-rg1",
		"set security ipsec vpn sh2 pre-shared-key shared-secret",
		"set security ipsec vpn sh2 bind-interface st1",
		"set security ipsec vpn sh2 traffic-selector dmz local-ip 10.2.0.0/24",
		"set security ipsec vpn sh2 traffic-selector dmz remote-ip 10.9.2.0/24",
	)
	store := testStoreWithSetConfig(t, lines)
	cfg := store.ActiveConfig()
	idx := ipsecSANameIndex(cfg)
	if got := idx.VPNs("gw-rg1"); !reflect.DeepEqual(got, []string{"sh1", "sh2"}) {
		t.Fatalf("idx.VPNs(gw-rg1) = %v, want [sh1 sh2]", got)
	}
	if coll := idx.CollisionsFor(&cfg.Security.IPsec); len(coll) != 0 {
		t.Fatalf("shared gateway must have zero CollisionsFor, got %v", coll)
	}
	for _, sa := range []string{"gw-rg1", "sh1-lan", "sh2-dmz"} {
		if rgs := ipsecConnRedundancyGroups(cfg, idx, sa); !reflect.DeepEqual(rgs, []int{1}) {
			t.Errorf("ipsecConnRedundancyGroups(%q) = %v, want [1]", sa, rgs)
		}
	}
	dRG1 := &Daemon{cluster: clusterOwning9511(t, store, 1), store: store}
	if got := dRG1.ipsecSAsToReinitiateForRG([]string{"sh1-lan", "sh2-dmz"}, 1); !reflect.DeepEqual(got, []string{"sh1-lan", "sh2-dmz"}) {
		t.Fatalf("RG1 takeover = %v, want [sh1-lan sh2-dmz]", got)
	}
	if got := dRG1.ipsecSAsForRG([]string{"gw-rg1", "sh1-lan", "sh2-dmz"}, 1); !reflect.DeepEqual(got, []string{"gw-rg1", "sh1-lan", "sh2-dmz"}) {
		t.Fatalf("RG1 demotion sweep = %v, want [gw-rg1 sh1-lan sh2-dmz]", got)
	}
}

func TestIPsecSameRGDemotionSweepTerminatesMatchingChildIKE19562(t *testing.T) {
	// Tolerant-loaded same-RG collision: gateway hq-dc (dc1) and gateway gw-hq
	// (hq selector dc -> child hq-dc) both anchored on RG1. Demoting RG1 when
	// only hq-dc is swept (e.g., live names list hq-dc) must terminate IKE gw-hq,
	// not dc1's IKE hq-dc.
	lines := append(append([]string{}, clusterTwoRethIPsec9511...),
		"set security ike gateway hq-dc address 198.51.100.10",
		"set security ike gateway hq-dc external-interface reth1.0",
		"set security ike gateway gw-hq address 198.51.100.11",
		"set security ike gateway gw-hq external-interface reth1.0",
		"set security ipsec vpn dc1 ike gateway hq-dc",
		"set security ipsec vpn dc1 pre-shared-key secret-dc1",
		"set security ipsec vpn dc1 bind-interface st0",
		"set security ipsec vpn hq ike gateway gw-hq",
		"set security ipsec vpn hq pre-shared-key secret-hq",
		"set security ipsec vpn hq bind-interface st1",
		"set security ipsec vpn hq traffic-selector dc local-ip 10.1.0.0/24",
		"set security ipsec vpn hq traffic-selector dc remote-ip 10.9.1.0/24",
	)
	store := syncedStore9511(t, lines)
	cm := clusterOwning9511(t, store, 0) // RG1 demoted (secondary)

	const listOutput = `hq-dc: #1, ESTABLISHED, IKEv2, 1111111111111111_i* 2222222222222222_r
  local  '10.0.1.1' @ 10.0.1.1[500]
  remote '198.51.100.10' @ 198.51.100.10[500]
  dc1: #1, reqid 1, INSTALLED, TUNNEL, ESP:AES_CBC-256/HMAC_SHA2_256_128
gw-hq: #2, ESTABLISHED, IKEv2, 3333333333333333_i* 4444444444444444_r
  local  '10.0.1.1' @ 10.0.1.1[500]
  remote '198.51.100.11' @ 198.51.100.11[500]
  hq-dc: #2, reqid 2, INSTALLED, TUNNEL, ESP:AES_CBC-256/HMAC_SHA2_256_128
`
	var mu sync.Mutex
	var terminatedIKEs []string
	m := ipsec.NewWithConfigDir(t.TempDir())
	m.SetSwanctlForTesting(func(args ...string) ([]byte, error) {
		switch args[0] {
		case "--list-sas":
			return []byte(listOutput), nil
		case "--terminate":
			mu.Lock()
			for i := 0; i+1 < len(args); i++ {
				if args[i] == "--ike" {
					terminatedIKEs = append(terminatedIKEs, args[i+1])
				}
			}
			mu.Unlock()
			return nil, nil
		default:
			return nil, nil
		}
	})

	d := &Daemon{
		cluster: cm,
		store:   store,
		ipsec:   m,
	}
	epoch := d.bumpIPsecRGOwnershipEpoch(1)
	d.terminateDemotedRGIPsecSAs(1, epoch)

	mu.Lock()
	got := append([]string(nil), terminatedIKEs...)
	mu.Unlock()
	want := []string{"hq-dc", "gw-hq"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("#19562: same-RG demotion sweep terminated IKEs %v, want %v (pre-fix kills hq-dc twice and leaves gw-hq stale)", got, want)
	}
}
