package ipsec

import (
	"fmt"
	"reflect"
	"sort"
	"testing"

	"github.com/psaab/xpf/pkg/config"
)

// #9624/#19562 DRIFT GUARD. The pkg/config commit gate derives SA names and
// collisions through IPsecConfig.SANameOwnership (backed by
// ipsecname.ConnectionKeys + ipsecname.ChildSANames), and the renderer emits
// connections and children through gatewayKeysFor + effectiveTrafficSelectors.
// For a config every VPN of which renders — covering inline VPNs, named
// gateways, shared gateways (#15024), gateway-vs-child collisions (#19562),
// and inverse named-gateway non-collisions (#19562) — the gate's owner map
// must equal the render index (BuildSANameIndex), and the collisions the gate
// rejects must equal idx.CollisionsFor(cfg).

func driftConfig9624() *config.IPsecConfig {
	ts := func(name, l, r string) *config.IPsecTrafficSelector {
		return &config.IPsecTrafficSelector{Name: name, LocalIP: l, RemoteIP: r}
	}
	return &config.IPsecConfig{VPNs: map[string]*config.IPsecVPN{
		"a":        {PSK: config.NewSecret("fixture-secret"), Name: "a", Gateway: "198.51.100.1", TrafficSelectors: map[string]*config.IPsecTrafficSelector{"b-c": ts("b-c", "10.0.1.0/24", "10.9.1.0/24")}},
		"a-b":      {PSK: config.NewSecret("fixture-secret"), Name: "a-b", Gateway: "198.51.100.2", TrafficSelectors: map[string]*config.IPsecTrafficSelector{"c": ts("c", "10.0.2.0/24", "10.9.2.0/24")}},
		"blue":     {PSK: config.NewSecret("fixture-secret"), Name: "blue", Gateway: "198.51.100.3", TrafficSelectors: map[string]*config.IPsecTrafficSelector{"red": ts("red", "10.0.3.0/24", "10.9.3.0/24")}},
		"blue-red": {PSK: config.NewSecret("fixture-secret"), Name: "blue-red", Gateway: "198.51.100.4"},
		"site": {PSK: config.NewSecret("fixture-secret"), Name: "site", Gateway: "198.51.100.5", TrafficSelectors: map[string]*config.IPsecTrafficSelector{
			"x/a": ts("x/a", "10.0.5.0/24", "10.9.5.0/24"), "x:a": ts("x:a", "10.0.6.0/24", "10.9.6.0/24")}},
	}}
}

func driftConfigNamedGateways19562() *config.IPsecConfig {
	ts := func(name, l, r string) *config.IPsecTrafficSelector {
		return &config.IPsecTrafficSelector{Name: name, LocalIP: l, RemoteIP: r}
	}
	return &config.IPsecConfig{
		Gateways: map[string]*config.IPsecGateway{
			"hq-dc":     {Name: "hq-dc", Address: "198.51.100.10"},
			"gw-hq":     {Name: "gw-hq", Address: "198.51.100.11"},
			"gw-shared": {Name: "gw-shared", Address: "198.51.100.12"},
			"g1":        {Name: "g1", Address: "198.51.100.13"},
			"g2":        {Name: "g2", Address: "198.51.100.14"},
		},
		VPNs: map[string]*config.IPsecVPN{
			// Gateway-vs-child collision (#19562): gateway hq-dc vs child hq-dc.
			"dc1": {PSK: config.NewSecret("secret-dc1"), Name: "dc1", Gateway: "hq-dc"},
			"hq": {PSK: config.NewSecret("secret-hq"), Name: "hq", Gateway: "gw-hq", TrafficSelectors: map[string]*config.IPsecTrafficSelector{
				"dc": ts("dc", "10.1.0.0/24", "10.9.1.0/24"),
			}},
			// Shared gateway (#15024): legitimate multi-VPN connection owner, NOT a collision.
			"sh1": {PSK: config.NewSecret("secret-sh"), Name: "sh1", Gateway: "gw-shared", TrafficSelectors: map[string]*config.IPsecTrafficSelector{
				"lan": ts("lan", "10.2.0.0/24", "10.9.2.0/24"),
			}},
			"sh2": {PSK: config.NewSecret("secret-sh"), Name: "sh2", Gateway: "gw-shared", TrafficSelectors: map[string]*config.IPsecTrafficSelector{
				"dmz": ts("dmz", "10.3.0.0/24", "10.9.3.0/24"),
			}},
			// Inverse non-collision (#19562): a-b renders under g1 as child a-b-c;
			// a renders under g2 as child a-b. No phantom bare "a-b" connection.
			"a-b": {PSK: config.NewSecret("secret-ab"), Name: "a-b", Gateway: "g1", TrafficSelectors: map[string]*config.IPsecTrafficSelector{
				"c": ts("c", "10.4.0.0/24", "10.9.4.0/24"),
			}},
			"a": {PSK: config.NewSecret("secret-a"), Name: "a", Gateway: "g2", TrafficSelectors: map[string]*config.IPsecTrafficSelector{
				"b": ts("b", "10.5.0.0/24", "10.9.5.0/24"),
			}},
		},
	}
}

func assertDriftParity9624(t *testing.T, cfg *config.IPsecConfig, wantCollisions []string) {
	t.Helper()
	idx := BuildSANameIndex(cfg)
	gateOwners, gateColMap := cfg.SANameOwnership()

	var gateNames, gateCollisions []string
	for sa, owners := range gateOwners {
		gateNames = append(gateNames, sa)
		if got := idx.VPNs(sa); !reflect.DeepEqual(got, owners) {
			t.Errorf("SA %q: the gate attributes it to %v, the render index to %v", sa, owners, got)
		}
	}
	for sa, owners := range gateColMap {
		gateCollisions = append(gateCollisions, fmt.Sprintf("%s=%v", sa, owners))
	}
	sort.Strings(gateNames)
	sort.Strings(gateCollisions)

	var indexNames []string
	for sa := range idx {
		indexNames = append(indexNames, sa)
	}
	sort.Strings(indexNames)
	if !reflect.DeepEqual(gateNames, indexNames) {
		t.Errorf("gate names %v != render index names %v", gateNames, indexNames)
	}
	if got := idx.CollisionsFor(cfg); !reflect.DeepEqual(gateCollisions, got) {
		t.Errorf("gate collisions %v != render index CollisionsFor() %v", gateCollisions, got)
	}
	if !reflect.DeepEqual(gateCollisions, wantCollisions) {
		t.Errorf("FIXTURE: want collisions %v, got %v", wantCollisions, gateCollisions)
	}
}

func TestSANameDerivationMatchesTheRenderIndex9624(t *testing.T) {
	t.Run("inline", func(t *testing.T) {
		assertDriftParity9624(t, driftConfig9624(), []string{"a-b-c=[a a-b]", "blue-red=[blue blue-red]"})
	})
	t.Run("named-gateways-19562", func(t *testing.T) {
		assertDriftParity9624(t, driftConfigNamedGateways19562(), []string{"hq-dc=[dc1 hq]"})
	})
}
