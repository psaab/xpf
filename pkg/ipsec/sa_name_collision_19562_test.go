package ipsec

import (
	"reflect"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/config"
)

// #19562: when a tolerant-loaded config carries a gateway connection named
// "hq-dc" (VPN dc1, child dc1) alongside another gateway "gw-hq" whose child
// SA is named "hq-dc", TerminateConnection("hq-dc") must prefer an exact
// sa.Name match (killing IKE gw-hq) rather than terminating the first row
// whose ConnectionName matches "hq-dc" (killing dc1 and leaving gw-hq stale).
// When multiple distinct live IKE SAs share sa.Name == name, terminate must
// fail closed rather than guessing which IKE SA to kill.

func TestTerminateConnectionPrefersExactSANameOverGatewayConn19562(t *testing.T) {
	rec := &swanctlRecorder{}
	m := newRecordingManager(t, rec)
	// Gateway hq-dc (child dc1) appears FIRST in --list-sas; gateway gw-hq
	// (child hq-dc) appears SECOND.
	rec.listSAs = liveSAForVPN("dc1", "hq-dc") + liveSAForVPN("hq-dc", "gw-hq")

	if err := m.TerminateConnection("hq-dc"); err != nil {
		t.Fatalf("TerminateConnection(hq-dc): %v", err)
	}
	var term [][]string
	for _, c := range rec.calls {
		if len(c) > 0 && c[0] == "--terminate" {
			term = append(term, c)
		}
	}
	if len(term) != 1 {
		t.Fatalf("#19562: expected exactly one --terminate, got %v", term)
	}
	got := strings.Join(term[0], " ")
	if !strings.Contains(got, "--ike gw-hq") || !strings.Contains(got, "--force") {
		t.Fatalf("#19562: TerminateConnection(hq-dc) must terminate IKE gw-hq (owning child hq-dc), not IKE hq-dc; got %q", got)
	}
}

func TestTerminateConnectionFailsClosedOnAmbiguousSAName19562(t *testing.T) {
	rec := &swanctlRecorder{}
	m := newRecordingManager(t, rec)
	// Childless IKE hq-dc (sa.Name="hq-dc", ConnectionName="hq-dc") AND child
	// hq-dc under gw-hq (sa.Name="hq-dc", ConnectionName="gw-hq").
	childlessHQDC := `hq-dc: #1, ESTABLISHED, IKEv2, 1111111111111111_i* 2222222222222222_r
  local  '10.0.1.1' @ 10.0.1.1[500]
  remote '198.51.100.1' @ 198.51.100.1[500]
`
	rec.listSAs = childlessHQDC + liveSAForVPN("hq-dc", "gw-hq")

	err := m.TerminateConnection("hq-dc")
	if err == nil {
		t.Fatalf("#19562: ambiguous live sa.Name across distinct IKE connections must fail closed, got nil (calls=%v)", rec.calls)
	}
	for _, c := range rec.calls {
		if len(c) > 0 && c[0] == "--terminate" {
			t.Fatalf("#19562: ambiguous terminate must issue zero --terminate calls, got %v", c)
		}
	}
}

func TestTerminateConnectionFallsBackToConnectionNameWhenNoExactSAName19562(t *testing.T) {
	rec := &swanctlRecorder{}
	m := newRecordingManager(t, rec)
	// Only gateway hq-dc (with child dc1) is live; no child named hq-dc.
	rec.listSAs = liveSAForVPN("dc1", "hq-dc")

	if err := m.TerminateConnection("hq-dc"); err != nil {
		t.Fatalf("TerminateConnection(hq-dc): %v", err)
	}
	var term [][]string
	for _, c := range rec.calls {
		if len(c) > 0 && c[0] == "--terminate" {
			term = append(term, c)
		}
	}
	if len(term) != 1 || !strings.Contains(strings.Join(term[0], " "), "--ike hq-dc") {
		t.Fatalf("CONTROL: connection-name fallback must terminate --ike hq-dc, got %v", term)
	}
}

func TestSANameIndexCollisionsForDistinguishesSharedGateway19562(t *testing.T) {
	// Shared gateway (#15024) has zero real collisions in CollisionsFor,
	// while still attributing the shared gateway name to both VPNs in VPNs().
	shared := gatewayGroupCfg15024()
	idx := BuildSANameIndex(shared)
	if got := idx.VPNs("gw"); !reflect.DeepEqual(got, []string{"vpn1", "vpn2"}) {
		t.Fatalf("idx.VPNs(gw) = %v, want [vpn1 vpn2]", got)
	}
	if cols := idx.CollisionsFor(shared); len(cols) != 0 {
		t.Errorf("shared gateway CollisionsFor = %v, want empty", cols)
	}

	// Gateway-vs-child collision (#19562) IS reported by CollisionsFor.
	colliding := driftConfigNamedGateways19562()
	cidx := BuildSANameIndex(colliding)
	if cols := cidx.CollisionsFor(colliding); !reflect.DeepEqual(cols, []string{"hq-dc=[dc1 hq]"}) {
		t.Errorf("gateway-vs-child CollisionsFor = %v, want [hq-dc=[dc1 hq]]", cols)
	}

	// Shared gateway where one member also renders a child of the gateway name
	// IS reported by CollisionsFor (cross-namespace gateway-vs-child).
	sameGWChild := &config.IPsecConfig{
		Gateways: map[string]*config.IPsecGateway{
			"hq": {Name: "hq", Address: "198.51.100.1"},
		},
		VPNs: map[string]*config.IPsecVPN{
			"dc1": {PSK: config.NewSecret("shared"), Name: "dc1", Gateway: "hq"},
			"hq":  {PSK: config.NewSecret("shared"), Name: "hq", Gateway: "hq"},
		},
	}
	if cols := BuildSANameIndex(sameGWChild).CollisionsFor(sameGWChild); !reflect.DeepEqual(cols, []string{"hq=[dc1 hq]"}) {
		t.Errorf("same-gateway child CollisionsFor = %v, want [hq=[dc1 hq]]", cols)
	}
}
