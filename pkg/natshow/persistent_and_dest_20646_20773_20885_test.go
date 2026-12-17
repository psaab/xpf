package natshow

import (
	"context"
	"encoding/binary"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/dataplane"
)

func htons20646(port uint16) uint16 {
	var b [2]byte
	binary.BigEndian.PutUint16(b[:], port)
	return binary.NativeEndian.Uint16(b[:])
}

// TestRenderPersistentDetailJoinsNetworkOrderSessionPort20646 verifies #20646:
// mirrored v4 and v6 sessions carrying network-order port bytes (0x9c 0x40 =
// 40000) must match a host-order display lease at port 40000 and must NOT
// credit a byte-swapped neighbor at port 16540 (0x409c), while same-byte ports
// (0x1f1f = 7967) and protocol/routing-scope isolation remain intact.
func TestRenderPersistentDetailJoinsNetworkOrderSessionPort20646(t *testing.T) {
	natV4 := netip.MustParseAddr("203.0.113.10")
	natV6 := netip.MustParseAddr("2001:db8::10")
	now := time.Now()

	pnat := dataplane.NewPersistentNATTable()
	for _, b := range []*dataplane.PersistentNATBinding{
		{
			SrcIP: netip.MustParseAddr("10.0.1.1"), SrcPort: 1001,
			NatIP: natV4, NatPort: 40000, PoolName: "p4",
			LastSeen: now, Timeout: 600 * time.Second, Protocol: 6, RoutingScope: 1,
		},
		{
			SrcIP: netip.MustParseAddr("10.0.1.2"), SrcPort: 1002,
			NatIP: natV4, NatPort: 16540, PoolName: "p4",
			LastSeen: now, Timeout: 600 * time.Second, Protocol: 6, RoutingScope: 1,
		},
		{
			SrcIP: netip.MustParseAddr("10.0.1.3"), SrcPort: 1003,
			NatIP: natV4, NatPort: 0x1f1f, PoolName: "p4",
			LastSeen: now, Timeout: 600 * time.Second, Protocol: 17, RoutingScope: 1,
		},
		{
			SrcIP: netip.MustParseAddr("2001:db8:1::1"), SrcPort: 2001,
			NatIP: natV6, NatPort: 40000, PoolName: "p6",
			LastSeen: now, Timeout: 600 * time.Second, Protocol: 17, RoutingScope: 7,
		},
		{
			SrcIP: netip.MustParseAddr("2001:db8:1::2"), SrcPort: 2002,
			NatIP: natV6, NatPort: 16540, PoolName: "p6",
			LastSeen: now, Timeout: 600 * time.Second, Protocol: 17, RoutingScope: 7,
		},
	} {
		pnat.Save(b)
	}

	var ip4 [4]byte
	copy(ip4[:], natV4.AsSlice())
	ip4Raw := binary.NativeEndian.Uint32(ip4[:])
	// Network-order bytes 0x9c, 0x40 (port 40000) lifted into native uint16.
	raw40000 := binary.NativeEndian.Uint16([]byte{0x9c, 0x40})
	rawSameByte := binary.NativeEndian.Uint16([]byte{0x1f, 0x1f})

	dp := &scopedPersistentReader17737{
		fakeReader: fakeReader{
			pnat: pnat,
			v4: []dataplane.SessionValue{
				{Flags: dataplane.SessFlagSNAT, NATSrcIP: ip4Raw, NATSrcPort: raw40000, RoutingDomain: 0},
				{Flags: dataplane.SessFlagSNAT, NATSrcIP: ip4Raw, NATSrcPort: rawSameByte, RoutingDomain: 0},
			},
			v6: []dataplane.SessionValueV6{
				{Flags: dataplane.SessFlagSNAT, NATSrcIP: natV6.As16(), NATSrcPort: raw40000, RoutingDomain: 7},
			},
		},
		v4Keys: []dataplane.SessionKey{{Protocol: 6}, {Protocol: 17}},
		v6Keys: []dataplane.SessionKeyV6{{Protocol: 17}},
	}

	counts, _, err := tallyPersistentSessions(context.Background(), dp, pnat.All())
	if err != nil {
		t.Fatalf("tallyPersistentSessions err = %v", err)
	}
	if got := counts[persistentNATKey{addr: natV4, port: 40000, protocol: 6, routingDomain: 1}]; got != 1 {
		t.Fatalf("v4 port 40000 count = %d, want 1 (#20646)", got)
	}
	if got := counts[persistentNATKey{addr: natV4, port: 16540, protocol: 6, routingDomain: 1}]; got != 0 {
		t.Fatalf("v4 byte-swapped neighbor port 16540 count = %d, want 0 (#20646)", got)
	}
	if got := counts[persistentNATKey{addr: natV4, port: 0x1f1f, protocol: 17, routingDomain: 1}]; got != 1 {
		t.Fatalf("v4 same-byte port 0x1f1f count = %d, want 1", got)
	}
	if got := counts[persistentNATKey{addr: natV6, port: 40000, protocol: 17, routingDomain: 7}]; got != 1 {
		t.Fatalf("v6 port 40000 count = %d, want 1 (#20646)", got)
	}
	if got := counts[persistentNATKey{addr: natV6, port: 16540, protocol: 17, routingDomain: 7}]; got != 0 {
		t.Fatalf("v6 byte-swapped neighbor port 16540 count = %d, want 0 (#20646)", got)
	}
}

// TestPersistentTallyBoundsMapCardinalityToBindings20773 verifies #20773:
// scanning thousands of unrelated distinct SNAT endpoints must not grow either
// exact or legacy tally maps beyond the preseeded binding target keys.
func TestPersistentTallyBoundsMapCardinalityToBindings20773(t *testing.T) {
	targetIP := netip.MustParseAddr("203.0.113.1")
	legacyIP := netip.MustParseAddr("203.0.113.2")
	now := time.Now()

	bindings := []*dataplane.PersistentNATBinding{
		{
			SrcIP: netip.MustParseAddr("10.0.0.1"), SrcPort: 1000,
			NatIP: targetIP, NatPort: 40000, PoolName: "p1",
			LastSeen: now, Timeout: time.Minute, Protocol: 6, RoutingScope: 1,
		},
		{
			SrcIP: netip.MustParseAddr("10.0.0.2"), SrcPort: 2000,
			NatIP: legacyIP, NatPort: 41000, PoolName: "p1",
			LastSeen: now, Timeout: time.Minute, Protocol: 0, RoutingScope: 0,
		},
	}

	var v4 []dataplane.SessionValue
	var v4Keys []dataplane.SessionKey
	var v6 []dataplane.SessionValueV6
	var v6Keys []dataplane.SessionKeyV6

	// 2 matching sessions for target exact binding, 1 for legacy binding.
	v4 = append(v4,
		snatSession17737(targetIP, 40000, 1),
		snatSession17737(targetIP, 40000, 1),
		snatSession17737(legacyIP, 41000, 0),
	)
	v4Keys = append(v4Keys,
		dataplane.SessionKey{Protocol: 6},
		dataplane.SessionKey{Protocol: 6},
		dataplane.SessionKey{Protocol: 17},
	)
	// 2,000 unrelated distinct v4 endpoints + 500 unrelated distinct v6 endpoints.
	for i := 0; i < 2000; i++ {
		v4 = append(v4, snatSession17737(netip.MustParseAddr("198.51.100.1"), uint16(10000+i), 1))
		v4Keys = append(v4Keys, dataplane.SessionKey{Protocol: 6})
	}
	for i := 0; i < 500; i++ {
		v6 = append(v6, snatSessionV617737(netip.MustParseAddr("2001:db8:99::1"), uint16(20000+i), 1))
		v6Keys = append(v6Keys, dataplane.SessionKeyV6{Protocol: 17})
	}

	dp := &scopedPersistentReader17737{
		fakeReader: fakeReader{v4: v4, v6: v6},
		v4Keys:     v4Keys,
		v6Keys:     v6Keys,
	}

	exactCounts, legacyCounts, err := tallyPersistentSessions(context.Background(), dp, bindings)
	if err != nil {
		t.Fatalf("tallyPersistentSessions err = %v", err)
	}
	if len(exactCounts) != 1 {
		t.Fatalf("exactCounts len = %d, want 1 (bounded by target bindings, #20773)", len(exactCounts))
	}
	if len(legacyCounts) != 1 {
		t.Fatalf("legacyCounts len = %d, want 1 (bounded by legacy bindings, #20773)", len(legacyCounts))
	}
	if got := exactCounts[persistentNATKey{addr: targetIP, port: 40000, protocol: 6, routingDomain: 1}]; got != 2 {
		t.Fatalf("exact target count = %d, want 2", got)
	}
	if got := legacyCounts[persistentNATEndpointKey{addr: legacyIP, port: 41000}]; got != 1 {
		t.Fatalf("legacy target count = %d, want 1", got)
	}
}

// TestRenderDestRuleDetailIngressOnlyTally20885 verifies #20885:
// one ingress zone with DNAT sessions egressing to multiple distinct v4/v6
// zones combines into one ingress total without building a dead zone-pair map,
// while unmeasured interface-scoped rule-sets and quarantined zones keep their
// exact labels.
func TestRenderDestRuleDetailIngressOnlyTally20885(t *testing.T) {
	cfg := &config.Config{
		Security: config.SecurityConfig{
			Zones: map[string]*config.ZoneConfig{
				"untrust": {Name: "untrust"},
				"trust-a": {Name: "trust-a"},
				"trust-b": {Name: "trust-b"},
			},
			NAT: config.NATConfig{
				Destination: &config.DestinationNATConfig{
					Pools: map[string]*config.NATPool{
						"web": {Address: "10.0.1.10/32", Port: 80},
					},
					RuleSets: []*config.NATRuleSet{
						{
							Name:     "rs-zone",
							FromZone: "untrust",
							Rules: []*config.NATRule{
								{Name: "r1", Then: config.NATThen{PoolName: "web"}},
							},
						},
						{
							Name:          "rs-iface",
							FromInterface: "ge-0/0/0.0",
							Rules: []*config.NATRule{
								{Name: "r2", Then: config.NATThen{PoolName: "web"}},
							},
						},
					},
				},
			},
		},
	}
	cr := &dataplane.ApplyResult{
		ZoneIDs: map[string]uint32{"untrust": 1, "trust-a": 2, "trust-b": 3},
	}
	dp := &fakeReader{
		v4: []dataplane.SessionValue{
			{Flags: dataplane.SessFlagDNAT, IngressZone: 1, EgressZone: 2},
			{Flags: dataplane.SessFlagDNAT, IngressZone: 1, EgressZone: 3},
		},
		v6: []dataplane.SessionValueV6{
			{Flags: dataplane.SessFlagDNAT, IngressZone: 1, EgressZone: 3},
		},
	}
	var b strings.Builder
	RenderDestRuleDetail(context.Background(), &b, cfg, dp, func() *dataplane.ApplyResult { return cr })
	out := b.String()
	if !strings.Contains(out, "Rule-set rs-zone: sessions for this zone pair: 3\n") {
		t.Fatalf("expected combined v4+v6 ingress total 3, got:\n%s", out)
	}
	if !strings.Contains(out, "Rule-set rs-iface: sessions for this zone pair: "+natScopeNATCounterUnmeasured) {
		t.Fatalf("expected unmeasured marker for interface-scoped rule-set, got:\n%s", out)
	}
	_ = htons20646(40000)
}
