package routing

import (
	"context"
	"net/netip"
	"testing"
)

// TestFRREVPNParserDecodesRealFRR10ObjectAndStringShapes19971 verifies that
// FRR 10.5/10.6 `show bgp l2vpn evpn route json` outputs (nested paths wrapper,
// bestpath object, extendedCommunity {"string": ...} object, and string/slash
// vni encodings) decode into Type-2 and Type-3 EVPNFDBEntry rows without
// tripping CompositeEVPNFDBProvider staleness (#19971).
func TestFRREVPNParserDecodesRealFRR10ObjectAndStringShapes19971(t *testing.T) {
	vty := &scriptedVtysh19877{}
	// Modeled on upstream FRR topotest `show bgp l2vpn evpn route json` output:
	// prefix metadata wrapper + nested paths + extendedCommunity object + string vni.
	vty.set(`{
		"numPrefix": 4,
		"numPaths": 4,
		"10.255.0.2:2": {
			"rd": "10.255.0.2:2",
			"[2]:[0]:[48]:[02:aa:bb:cc:dd:10]": {
				"prefix": "[2]:[0]:[48]:[02:aa:bb:cc:dd:10]",
				"prefixLen": 352,
				"paths": [[{
					"valid": true,
					"bestpath": {"overall": true, "selectionReason": "First path received"},
					"extendedCommunity": {"string": "RT:65001:10100 ET:8"},
					"vni": "10100",
					"nexthops": [{"ip": "10.255.0.2", "afi": "ipv4", "used": true}]
				}]]
			},
			"[2]:[0]:[48]:[02:aa:bb:cc:dd:20]:[32]:[192.0.2.20]": {
				"prefix": "[2]:[0]:[48]:[02:aa:bb:cc:dd:20]:[32]:[192.0.2.20]",
				"prefixLen": 384,
				"paths": [[{
					"valid": true,
					"bestpath": {"overall": true},
					"extendedCommunity": {"string": "RT:65001:10100 ET:8 Rmac:02:ff:ee:dd:cc:bb"},
					"vni": "10100/20100",
					"nexthops": [{"ip": "10.255.0.2"}]
				}]]
			},
			"[3]:[0]:[32]:[10.255.0.2]": {
				"prefix": "[3]:[0]:[32]:[10.255.0.2]",
				"prefixLen": 128,
				"paths": [[{
					"valid": true,
					"bestpath": {"overall": true},
					"extendedCommunity": {"string": "RT:10.255.0.2:10100 ET:8"},
					"nexthops": [{"ip": "10.255.0.2"}]
				}]]
			},
			"[2]:[0]:[48]:[02:aa:bb:cc:dd:30]": [[{
				"valid": true,
				"bestpath": true,
				"extendedCommunity": "RT:65001:10100 ET:8",
				"vnis": ["10100"],
				"labels": ["10100"],
				"nexthops": [{"ip": "10.255.0.3"}]
			}]]
		}
	}`)

	frr := FRREVPNFDBProvider{RunVtysh: vty.run}
	comp := &CompositeEVPNFDBProvider{Providers: []EVPNFDBProvider{frr}}

	got, err := comp.ListEVPNFDB(context.Background(), []uint32{10100})
	if err != nil {
		t.Fatalf("ListEVPNFDB on FRR 10.x JSON failed: %v", err)
	}
	if comp.Stale() {
		t.Fatalf("expected non-stale composite provider after valid FRR 10.x JSON, got Stale=true")
	}

	wantVTEP2 := netip.MustParseAddr("10.255.0.2")
	wantVTEP3 := netip.MustParseAddr("10.255.0.3")
	var gotType2 = make(map[string]netip.Addr)
	var gotIMET int
	for _, e := range got {
		if e.VNI != 10100 {
			t.Fatalf("unexpected VNI %d in %+v", e.VNI, e)
		}
		if e.IsIMET {
			if e.RemoteVTEP == wantVTEP2 {
				gotIMET++
			}
		} else {
			gotType2[e.MAC] = e.RemoteVTEP
		}
	}
	if gotIMET != 1 {
		t.Fatalf("expected 1 Type-3 IMET entry via RT object fallback, got %d (rows=%+v)", gotIMET, got)
	}
	for mac, wantIP := range map[string]netip.Addr{
		"02:aa:bb:cc:dd:10": wantVTEP2,
		"02:aa:bb:cc:dd:20": wantVTEP2,
		"02:aa:bb:cc:dd:30": wantVTEP3,
	} {
		if gotIP, ok := gotType2[mac]; !ok || gotIP != wantIP {
			t.Fatalf("Type-2 MAC %s = (%v, %v), want (%v, true); all=%+v", mac, gotIP, ok, wantIP, got)
		}
	}
}

// TestFRREVPNParserRejectsInvalidFieldTypes19971 ensures malformed
// extendedCommunity or vni payloads still fail closed instead of silently
// dropping routes (#19971).
func TestFRREVPNParserRejectsInvalidFieldTypes19971(t *testing.T) {
	cases := []struct {
		name string
		raw  string
	}{
		{
			name: "extendedCommunity array",
			raw:  `{"10.0.0.1:1": {"[2]:[0]:[48]:[02:aa:bb:cc:dd:01]": [[{"valid": true, "extendedCommunity": ["RT:1:10100"], "vni": 10100, "nexthops": [{"ip": "10.0.0.1"}]}]]}}`,
		},
		{
			name: "non-numeric string vni",
			raw:  `{"10.0.0.1:1": {"[2]:[0]:[48]:[02:aa:bb:cc:dd:01]": [[{"valid": true, "vni": "not-a-vni", "nexthops": [{"ip": "10.0.0.1"}]}]]}}`,
		},
		{
			name: "object vni",
			raw:  `{"10.0.0.1:1": {"[2]:[0]:[48]:[02:aa:bb:cc:dd:01]": [[{"valid": true, "vni": {"id": 10100}, "nexthops": [{"ip": "10.0.0.1"}]}]]}}`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := parseFRREVPNRoutesJSON19576([]byte(tc.raw), map[uint32]bool{10100: true}); err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
		})
	}
}
