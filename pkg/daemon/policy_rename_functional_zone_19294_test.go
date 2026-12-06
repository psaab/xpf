package daemon

import (
	"net"
	"testing"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/policymatch"
)

// TestPermittedRenameResultDeniesFunctionalZoneTransit19294 pins #19294 on the
// daemon policy-rename rebind path: permittedRenameResult delegates to
// policymatch.Match and must never rebind/retain a transit session naming a
// functional zone (`functional-zone management`) under wildcard/global/default
// permits, while the ordinary security-zone control still rebinds.
func TestPermittedRenameResultDeniesFunctionalZoneTransit19294(t *testing.T) {
	lines := []string{
		"set interfaces ge-0/0/0 unit 0 family inet address 10.0.1.1/24",
		"set interfaces ge-0/0/1 unit 0 family inet address 10.0.2.1/24",
		"set interfaces ge-0/0/2 unit 0 family inet address 192.168.100.1/24",
		"set security zones security-zone trust interfaces ge-0/0/0.0",
		"set security zones security-zone untrust interfaces ge-0/0/1.0",
		"set security zones functional-zone management interfaces ge-0/0/2.0",
		"set security policies default-policy permit-all",
		"set security policies from-zone any to-zone any policy wild-allow match source-address any",
		"set security policies from-zone any to-zone any policy wild-allow match destination-address any",
		"set security policies from-zone any to-zone any policy wild-allow match application any",
		"set security policies from-zone any to-zone any policy wild-allow then permit",
	}
	tr := &config.ConfigTree{}
	for _, l := range lines {
		p, err := config.ParseSetCommand(l)
		if err != nil {
			t.Fatalf("parse %q: %v", l, err)
		}
		if err := tr.SetPath(p); err != nil {
			t.Fatalf("setpath %q: %v", l, err)
		}
	}
	cfg, err := config.CompileConfig(tr)
	if err != nil {
		t.Fatalf("compile failed: %v", err)
	}

	for _, pair := range [][2]string{{"management", "untrust"}, {"trust", "management"}} {
		q := policymatch.Query{
			FromZone:  pair[0],
			ToZone:    pair[1],
			SrcIP:     net.ParseIP("192.168.100.10"),
			DstIP:     net.ParseIP("10.0.2.5"),
			SrcFamily: "v4",
			DstFamily: "v4",
			Protocol:  "tcp",
			SrcPort:   policymatch.PortPtr(12345),
			DstPort:   policymatch.PortPtr(80),
		}
		if rebind, ok := permittedRenameResult(cfg, policyRenameBinding{}, q); ok {
			t.Fatalf("permittedRenameResult(%s->%s) = (%+v, true), want false for functional-zone transit", pair[0], pair[1], rebind)
		}
	}

	// Positive control: trust -> untrust still rebinds under wild-allow.
	ctrlQ := policymatch.Query{
		FromZone:  "trust",
		ToZone:    "untrust",
		SrcIP:     net.ParseIP("10.0.1.5"),
		DstIP:     net.ParseIP("10.0.2.5"),
		SrcFamily: "v4",
		DstFamily: "v4",
		Protocol:  "tcp",
		SrcPort:   policymatch.PortPtr(12345),
		DstPort:   policymatch.PortPtr(80),
	}
	if _, ok := permittedRenameResult(cfg, policyRenameBinding{}, ctrlQ); !ok {
		t.Fatal("control: permittedRenameResult(trust->untrust) = false, want true")
	}
}
