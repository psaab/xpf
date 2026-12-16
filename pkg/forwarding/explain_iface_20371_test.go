package forwarding

import (
	"net/netip"
	"strings"
	"testing"
)

func TestExplainInterfaceAliasResolutionAndUnknownReject20371(t *testing.T) {
	mgr := NewManager()
	cfg := ProgramConfig{
		Interfaces: []InterfaceSpec{
			{Name: "ge-0/0/1.0", Aliases: []string{"ge-0-0-1.0", "ge-0-0-1", "ge-0/0/1"}},
			{Name: "ge-0/0/1.100", Aliases: []string{"ge-0-0-1.100"}},
			{Name: "ge-0/0/2.0", Aliases: []string{"ge-0-0-2.0", "ge-0-0-2", "ge-0/0/2"}},
			{Name: "ge-0/0/4.0", Aliases: []string{"ge-0-0-4.0", "ge-0-0-4", "ge-0/0/4"}},
		},
		Groups: []GroupSpec{
			{
				Name: "wan",
				Members: []MemberSpec{
					{Name: "isp-a", NextHop: netip.MustParseAddr("192.0.2.1"), Interface: "ge-0/0/0.0", Weight: 100},
				},
			},
			{
				Name: "wan-vlan",
				Members: []MemberSpec{
					{Name: "isp-b", NextHop: netip.MustParseAddr("192.0.2.2"), Interface: "ge-0/0/3.0", Weight: 100},
				},
			},
		},
		Policies: []PolicySpec{
			{
				Name:       "steer-unit0",
				Interfaces: []string{"ge-0/0/1.0"},
				Terms:      []TermSpec{{Name: "all", Group: "wan"}},
			},
			{
				Name:       "steer-bare",
				Interfaces: []string{"ge-0/0/2"},
				Terms:      []TermSpec{{Name: "all", Group: "wan"}},
			},
			{
				Name:       "steer-vlan100",
				Interfaces: []string{"ge-0/0/1.100"},
				Terms:      []TermSpec{{Name: "all", Group: "wan-vlan"}},
			},
		},
	}
	if err := mgr.ApplyConfig(cfg); err != nil {
		t.Fatalf("ApplyConfig: %v", err)
	}

	cases := []struct {
		name       string
		iface      string
		wantErr    bool
		wantCanon  string
		wantPolicy string
		wantDec    string
		wantMember string
	}{
		{name: "authored unit 0", iface: "ge-0/0/1.0", wantCanon: "ge-0/0/1.0", wantPolicy: "steer-unit0", wantDec: "member", wantMember: "isp-a"},
		{name: "bare IFD alias of unit 0", iface: "ge-0/0/1", wantCanon: "ge-0/0/1.0", wantPolicy: "steer-unit0", wantDec: "member", wantMember: "isp-a"},
		{name: "linux dash alias of unit 0", iface: "ge-0-0-1", wantCanon: "ge-0/0/1.0", wantPolicy: "steer-unit0", wantDec: "member", wantMember: "isp-a"},
		{name: "linux dash dot-zero alias", iface: "ge-0-0-1.0", wantCanon: "ge-0/0/1.0", wantPolicy: "steer-unit0", wantDec: "member", wantMember: "isp-a"},
		{name: "bare authored queried as bare", iface: "ge-0/0/2", wantCanon: "ge-0/0/2.0", wantPolicy: "steer-bare", wantDec: "member", wantMember: "isp-a"},
		{name: "bare authored queried as implicit .0", iface: "ge-0/0/2.0", wantCanon: "ge-0/0/2.0", wantPolicy: "steer-bare", wantDec: "member", wantMember: "isp-a"},
		{name: "bare authored queried as linux", iface: "ge-0-0-2", wantCanon: "ge-0/0/2.0", wantPolicy: "steer-bare", wantDec: "member", wantMember: "isp-a"},
		{name: "vlan unit authored", iface: "ge-0/0/1.100", wantCanon: "ge-0/0/1.100", wantPolicy: "steer-vlan100", wantDec: "member", wantMember: "isp-b"},
		{name: "vlan unit linux dash", iface: "ge-0-0-1.100", wantCanon: "ge-0/0/1.100", wantPolicy: "steer-vlan100", wantDec: "member", wantMember: "isp-b"},
		{name: "configured unattached unit 0", iface: "ge-0/0/4.0", wantCanon: "ge-0/0/4.0", wantPolicy: "", wantDec: "fib"},
		{name: "configured unattached linux dash", iface: "ge-0-0-4", wantCanon: "ge-0/0/4.0", wantPolicy: "", wantDec: "fib"},
		{name: "typo interface rejected", iface: "ge-0/0/99.0", wantErr: true},
		{name: "unknown bare interface rejected", iface: "ge-0/0/99", wantErr: true},
		{name: "unknown vlan unit rejected", iface: "ge-0/0/1.200", wantErr: true},
		{name: "garbage name rejected", iface: "eth-nonexistent", wantErr: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res, err := mgr.Explain(ExplainRequest{
				Interface:  tc.iface,
				Src:        netip.MustParseAddr("10.0.0.10"),
				Dst:        netip.MustParseAddr("203.0.113.5"),
				Proto:      6,
				SrcPort:    40000,
				DstPort:    443,
				SrcPortSet: true,
			})
			if tc.wantErr {
				if err == nil {
					t.Fatalf("Explain(%q) unexpectedly succeeded with %+v, want error", tc.iface, res)
				}
				if !strings.Contains(err.Error(), "unknown interface") {
					t.Fatalf("Explain(%q) error = %q, want unknown interface error", tc.iface, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("Explain(%q) unexpected error: %v", tc.iface, err)
			}
			if res.Interface != tc.wantCanon || res.Policy != tc.wantPolicy || res.Decision != tc.wantDec || res.Member != tc.wantMember {
				t.Fatalf("Explain(%q) = {If:%q Pol:%q Dec:%q Mem:%q}, want {If:%q Pol:%q Dec:%q Mem:%q}",
					tc.iface, res.Interface, res.Policy, res.Decision, res.Member,
					tc.wantCanon, tc.wantPolicy, tc.wantDec, tc.wantMember)
			}
		})
	}

	// Duplicate attachment across alias spellings must fail closed.
	dupAlias := ProgramConfig{
		Groups: cfg.Groups,
		Policies: []PolicySpec{
			{Name: "p1", Interfaces: []string{"ge-0/0/1.0"}, Terms: []TermSpec{{Name: "t1", Group: "wan"}}},
			{Name: "p2", Interfaces: []string{"ge-0-0-1"}, Terms: []TermSpec{{Name: "t1", Group: "wan"}}},
		},
	}
	if err := mgr.ApplyConfig(dupAlias); err == nil {
		t.Fatalf("expected error for duplicate policy attachment across alias spellings")
	}
}
