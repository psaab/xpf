package firewallshow

import (
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/config"
)

// #19643 (PM06): WriteTerm must render packet-length, dynamic-application,
// application-category, and GeoIP country/ASN (positive + except) criteria so
// a single-condition term is never visually indistinguishable from an
// unconditional term on inet or inet6.
func TestWriteTermRendersAllAuthoredSelectors19643(t *testing.T) {
	unconditional := &config.FirewallFilterTerm{
		Name:   "uncond",
		Action: config.FilterActionDiscard,
	}
	var uncondBuf strings.Builder
	WriteTerm(&uncondBuf, unconditional, false)
	uncondBody := strings.TrimPrefix(uncondBuf.String(), "  Term: uncond\n")
	if strings.Contains(uncondBody, "    from ") {
		t.Fatalf("unconditional control should have no from lines, got:\n%s", uncondBody)
	}

	cases := []struct {
		name     string
		term     *config.FirewallFilterTerm
		wantLine string
	}{
		{
			name:     "packet-length",
			term:     &config.FirewallFilterTerm{Name: "t", PacketLengths: []string{"64-128"}, Action: config.FilterActionDiscard},
			wantLine: "    from packet-length 64-128\n",
		},
		{
			name:     "dynamic-application",
			term:     &config.FirewallFilterTerm{Name: "t", DynamicApplications: []string{"junos:TLS"}, Action: config.FilterActionDiscard},
			wantLine: "    from dynamic-application junos:TLS\n",
		},
		{
			name:     "application-category",
			term:     &config.FirewallFilterTerm{Name: "t", ApplicationCategories: []string{"streaming"}, Action: config.FilterActionDiscard},
			wantLine: "    from application-category streaming\n",
		},
		{
			name:     "source-country",
			term:     &config.FirewallFilterTerm{Name: "t", SourceCountries: []string{"RU"}, Action: config.FilterActionDiscard},
			wantLine: "    from source-country RU\n",
		},
		{
			name:     "destination-country",
			term:     &config.FirewallFilterTerm{Name: "t", DestCountries: []string{"CN"}, Action: config.FilterActionDiscard},
			wantLine: "    from destination-country CN\n",
		},
		{
			name:     "source-country-except",
			term:     &config.FirewallFilterTerm{Name: "t", SourceCountriesExcept: []string{"US"}, Action: config.FilterActionDiscard},
			wantLine: "    from source-country-except US\n",
		},
		{
			name:     "destination-country-except",
			term:     &config.FirewallFilterTerm{Name: "t", DestCountriesExcept: []string{"US"}, Action: config.FilterActionDiscard},
			wantLine: "    from destination-country-except US\n",
		},
		{
			name:     "source-asn",
			term:     &config.FirewallFilterTerm{Name: "t", SourceASNs: []uint32{64512}, Action: config.FilterActionDiscard},
			wantLine: "    from source-asn 64512\n",
		},
		{
			name:     "destination-asn",
			term:     &config.FirewallFilterTerm{Name: "t", DestASNs: []uint32{64513}, Action: config.FilterActionDiscard},
			wantLine: "    from destination-asn 64513\n",
		},
		{
			name:     "source-asn-except",
			term:     &config.FirewallFilterTerm{Name: "t", SourceASNsExcept: []uint32{13335}, Action: config.FilterActionDiscard},
			wantLine: "    from source-asn-except 13335\n",
		},
		{
			name:     "destination-asn-except",
			term:     &config.FirewallFilterTerm{Name: "t", DestASNsExcept: []uint32{15169}, Action: config.FilterActionDiscard},
			wantLine: "    from destination-asn-except 15169\n",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var b strings.Builder
			WriteTerm(&b, tc.term, false)
			gotBody := strings.TrimPrefix(b.String(), "  Term: t\n")
			if gotBody == uncondBody {
				t.Fatalf("single-condition term %s rendered identically to unconditional control:\n%s", tc.name, gotBody)
			}
			if !strings.Contains(gotBody, tc.wantLine) {
				t.Fatalf("term %s missing %q in:\n%s", tc.name, tc.wantLine, gotBody)
			}
		})
	}

	// Verify both inet and inet6 via WriteAllFilters.
	cfg := &config.Config{
		Firewall: config.FirewallConfig{
			FiltersInet: map[string]*config.FirewallFilter{
				"f4": {Name: "f4", Terms: []*config.FirewallFilterTerm{
					{Name: "pktlen", PacketLengths: []string{"64-128"}, Action: config.FilterActionDiscard},
					{Name: "uncond", Action: config.FilterActionDiscard},
				}},
			},
			FiltersInet6: map[string]*config.FirewallFilter{
				"f6": {Name: "f6", Terms: []*config.FirewallFilterTerm{
					{Name: "geo6", SourceCountries: []string{"RU"}, Action: config.FilterActionDiscard},
					{Name: "uncond6", Action: config.FilterActionDiscard},
				}},
			},
		},
	}
	var all strings.Builder
	WriteAllFilters(&all, cfg)
	out := all.String()
	if !strings.Contains(out, "    from packet-length 64-128\n") {
		t.Fatalf("inet packet-length missing from WriteAllFilters:\n%s", out)
	}
	if !strings.Contains(out, "    from source-country RU\n") {
		t.Fatalf("inet6 source-country missing from WriteAllFilters:\n%s", out)
	}
}
