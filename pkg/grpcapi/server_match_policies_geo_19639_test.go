package grpcapi

import (
	"context"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/configstore"
	"github.com/psaab/xpf/pkg/geoip"
	pb "github.com/psaab/xpf/pkg/grpcapi/xpfv1"
	"github.com/psaab/xpf/pkg/policymatch"
)

// #19639 (PM02): gRPC MatchPolicies and ShowText (`test-policy:`) must honor
// live GeoIP status/lookup generation for country/ASN policies and report
// geoip_unresolved when the database is unavailable.
func TestMatchPoliciesGeoIP19639(t *testing.T) {
	store, err := configstore.New(filepath.Join(t.TempDir(), "xpf.conf"))
	if err != nil {
		t.Fatalf("configstore.New: %v", err)
	}
	if err := store.EnterConfigure(); err != nil {
		t.Fatalf("EnterConfigure: %v", err)
	}
	cmds := []string{
		"security zones security-zone trust",
		"security zones security-zone untrust",
		"security policies from-zone trust to-zone untrust policy deny-ru match source-address any",
		"security policies from-zone trust to-zone untrust policy deny-ru match destination-address any",
		"security policies from-zone trust to-zone untrust policy deny-ru match application any",
		"security policies from-zone trust to-zone untrust policy deny-ru match destination-country RU",
		"security policies from-zone trust to-zone untrust policy deny-ru then deny",
		"security policies from-zone trust to-zone untrust policy permit-us match source-address any",
		"security policies from-zone trust to-zone untrust policy permit-us match destination-address any",
		"security policies from-zone trust to-zone untrust policy permit-us match application any",
		"security policies from-zone trust to-zone untrust policy permit-us match destination-country US",
		"security policies from-zone trust to-zone untrust policy permit-us then permit",
	}
	for _, cmd := range cmds {
		if err := store.SetFromInput(cmd); err != nil {
			t.Fatalf("SetFromInput(%q): %v", cmd, err)
		}
	}
	if _, err := store.Commit(); err != nil {
		t.Fatalf("Commit: %v", err)
	}

	// 1. Without GeoIP callbacks -> geoip_unresolved, never definite match.
	srvNoGeo := &Server{store: store}
	unres, err := srvNoGeo.MatchPolicies(context.Background(), &pb.MatchPoliciesRequest{
		FromZone: "trust", ToZone: "untrust",
		SourceIp: "10.0.1.1", DestinationIp: "198.51.100.1", Protocol: "tcp",
	})
	if err != nil {
		t.Fatalf("MatchPolicies(no geo): %v", err)
	}
	if unres.Matched || unres.DefaultUsed || !unres.GeoipUnresolved {
		t.Fatalf("no-geo resp = %+v, want geoip_unresolved", unres)
	}
	if !strings.HasPrefix(unres.Action, policymatch.GeoIPUnresolvedNotePrefix) {
		t.Fatalf("no-geo action = %q", unres.Action)
	}

	// 2. With live GeoIP generation 42 -> US destination matches permit-us, RU matches deny-ru.
	ccUS, _ := geoip.ParseCountry("US")
	ccRU, _ := geoip.ParseCountry("RU")
	srvGeo := &Server{
		store: store,
		geoIPStatusFn: func() geoip.Status {
			return geoip.Status{
				Configured:    true,
				Generation:    42,
				NetsCountryV4: 2,
			}
		},
		geoIPLookupFn: func(ip netip.Addr) geoip.LookupResult {
			switch ip.String() {
			case "198.51.100.1":
				return geoip.LookupResult{IP: ip, Country: ccUS, FoundCountry: true}
			case "203.0.113.1":
				return geoip.LookupResult{IP: ip, Country: ccRU, FoundCountry: true}
			default:
				return geoip.LookupResult{IP: ip}
			}
		},
	}

	usResp, err := srvGeo.MatchPolicies(context.Background(), &pb.MatchPoliciesRequest{
		FromZone: "trust", ToZone: "untrust",
		SourceIp: "10.0.1.1", DestinationIp: "198.51.100.1", Protocol: "tcp",
	})
	if err != nil {
		t.Fatalf("MatchPolicies(US): %v", err)
	}
	if !usResp.Matched || usResp.PolicyName != "permit-us" || usResp.Action != "permit" || usResp.GeoipGeneration != 42 {
		t.Fatalf("US resp = %+v, want permit-us gen=42", usResp)
	}

	ruResp, err := srvGeo.MatchPolicies(context.Background(), &pb.MatchPoliciesRequest{
		FromZone: "trust", ToZone: "untrust",
		SourceIp: "10.0.1.1", DestinationIp: "203.0.113.1", Protocol: "tcp",
	})
	if err != nil {
		t.Fatalf("MatchPolicies(RU): %v", err)
	}
	if !ruResp.Matched || ruResp.PolicyName != "deny-ru" || ruResp.Action != "deny" || ruResp.GeoipGeneration != 42 {
		t.Fatalf("RU resp = %+v, want deny-ru gen=42", ruResp)
	}

	// ShowText test-policy surface parity for unresolved DB.
	txtUnres, err := srvNoGeo.ShowText(context.Background(), &pb.ShowTextRequest{
		Topic: "test-policy:from=trust,to=untrust,src=10.0.1.1,dst=198.51.100.1,proto=tcp",
	})
	if err != nil {
		t.Fatalf("ShowText(no geo): %v", err)
	}
	if !strings.Contains(txtUnres.Output, policymatch.GeoIPUnresolvedNotePrefix) {
		t.Fatalf("ShowText missing unresolved GeoIP note:\n%s", txtUnres.Output)
	}
}
