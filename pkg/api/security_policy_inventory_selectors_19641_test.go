package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/psaab/xpf/pkg/dataplane"
)

// #19641 (PM04): REST policy inventory (/api/v1/security/policies) must expose
// L7 dynamic-application/category and GeoIP country/ASN selectors + exclusion
// flags for both zone-pair and global policies so rules differing in exactly
// one enforced dimension produce distinct match projections.
func TestPoliciesHandlerExposesActiveMatchDimensions19641(t *testing.T) {
	store := newConfigStore(t, filepath.Join(t.TempDir(), "xpf.conf"))
	if err := store.EnterConfigure(); err != nil {
		t.Fatalf("EnterConfigure: %v", err)
	}
	cmds := []string{
		"services application-identification enable",
		"security zones security-zone trust",
		"security zones security-zone untrust",
	}
	addRule := func(prefix, name string, extra ...string) {
		cmds = append(cmds,
			prefix+" policy "+name+" match source-address any",
			prefix+" policy "+name+" match destination-address any",
			prefix+" policy "+name+" match application any",
			prefix+" policy "+name+" then permit",
		)
		for _, e := range extra {
			cmds = append(cmds, prefix+" policy "+name+" match "+e)
		}
	}
	for _, scope := range []struct {
		prefix string
		tag    string
	}{
		{"security policies from-zone trust to-zone untrust", "zp"},
		{"security policies global", "gl"},
	} {
		addRule(scope.prefix, scope.tag+"-base")
		addRule(scope.prefix, scope.tag+"-dynapp", "dynamic-application junos:TLS")
		addRule(scope.prefix, scope.tag+"-cat", "application-category web")
		addRule(scope.prefix, scope.tag+"-sc", "source-country US")
		addRule(scope.prefix, scope.tag+"-sc-ex", "source-country US", "source-country-excluded")
		addRule(scope.prefix, scope.tag+"-dc", "destination-country RU")
		addRule(scope.prefix, scope.tag+"-dc-ex", "destination-country RU", "destination-country-excluded")
		addRule(scope.prefix, scope.tag+"-sa", "source-asn 64512")
		addRule(scope.prefix, scope.tag+"-sa-ex", "source-asn 64512", "source-asn-excluded")
		addRule(scope.prefix, scope.tag+"-da", "destination-asn 13335")
		addRule(scope.prefix, scope.tag+"-da-ex", "destination-asn 13335", "destination-asn-excluded")
	}
	for _, cmd := range cmds {
		if err := store.SetFromInput(cmd); err != nil {
			t.Fatalf("SetFromInput(%q): %v", cmd, err)
		}
	}
	if _, err := store.Commit(); err != nil {
		t.Fatalf("Commit: %v", err)
	}

	srv := &Server{store: store, dp: dataplane.New()}
	req := httptest.NewRequest(http.MethodGet, "/api/v1/security/policies", nil)
	rec := httptest.NewRecorder()
	srv.policiesHandler(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}

	var envelope struct {
		Data []PolicyInfo `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	byName := make(map[string]PolicyRule)
	for _, grp := range envelope.Data {
		for _, r := range grp.Rules {
			byName[r.Name] = r
		}
	}

	matchProj := func(r PolicyRule) PolicyRule {
		return PolicyRule{
			SrcAddresses:               r.SrcAddresses,
			DstAddresses:               r.DstAddresses,
			Applications:               r.Applications,
			SourceAddressExcluded:      r.SourceAddressExcluded,
			DestinationAddressExcluded: r.DestinationAddressExcluded,
			DynamicApplications:        r.DynamicApplications,
			ApplicationCategories:      r.ApplicationCategories,
			SourceCountries:            r.SourceCountries,
			DestinationCountries:       r.DestinationCountries,
			SourceCountryExcluded:      r.SourceCountryExcluded,
			DestinationCountryExcluded: r.DestinationCountryExcluded,
			SourceASNs:                 r.SourceASNs,
			DestinationASNs:            r.DestinationASNs,
			SourceASNExcluded:          r.SourceASNExcluded,
			DestinationASNExcluded:     r.DestinationASNExcluded,
		}
	}

	for _, tag := range []string{"zp", "gl"} {
		base, ok := byName[tag+"-base"]
		if !ok {
			t.Fatalf("missing rule %s-base", tag)
		}
		baseP := matchProj(base)
		// Pairwise single-dimension comparisons: each variant must differ from its control.
		pairs := [][2]string{
			{tag + "-base", tag + "-dynapp"},
			{tag + "-base", tag + "-cat"},
			{tag + "-base", tag + "-sc"},
			{tag + "-sc", tag + "-sc-ex"},
			{tag + "-base", tag + "-dc"},
			{tag + "-dc", tag + "-dc-ex"},
			{tag + "-base", tag + "-sa"},
			{tag + "-sa", tag + "-sa-ex"},
			{tag + "-base", tag + "-da"},
			{tag + "-da", tag + "-da-ex"},
		}
		for _, p := range pairs {
			a, okA := byName[p[0]]
			b, okB := byName[p[1]]
			if !okA || !okB {
				t.Fatalf("missing rule in pair %v", p)
			}
			if reflect.DeepEqual(matchProj(a), matchProj(b)) {
				t.Fatalf("match projections collapsed for distinct rules %s vs %s: %+v", p[0], p[1], matchProj(a))
			}
		}
		if len(baseP.DynamicApplications) != 0 || len(baseP.SourceCountries) != 0 || baseP.SourceCountryExcluded {
			t.Fatalf("base rule %s unexpectedly populated: %+v", tag, baseP)
		}
		if got := byName[tag+"-dynapp"].DynamicApplications; !reflect.DeepEqual(got, []string{"junos:TLS"}) {
			t.Fatalf("%s-dynapp DynamicApplications = %v", tag, got)
		}
		if got := byName[tag+"-cat"].ApplicationCategories; !reflect.DeepEqual(got, []string{"web"}) {
			t.Fatalf("%s-cat ApplicationCategories = %v", tag, got)
		}
		if got := byName[tag+"-sc-ex"]; !reflect.DeepEqual(got.SourceCountries, []string{"US"}) || !got.SourceCountryExcluded {
			t.Fatalf("%s-sc-ex = %+v", tag, got)
		}
		if got := byName[tag+"-dc-ex"]; !reflect.DeepEqual(got.DestinationCountries, []string{"RU"}) || !got.DestinationCountryExcluded {
			t.Fatalf("%s-dc-ex = %+v", tag, got)
		}
		if got := byName[tag+"-sa-ex"]; !reflect.DeepEqual(got.SourceASNs, []uint32{64512}) || !got.SourceASNExcluded {
			t.Fatalf("%s-sa-ex = %+v", tag, got)
		}
		if got := byName[tag+"-da-ex"]; !reflect.DeepEqual(got.DestinationASNs, []uint32{13335}) || !got.DestinationASNExcluded {
			t.Fatalf("%s-da-ex = %+v", tag, got)
		}
	}
}
