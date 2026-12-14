package grpcapi

import (
	"context"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/psaab/xpf/pkg/configstore"
	"github.com/psaab/xpf/pkg/dataplane"
	pb "github.com/psaab/xpf/pkg/grpcapi/xpfv1"
)

// #19641 (PM04): gRPC GetPolicies inventory must expose L7 dynamic-application/
// category and GeoIP country/ASN selectors + exclusion flags for both
// zone-pair and global policies so rules differing in exactly one enforced
// dimension produce distinct structured match projections.
func TestGetPoliciesExposesActiveMatchDimensions19641(t *testing.T) {
	store, err := configstore.New(filepath.Join(t.TempDir(), "xpf.conf"))
	if err != nil {
		t.Fatalf("configstore.New: %v", err)
	}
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
	resp, err := srv.GetPolicies(context.Background(), &pb.GetPoliciesRequest{})
	if err != nil {
		t.Fatalf("GetPolicies: %v", err)
	}
	byName := make(map[string]*pb.PolicyRule)
	for _, grp := range resp.Policies {
		for _, r := range grp.Rules {
			byName[r.Name] = r
		}
	}

	type matchTuple struct {
		Src, Dst, App      []string
		DynApp, Cat        []string
		SrcC, DstC         []string
		SrcCEx, DstCEx     bool
		SrcASN, DstASN     []uint32
		SrcASNEx, DstASNEx bool
	}
	proj := func(r *pb.PolicyRule) matchTuple {
		return matchTuple{
			Src: r.SrcAddresses, Dst: r.DstAddresses, App: r.Applications,
			DynApp: r.DynamicApplications, Cat: r.ApplicationCategories,
			SrcC: r.SourceCountries, DstC: r.DestinationCountries,
			SrcCEx: r.SourceCountryExcluded, DstCEx: r.DestinationCountryExcluded,
			SrcASN: r.SourceAsns, DstASN: r.DestinationAsns,
			SrcASNEx: r.SourceAsnExcluded, DstASNEx: r.DestinationAsnExcluded,
		}
	}

	for _, tag := range []string{"zp", "gl"} {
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
			if reflect.DeepEqual(proj(a), proj(b)) {
				t.Fatalf("gRPC match projections collapsed for %s vs %s: %+v", p[0], p[1], proj(a))
			}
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
		if got := byName[tag+"-sa-ex"]; !reflect.DeepEqual(got.SourceAsns, []uint32{64512}) || !got.SourceAsnExcluded {
			t.Fatalf("%s-sa-ex = %+v", tag, got)
		}
		if got := byName[tag+"-da-ex"]; !reflect.DeepEqual(got.DestinationAsns, []uint32{13335}) || !got.DestinationAsnExcluded {
			t.Fatalf("%s-da-ex = %+v", tag, got)
		}
	}
}
