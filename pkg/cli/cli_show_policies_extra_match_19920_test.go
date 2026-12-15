package cli

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestCLIShowPoliciesOrdinaryRendersExtraMatchSelectors19920(t *testing.T) {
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
		prefix, tag string
	}{
		{"security policies from-zone trust to-zone untrust", "zp"},
		{"security policies global", "gl"},
	} {
		addRule(scope.prefix, scope.tag+"-plain")
		addRule(scope.prefix, scope.tag+"-incl",
			"dynamic-application junos:TLS",
			"application-category web",
			"source-country US",
			"destination-asn 13335",
		)
		addRule(scope.prefix, scope.tag+"-excl",
			"source-country US",
			"source-country-excluded",
			"destination-asn 13335",
			"destination-asn-excluded",
		)
	}
	for _, cmd := range cmds {
		if err := store.SetFromInput(cmd); err != nil {
			t.Fatalf("SetFromInput(%q): %v", cmd, err)
		}
	}
	if _, err := store.Commit(); err != nil {
		t.Fatalf("Commit: %v", err)
	}

	c := &CLI{store: store}
	out := captureStdout(t, func() {
		if err := c.handleShowSecurity([]string{"policies"}); err != nil {
			t.Fatalf("handleShowSecurity(policies): %v", err)
		}
	})

	blockFor := func(name string) string {
		marker := "  Policy: " + name + ", "
		idx := strings.Index(out, marker)
		if idx < 0 {
			t.Fatalf("policy %q missing from output:\n%s", name, out)
		}
		rest := out[idx+len(marker):]
		if nl := strings.IndexByte(rest, '\n'); nl >= 0 {
			rest = rest[nl+1:]
		}
		if next := strings.Index(rest, "\n  Policy: "); next >= 0 {
			rest = rest[:next]
		}
		if next := strings.Index(rest, "\nGlobal policies:"); next >= 0 {
			rest = rest[:next]
		}
		return strings.TrimSpace(rest)
	}

	for _, tag := range []string{"zp", "gl"} {
		plain := blockFor(tag + "-plain")
		for _, forbidden := range []string{"Dynamic applications:", "Application categories:", "Source countries", "Destination ASNs"} {
			if strings.Contains(plain, forbidden) {
				t.Errorf("%s-plain unexpectedly contains %q:\n%s", tag, forbidden, plain)
			}
		}
		incl := blockFor(tag + "-incl")
		excl := blockFor(tag + "-excl")
		if incl == excl {
			t.Fatalf("%s-incl and %s-excl rendered identically:\n%s", tag, tag, incl)
		}
		for _, want := range []string{
			"    Dynamic applications: junos:TLS",
			"    Application categories: web",
			"    Source countries: US",
			"    Destination ASNs: 13335",
		} {
			if !strings.Contains(incl, want) {
				t.Errorf("%s-incl missing %q:\n%s", tag, want, incl)
			}
		}
		for _, want := range []string{
			"    Source countries (except): US",
			"    Destination ASNs (except): 13335",
		} {
			if !strings.Contains(excl, want) {
				t.Errorf("%s-excl missing %q:\n%s", tag, want, excl)
			}
		}
	}
}
