package cli

import (
	"path/filepath"
	"strings"
	"testing"
)

// #19642 (PM05): local CLI `show security policies detail` must render L7
// dynamic-application/category and GeoIP country/ASN selectors + exclusions
// for both zone-pair and global policies so rules differing in only one such
// selector never render equivalently.
func TestCLIShowPoliciesDetailRendersNewSelectors19642(t *testing.T) {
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

	c := &CLI{store: store}
	out := captureStdout(t, func() {
		if err := c.showPoliciesDetail(store.ActiveConfig(), "", ""); err != nil {
			t.Fatalf("showPoliciesDetail: %v", err)
		}
	})

	blockFor := func(name string) string {
		marker := "Policy: " + name + ", "
		idx := strings.Index(out, marker)
		if idx < 0 {
			t.Fatalf("policy %q missing from detail output:\n%s", name, out)
		}
		rest := out[idx+len(marker):]
		if nl := strings.IndexByte(rest, '\n'); nl >= 0 {
			rest = rest[nl+1:]
		}
		if next := strings.Index(rest, "Policy: "); next >= 0 {
			rest = rest[:next]
		}
		if next := strings.Index(rest, "\nGlobal policies:"); next >= 0 {
			rest = rest[:next]
		}
		// Strip sequence number line so two rules differing only in a selector
		// have identical bodies if and only if that selector was omitted.
		var lines []string
		for _, ln := range strings.Split(rest, "\n") {
			if strings.HasPrefix(ln, "  Sequence number:") {
				continue
			}
			lines = append(lines, ln)
		}
		return strings.TrimSpace(strings.Join(lines, "\n"))
	}

	for _, tag := range []string{"zp", "gl"} {
		wantLines := map[string]string{
			tag + "-dynapp": "  Dynamic applications: junos:TLS",
			tag + "-cat":    "  Application categories: web",
			tag + "-sc":     "  Source countries: US",
			tag + "-sc-ex":  "  Source countries (except): US",
			tag + "-dc":     "  Destination countries: RU",
			tag + "-dc-ex":  "  Destination countries (except): RU",
			tag + "-sa":     "  Source ASNs: 64512",
			tag + "-sa-ex":  "  Source ASNs (except): 64512",
			tag + "-da":     "  Destination ASNs: 13335",
			tag + "-da-ex":  "  Destination ASNs (except): 13335",
		}
		baseBlk := blockFor(tag + "-base")
		for name, want := range wantLines {
			blk := blockFor(name)
			if blk == baseBlk {
				t.Fatalf("%s rendered identically to %s-base:\n%s", name, tag, blk)
			}
			if !strings.Contains(blk, want) {
				t.Fatalf("%s missing %q in:\n%s", name, want, blk)
			}
		}
		for _, pair := range [][2]string{
			{tag + "-sc", tag + "-sc-ex"},
			{tag + "-dc", tag + "-dc-ex"},
			{tag + "-sa", tag + "-sa-ex"},
			{tag + "-da", tag + "-da-ex"},
		} {
			if blockFor(pair[0]) == blockFor(pair[1]) {
				t.Fatalf("excluded rule %s collapsed onto positive rule %s", pair[1], pair[0])
			}
		}
	}
}
