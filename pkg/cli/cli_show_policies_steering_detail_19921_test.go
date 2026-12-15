package cli

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestCLIShowPoliciesDetailSteeringOverrides19921(t *testing.T) {
	store := newConfigStore(t, filepath.Join(t.TempDir(), "xpf.conf"))
	if err := store.EnterConfigure(); err != nil {
		t.Fatalf("EnterConfigure: %v", err)
	}
	cmds := []string{
		"security zones security-zone trust",
		"security zones security-zone untrust",
		"routing-instances wan-alt instance-type virtual-router",
		"class-of-service forwarding-classes queue 2 expedited-forwarding",
	}
	for _, scope := range []struct{ prefix, tag string }{
		{"security policies from-zone trust to-zone untrust", "zp"},
		{"security policies global", "gl"},
	} {
		for _, spec := range []struct {
			name string
			fc   string
			ri   string
		}{
			{scope.tag + "-plain", "", ""},
			{scope.tag + "-both", "expedited-forwarding", "wan-alt"},
			{scope.tag + "-fc-only", "expedited-forwarding", ""},
			{scope.tag + "-ri-only", "", "wan-alt"},
		} {
			cmds = append(cmds,
				scope.prefix+" policy "+spec.name+" match source-address any",
				scope.prefix+" policy "+spec.name+" match destination-address any",
				scope.prefix+" policy "+spec.name+" match application any",
				scope.prefix+" policy "+spec.name+" then permit",
			)
			if spec.fc != "" {
				cmds = append(cmds, scope.prefix+" policy "+spec.name+" then forwarding-class "+spec.fc)
			}
			if spec.ri != "" {
				cmds = append(cmds, scope.prefix+" policy "+spec.name+" then routing-instance "+spec.ri)
			}
		}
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
			t.Fatalf("policy %q missing:\n%s", name, out)
		}
		rest := out[idx+len(marker):]
		if next := strings.Index(rest, "\nPolicy: "); next >= 0 {
			rest = rest[:next+1]
		}
		return rest
	}

	for _, tag := range []string{"zp", "gl"} {
		plain := blockFor(tag + "-plain")
		if strings.Contains(plain, "Forwarding class:") || strings.Contains(plain, "Routing instance:") {
			t.Errorf("%s-plain unexpectedly showed steering lines:\n%s", tag, plain)
		}
		both := blockFor(tag + "-both")
		if !strings.Contains(both, "  Forwarding class: expedited-forwarding\n") || !strings.Contains(both, "  Routing instance: wan-alt\n") {
			t.Errorf("%s-both missing steering lines:\n%s", tag, both)
		}
		fcOnly := blockFor(tag + "-fc-only")
		if !strings.Contains(fcOnly, "  Forwarding class: expedited-forwarding\n") || strings.Contains(fcOnly, "Routing instance:") {
			t.Errorf("%s-fc-only wrong steering lines:\n%s", tag, fcOnly)
		}
		riOnly := blockFor(tag + "-ri-only")
		if strings.Contains(riOnly, "Forwarding class:") || !strings.Contains(riOnly, "  Routing instance: wan-alt\n") {
			t.Errorf("%s-ri-only wrong steering lines:\n%s", tag, riOnly)
		}
	}
}
