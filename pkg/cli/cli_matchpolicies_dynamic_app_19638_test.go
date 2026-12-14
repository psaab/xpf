package cli

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/policymatch"
)

// #19638 (PM01): Both local CLI `show security match-policies` AND `test policy`
// must print the indeterminate L7 note (never a fabricated "Default deny") for
// unclassified tuples hitting L7 rules, and distinguish two classified outcomes
// for the same 5-tuple.
func TestCLIMatchPoliciesAndTestPolicyDynamicApp19638(t *testing.T) {
	store := newConfigStore(t, filepath.Join(t.TempDir(), "xpf.conf"))
	if err := store.EnterConfigure(); err != nil {
		t.Fatalf("EnterConfigure: %v", err)
	}
	cmds := []string{
		"services application-identification enable",
		"security zones security-zone trust",
		"security zones security-zone untrust",
		"security policies from-zone trust to-zone untrust policy allow-tls match source-address any",
		"security policies from-zone trust to-zone untrust policy allow-tls match destination-address any",
		"security policies from-zone trust to-zone untrust policy allow-tls match application any",
		"security policies from-zone trust to-zone untrust policy allow-tls match dynamic-application junos:TLS",
		"security policies from-zone trust to-zone untrust policy allow-tls then permit",
		"security policies from-zone trust to-zone untrust policy deny-quic match source-address any",
		"security policies from-zone trust to-zone untrust policy deny-quic match destination-address any",
		"security policies from-zone trust to-zone untrust policy deny-quic match application any",
		"security policies from-zone trust to-zone untrust policy deny-quic match dynamic-application junos:QUIC",
		"security policies from-zone trust to-zone untrust policy deny-quic then deny",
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
	baseArgs := []string{"from-zone", "trust", "to-zone", "untrust", "source-ip", "10.0.1.1", "destination-ip", "198.51.100.1", "protocol", "tcp", "destination-port", "443"}

	for _, surface := range []struct {
		name string
		run  func([]string) error
	}{
		{"showMatchPolicies", func(a []string) error { return c.showMatchPolicies(store.ActiveConfig(), a) }},
		{"testPolicy", c.testPolicy},
	} {
		t.Run(surface.name, func(t *testing.T) {
			unclass := captureStdout(t, func() {
				if err := surface.run(baseArgs); err != nil {
					t.Fatalf("unclassified error: %v", err)
				}
			})
			if !strings.Contains(unclass, policymatch.DynamicAppNotePrefix) {
				t.Fatalf("unclassified missing indeterminate note:\n%s", unclass)
			}
			if strings.Contains(unclass, "Default deny") || strings.Contains(unclass, "No matching policy") {
				t.Fatalf("unclassified fabricated default verdict:\n%s", unclass)
			}

			tlsOut := captureStdout(t, func() {
				if err := surface.run(append(append([]string(nil), baseArgs...), "dynamic-application", "junos:TLS")); err != nil {
					t.Fatalf("TLS error: %v", err)
				}
			})
			if !strings.Contains(tlsOut, "allow-tls") || !strings.Contains(tlsOut, "permit") {
				t.Fatalf("TLS expected permit allow-tls:\n%s", tlsOut)
			}

			quicOut := captureStdout(t, func() {
				if err := surface.run(append(append([]string(nil), baseArgs...), "dynamic-application", "junos:QUIC")); err != nil {
					t.Fatalf("QUIC error: %v", err)
				}
			})
			if !strings.Contains(quicOut, "deny-quic") || !strings.Contains(quicOut, "deny") {
				t.Fatalf("QUIC expected deny deny-quic:\n%s", quicOut)
			}
		})
	}
}
