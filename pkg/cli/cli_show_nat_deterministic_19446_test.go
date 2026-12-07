package cli

import (
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/dataplane"
)

// #19446: local CLI `show security nat source deterministic-nat` must fail
// closed with `not-deterministic` instead of fabricating IPv4 subscriber
// attributions when an IPv4-host deterministic pool is referenced by a nat64
// rule-set.
func TestCLIShowNATDeterministicRefusesNAT64OnlyIPv4Pool19446(t *testing.T) {
	view := deterministicV4CLIView(21)
	view.Config.Security.NAT.NAT64 = []*config.NAT64RuleSet{{
		Name:       "rs64",
		Prefix:     "64:ff9b::/96",
		SourcePool: "cgn-pool",
	}}
	c := &CLI{dp: &appliedViewCLIDP{Manager: dataplane.New(), view: view}}

	fwdOut := captureStdout(t, func() {
		if err := c.showNATDeterministic([]string{"internal-host", "100.64.0.5", "pool", "cgn-pool"}); err != nil {
			t.Fatalf("forward: %v", err)
		}
	})
	if !strings.Contains(fwdOut, "not-deterministic") || strings.Contains(fwdOut, "203.0.113.1") {
		t.Fatalf("#19446 CLI forward must report not-deterministic without fabricating an external IP:\n%s", fwdOut)
	}

	revOut := captureStdout(t, func() {
		if err := c.showNATDeterministic([]string{"nat-ip", "203.0.113.1", "nat-port", "3900", "pool", "cgn-pool"}); err != nil {
			t.Fatalf("reverse: %v", err)
		}
	})
	if !strings.Contains(revOut, "not-deterministic") || strings.Contains(revOut, "100.64.0.5") {
		t.Fatalf("#19446 CLI reverse must report not-deterministic without fabricating subscriber 100.64.0.5:\n%s", revOut)
	}
}
