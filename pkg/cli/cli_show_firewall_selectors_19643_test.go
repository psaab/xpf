package cli

import (
	"path/filepath"
	"strings"
	"testing"
)

// #19643 (PM06): local CLI `show firewall` and `show firewall filter <name>`
// must render packet-length, dynamic-application/category, and GeoIP/ASN
// selectors on both inet and inet6 so constrained terms never render as
// unconditional actions.
func TestCLIShowFirewallSingleConditionSelectors19643(t *testing.T) {
	store := newConfigStore(t, filepath.Join(t.TempDir(), "xpf.conf"))
	if err := store.EnterConfigure(); err != nil {
		t.Fatalf("EnterConfigure: %v", err)
	}
	cmds := []string{
		"services application-identification enable",
		"firewall family inet filter f4 term pktlen from packet-length 64-128",
		"firewall family inet filter f4 term pktlen then discard",
		"firewall family inet filter f4 term app from dynamic-application junos:TLS",
		"firewall family inet filter f4 term app then discard",
		"firewall family inet filter f4 term cat from application-category web",
		"firewall family inet filter f4 term cat then discard",
		"firewall family inet filter f4 term geo from source-country RU",
		"firewall family inet filter f4 term geo then discard",
		"firewall family inet filter f4 term asn from destination-asn-except 13335",
		"firewall family inet filter f4 term asn then discard",
		"firewall family inet filter f4 term uncond then discard",
		"firewall family inet6 filter f6 term pktlen6 from packet-length 1280-1500",
		"firewall family inet6 filter f6 term pktlen6 then discard",
		"firewall family inet6 filter f6 term geo6 from source-country-except US",
		"firewall family inet6 filter f6 term geo6 then discard",
		"firewall family inet6 filter f6 term uncond6 then discard",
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
	check := func(t *testing.T, out, term, wantFrom, controlTerm string) {
		t.Helper()
		blk := cliTermBlock15173(t, out, term)
		ctrl := cliTermBlock15173(t, out, controlTerm)
		if blk == ctrl {
			t.Fatalf("term %q rendered identically to unconditional control %q:\n%s", term, controlTerm, blk)
		}
		if !strings.Contains(blk, wantFrom) {
			t.Fatalf("term %q missing %q:\n%s", term, wantFrom, blk)
		}
	}

	allOut := captureStdout(t, func() {
		if err := c.showFirewallFilters(); err != nil {
			t.Fatalf("showFirewallFilters: %v", err)
		}
	})
	check(t, allOut, "pktlen", "    from packet-length 64-128\n", "uncond")
	check(t, allOut, "app", "    from dynamic-application junos:TLS\n", "uncond")
	check(t, allOut, "cat", "    from application-category web\n", "uncond")
	check(t, allOut, "geo", "    from source-country RU\n", "uncond")
	check(t, allOut, "asn", "    from destination-asn-except 13335\n", "uncond")
	check(t, allOut, "pktlen6", "    from packet-length 1280-1500\n", "uncond6")
	check(t, allOut, "geo6", "    from source-country-except US\n", "uncond6")

	f4Out := captureStdout(t, func() {
		if err := c.showFirewallFilter("f4", "inet"); err != nil {
			t.Fatalf("showFirewallFilter(f4): %v", err)
		}
	})
	check(t, f4Out, "pktlen", "    from packet-length 64-128\n", "uncond")
	check(t, f4Out, "geo", "    from source-country RU\n", "uncond")

	f6Out := captureStdout(t, func() {
		if err := c.showFirewallFilter("f6", "inet6"); err != nil {
			t.Fatalf("showFirewallFilter(f6): %v", err)
		}
	})
	check(t, f6Out, "pktlen6", "    from packet-length 1280-1500\n", "uncond6")
	check(t, f6Out, "geo6", "    from source-country-except US\n", "uncond6")
}
