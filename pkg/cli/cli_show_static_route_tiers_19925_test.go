package cli

import (
	"path/filepath"
	"strings"
	"testing"
)

func buildStaticTierStore19925(t *testing.T, m1, m2 string) *CLI {
	t.Helper()
	store := newConfigStore(t, filepath.Join(t.TempDir(), "xpf.conf"))
	if err := store.EnterConfigure(); err != nil {
		t.Fatalf("EnterConfigure: %v", err)
	}
	for _, cmd := range []string{
		"routing-options static route 10.10.0.0/16 qualified-next-hop 192.0.2.1 preference 10",
		"routing-options static route 10.10.0.0/16 qualified-next-hop 192.0.2.1 metric " + m1,
		"routing-options static route 10.10.0.0/16 qualified-next-hop 192.0.2.2 preference 10",
		"routing-options static route 10.10.0.0/16 qualified-next-hop 192.0.2.2 metric " + m2,
		"routing-options static route 10.20.0.0/16 qualified-next-hop 192.0.2.11 preference 10",
		"routing-options static route 10.20.0.0/16 qualified-next-hop 192.0.2.11 metric 15",
		"routing-options static route 10.20.0.0/16 qualified-next-hop 192.0.2.12 preference 10",
		"routing-options static route 10.20.0.0/16 qualified-next-hop 192.0.2.12 metric 15",
		"routing-options rib inet6.0 static route 2001:db8:10::/48 qualified-next-hop 2001:db8::1 preference 10",
		"routing-options rib inet6.0 static route 2001:db8:10::/48 qualified-next-hop 2001:db8::1 metric " + m1,
		"routing-options rib inet6.0 static route 2001:db8:10::/48 qualified-next-hop 2001:db8::2 preference 10",
		"routing-options rib inet6.0 static route 2001:db8:10::/48 qualified-next-hop 2001:db8::2 metric " + m2,
		"routing-instances vr1 instance-type virtual-router",
		"routing-instances vr1 routing-options static route 10.30.0.0/16 qualified-next-hop 198.51.100.1 preference 10",
		"routing-instances vr1 routing-options static route 10.30.0.0/16 qualified-next-hop 198.51.100.1 metric " + m1,
		"routing-instances vr1 routing-options static route 10.30.0.0/16 qualified-next-hop 198.51.100.2 preference 10",
		"routing-instances vr1 routing-options static route 10.30.0.0/16 qualified-next-hop 198.51.100.2 metric " + m2,
	} {
		if err := store.SetFromInput(cmd); err != nil {
			t.Fatalf("SetFromInput(%q): %v", cmd, err)
		}
	}
	if _, err := store.Commit(); err != nil {
		t.Fatalf("Commit: %v", err)
	}
	return &CLI{store: store}
}

func TestCLIShowStaticRouteTiersSwapAndECMP19925(t *testing.T) {
	cFwd := buildStaticTierStore19925(t, "10", "20")
	cRev := buildStaticTierStore19925(t, "20", "10")

	outFwd := captureStdout(t, func() {
		if err := cFwd.showRoutingOptions(); err != nil {
			t.Fatalf("showRoutingOptions(fwd): %v", err)
		}
	})
	outRev := captureStdout(t, func() {
		if err := cRev.showRoutingOptions(); err != nil {
			t.Fatalf("showRoutingOptions(rev): %v", err)
		}
	})
	if outFwd == outRev {
		t.Fatalf("swapping metrics produced identical routing-options output:\n%s", outFwd)
	}
	if idx1, idx2 := strings.Index(outFwd, "192.0.2.1 "), strings.Index(outFwd, "192.0.2.2 "); idx1 < 0 || idx2 < 0 || idx1 > idx2 {
		t.Fatalf("fwd v4 tier order wrong:\n%s", outFwd)
	}
	if idx1, idx2 := strings.Index(outRev, "192.0.2.1 "), strings.Index(outRev, "192.0.2.2 "); idx1 < 0 || idx2 < 0 || idx2 > idx1 {
		t.Fatalf("rev v4 tier order did not flip:\n%s", outRev)
	}
	if idx1, idx2 := strings.Index(outRev, "2001:db8::1 "), strings.Index(outRev, "2001:db8::2 "); idx1 < 0 || idx2 < 0 || idx2 > idx1 {
		t.Fatalf("rev v6 tier order did not flip:\n%s", outRev)
	}
	// Equal-metric ECMP hops share tier 1.
	for _, want := range []string{"192.0.2.11", "192.0.2.12"} {
		found := false
		for _, ln := range strings.Split(outFwd, "\n") {
			if strings.Contains(ln, want) && strings.Contains(ln, "tier 1 metric 15") {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("ECMP hop %s missing shared tier 1 metric 15:\n%s", want, outFwd)
		}
	}

	instFwd := captureStdout(t, func() {
		if err := cFwd.showRoutingInstances(true); err != nil {
			t.Fatalf("showRoutingInstances(fwd): %v", err)
		}
	})
	instRev := captureStdout(t, func() {
		if err := cRev.showRoutingInstances(true); err != nil {
			t.Fatalf("showRoutingInstances(rev): %v", err)
		}
	})
	if instFwd == instRev {
		t.Fatalf("swapping metrics produced identical routing-instances output:\n%s", instFwd)
	}
	if !strings.Contains(instFwd, "10.30.0.0/16 -> 198.51.100.1 (tier 1, pref 10, metric 10)") ||
		!strings.Contains(instFwd, "10.30.0.0/16 -> 198.51.100.2 (tier 2, pref 10, metric 20)") {
		t.Fatalf("instance fwd tiers missing:\n%s", instFwd)
	}
	if !strings.Contains(instRev, "10.30.0.0/16 -> 198.51.100.2 (tier 1, pref 10, metric 10)") ||
		!strings.Contains(instRev, "10.30.0.0/16 -> 198.51.100.1 (tier 2, pref 10, metric 20)") {
		t.Fatalf("instance rev tiers did not reverse:\n%s", instRev)
	}
}
