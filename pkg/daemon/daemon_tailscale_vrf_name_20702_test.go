package daemon

import (
	"strconv"
	"testing"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/routing"
	"github.com/vishvananda/netlink"
)

func TestTailscalePrefixedRoutingInstanceResolvesCanonicalVRF20702(t *testing.T) {
	ops := newFakeTailscaleLinkOps()
	ops.links["vrf-cust"] = &netlink.Tuntap{LinkAttrs: netlink.LinkAttrs{Name: "vrf-cust", Index: 101}}
	ops.links["vrf-vrf-cust"] = &netlink.Tuntap{LinkAttrs: netlink.LinkAttrs{Name: "vrf-vrf-cust", Index: 202}}

	// Prefixed instance "vrf-cust" must target canonical routing.VRFDeviceName("vrf-cust")
	// ("vrf-vrf-cust"), never the sibling instance "cust"'s device ("vrf-cust").
	wantPrefixedDev := routing.VRFDeviceName("vrf-cust")
	if wantPrefixedDev != "vrf-vrf-cust" {
		t.Fatalf("routing.VRFDeviceName(vrf-cust) = %q, want vrf-vrf-cust", wantPrefixedDev)
	}
	if got := tailscaleControlSocketVRF("vrf-cust"); got != wantPrefixedDev {
		t.Fatalf("tailscaleControlSocketVRF(vrf-cust) = %q, want %q", got, wantPrefixedDev)
	}
	if _, err := ensureTailscaleLogicalLink(&config.TailscaleConfig{
		Interface:       "ts0",
		RoutingInstance: "vrf-cust",
	}, ops); err != nil {
		t.Fatalf("ensureTailscaleLogicalLink(vrf-cust): %v", err)
	}
	if got := ops.masters["ts0"]; got != 202 {
		t.Fatalf("ts0 master for instance vrf-cust = %d, want 202 (vrf-vrf-cust, not sibling 101 vrf-cust)", got)
	}

	// Route manager table identity also resolves from logical "vrf-cust", distinct from "cust".
	rm := &daemonTailscaleRouteManager{}
	tablePrefixed, err := rm.resolveTable("vrf-cust")
	if err != nil {
		t.Fatalf("resolveTable(vrf-cust): %v", err)
	}
	wantTablePrefixed := strconv.Itoa(config.StableRoutingInstanceTableID("vrf-cust"))
	if tablePrefixed != wantTablePrefixed {
		t.Fatalf("resolveTable(vrf-cust) = %q, want %q", tablePrefixed, wantTablePrefixed)
	}
	tablePlain, err := rm.resolveTable("cust")
	if err != nil {
		t.Fatalf("resolveTable(cust): %v", err)
	}
	if tablePrefixed == tablePlain {
		t.Fatalf("expected distinct route tables for vrf-cust (%s) and cust (%s)", tablePrefixed, tablePlain)
	}

	// Plain instance "cust" continues mapping to "vrf-cust".
	if got := tailscaleControlSocketVRF("cust"); got != "vrf-cust" {
		t.Fatalf("tailscaleControlSocketVRF(cust) = %q, want vrf-cust", got)
	}
	if _, err := ensureTailscaleLogicalLink(&config.TailscaleConfig{
		Interface:       "ts0",
		RoutingInstance: "cust",
	}, ops); err != nil {
		t.Fatalf("ensureTailscaleLogicalLink(cust): %v", err)
	}
	if got := ops.masters["ts0"]; got != 101 {
		t.Fatalf("ts0 master for instance cust = %d, want 101 (vrf-cust)", got)
	}

	// When vrf-vrf-cust is absent while sibling vrf-cust exists, instance "vrf-cust"
	// must fail rather than falling back to the raw name "vrf-cust".
	delete(ops.links, "vrf-vrf-cust")
	if _, err := ensureTailscaleLogicalLink(&config.TailscaleConfig{
		Interface:       "ts0",
		RoutingInstance: "vrf-cust",
	}, ops); err == nil {
		t.Fatal("expected error when vrf-vrf-cust is absent; raw-name fallback must not select sibling vrf-cust")
	}

	// Default-table aliases remain separate and unbind any previous VRF master.
	for _, alias := range []string{"", "main", "default", "inet.0", "inet6.0"} {
		if got := tailscaleControlSocketVRF(alias); got != "" {
			t.Fatalf("tailscaleControlSocketVRF(%q) = %q, want empty", alias, got)
		}
		if _, err := ensureTailscaleLogicalLink(&config.TailscaleConfig{
			Interface:       "ts0",
			RoutingInstance: alias,
		}, ops); err != nil {
			t.Fatalf("ensureTailscaleLogicalLink(%q): %v", alias, err)
		}
		if got := ops.masters["ts0"]; got != 0 {
			t.Fatalf("ts0 master after default alias %q = %d, want 0 (unbound)", alias, got)
		}
	}
}
