package daemon

import (
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/vishvananda/netlink"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/dhcp"
	"github.com/psaab/xpf/pkg/vipstamp"
)

func TestFailedLinkByIndexKeepsStampedPDWithdrawalNonConverged19762(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	oldPDNow := pdAddrTimeNowFn
	pdAddrTimeNowFn = func() time.Time { return now }
	t.Cleanup(func() { pdAddrTimeNowFn = oldPDNow })
	oldTimeNowRA := timeNowForRA
	timeNowForRA = func() time.Time { return now }
	t.Cleanup(func() { timeNowForRA = oldTimeNowRA })

	store := testStoreWithSetConfig(t, []string{
		"set interfaces ge-0/0/0 unit 0 family inet6 dhcpv6-client client-type stateful",
		"set interfaces ge-0/0/0 unit 0 family inet6 dhcpv6-client update-router-advertisement interface ge-0/0/1.0",
		"set interfaces ge-0/0/1 unit 0 family inet6",
	})

	// Kernel still holds a stamped PD LAN address on ifindex 10, while desired
	// PD set is now empty (prefix withdrawn).
	fk, _ := newFakePDKernelState(t, map[string]int{"ge-0-0-1": 10})
	fk.rows = append(fk.rows, vipstamp.Row{
		LinkIndex: 10,
		Prefix:    netip.MustParsePrefix("2600:1234:1000::1/64"),
		Proto:     vipstamp.ProtoDHCPv6PD,
	})

	// Inject a transient LinkByIndex failure for ifindex 10.
	failLookup := true
	origLinkByIndex := pdAddrLinkByIndexFn
	pdAddrLinkByIndexFn = func(idx int) (netlink.Link, error) {
		if failLookup && idx == 10 {
			return nil, errors.New("transient netlink link-by-index failure")
		}
		return origLinkByIndex(idx)
	}
	t.Cleanup(func() { pdAddrLinkByIndexFn = origLinkByIndex })

	mgr := dhcp.NewManagerForTesting(nil)
	d := &Daemon{
		store:                store,
		dhcp:                 mgr,
		lastStandaloneRAHash: "prior-active-pd-digest",
		raApplyFn:            func(_ []*config.RAInterfaceConfig) error { return nil },
	}
	d.pdAddrActive.Store(true)

	// Pass 1: lookup fails during withdrawal -> must NOT blindly delete row,
	// must return false (non-converged), and must NOT latch the new empty hash.
	if d.reconcileStandaloneRAServices("withdraw-lookup-fail") {
		t.Fatal("reconcileStandaloneRAServices returned true despite unresolved stamped PD row")
	}
	if d.lastStandaloneRAHash != "prior-active-pd-digest" {
		t.Fatalf("lastStandaloneRAHash moved to %q despite unresolved stamped PD row", d.lastStandaloneRAHash)
	}
	if !fk.has("ge-0-0-1", "2600:1234:1000::1/64", vipstamp.ProtoDHCPv6PD) {
		t.Fatal("unresolved stamped PD row was blindly deleted instead of deferred")
	}
	if !d.pdAddrDirty.Load() {
		t.Fatal("pdAddrDirty was not set after unresolved stamped PD row")
	}

	// Pass 2: LinkByIndex recovers with UNCHANGED empty desired set -> retry
	// must withdraw the stamped PD address, converge, and latch the new hash.
	failLookup = false
	if !d.reconcileStandaloneRAServices("withdraw-lookup-retry") {
		t.Fatal("reconcileStandaloneRAServices retry returned false after LinkByIndex recovered")
	}
	if fk.has("ge-0-0-1", "2600:1234:1000::1/64", vipstamp.ProtoDHCPv6PD) {
		t.Fatalf("withdrawn PD row still present after LinkByIndex recovered: rows=%+v", fk.rows)
	}
	if d.pdAddrDirty.Load() {
		t.Fatal("pdAddrDirty remained true after withdrawal converged")
	}
	if d.lastStandaloneRAHash == "prior-active-pd-digest" {
		t.Fatal("lastStandaloneRAHash did not advance after withdrawal converged")
	}
}
