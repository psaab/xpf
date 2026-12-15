package dhcp

import (
	"errors"
	"net/netip"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
)

func TestRemoveAddressViaOpsOutcomeClassification19887(t *testing.T) {
	m := &Manager{}
	lease := &Lease{
		Interface: "wan0",
		Family:    AFInet,
		Address:   netip.MustParsePrefix("198.51.100.10/24"),
		LeaseTime: time.Hour,
		Obtained:  time.Now(),
	}
	dummyLink := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "wan0", Index: 7}}

	t.Run("AddrDelSuccessReturnsDeleted", func(t *testing.T) {
		outcome, err := m.removeAddressViaOps("wan0", lease,
			func(string) (netlink.Link, error) { return dummyLink, nil },
			func(netlink.Link, *netlink.Addr) error { return nil },
		)
		if err != nil || outcome != addrRemoveDeleted {
			t.Fatalf("got (%v, %v), want (addrRemoveDeleted, nil)", outcome, err)
		}
	})

	t.Run("AddrDelEADDRNOTAVAILReturnsAbsent", func(t *testing.T) {
		outcome, err := m.removeAddressViaOps("wan0", lease,
			func(string) (netlink.Link, error) { return dummyLink, nil },
			func(netlink.Link, *netlink.Addr) error { return syscall.EADDRNOTAVAIL },
		)
		if err != nil || outcome != addrRemoveAbsent {
			t.Fatalf("got (%v, %v), want (addrRemoveAbsent, nil)", outcome, err)
		}
	})

	t.Run("LinkNotFoundReturnsAbsent", func(t *testing.T) {
		outcome, err := m.removeAddressViaOps("wan0", lease,
			func(string) (netlink.Link, error) { return nil, netlink.LinkNotFoundError{} },
			func(netlink.Link, *netlink.Addr) error {
				t.Fatal("AddrDel must not run when LinkByName returned LinkNotFoundError")
				return nil
			},
		)
		if err != nil || outcome != addrRemoveAbsent {
			t.Fatalf("got (%v, %v), want (addrRemoveAbsent, nil)", outcome, err)
		}
	})

	t.Run("TransientLinkLookupErrorReturnsUncertain", func(t *testing.T) {
		outcome, err := m.removeAddressViaOps("wan0", lease,
			func(string) (netlink.Link, error) { return nil, syscall.EBUSY },
			func(netlink.Link, *netlink.Addr) error {
				t.Fatal("AddrDel must not run when LinkByName failed")
				return nil
			},
		)
		if err == nil || outcome != addrRemoveUncertain {
			t.Fatalf("got (%v, %v), want (addrRemoveUncertain, non-nil err)", outcome, err)
		}
	})

	t.Run("TransientAddrDelErrorReturnsUncertain", func(t *testing.T) {
		outcome, err := m.removeAddressViaOps("wan0", lease,
			func(string) (netlink.Link, error) { return dummyLink, nil },
			func(netlink.Link, *netlink.Addr) error { return syscall.EBUSY },
		)
		if err == nil || outcome != addrRemoveUncertain {
			t.Fatalf("got (%v, %v), want (addrRemoveUncertain, non-nil err)", outcome, err)
		}
	})
}

func TestCommitLeaseRemoveFirstAbortsOnUncertainDelete19887(t *testing.T) {
	prevDebounce := recompileDebounce
	recompileDebounce = 15 * time.Millisecond
	t.Cleanup(func() { recompileDebounce = prevDebounce })

	key := clientKey{iface: "wan0", family: AFInet}
	dummyLink := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "wan0", Index: 7}}

	t.Run("SameSubnetIPv4UncertainAddrDelAbortsAndPreservesPrev", func(t *testing.T) {
		stateDir := t.TempDir()
		prev := &Lease{
			Interface: "wan0",
			Family:    AFInet,
			Address:   netip.MustParsePrefix("198.51.100.10/24"),
			LeaseTime: time.Hour,
			Obtained:  time.Now(),
		}
		next := &Lease{
			Interface: "wan0",
			Family:    AFInet,
			Address:   netip.MustParsePrefix("198.51.100.11/24"),
			LeaseTime: time.Hour,
			Obtained:  time.Now(),
		}

		var notifyCount atomic.Int32
		var applyCalls int
		m := &Manager{
			leases:       map[clientKey]*Lease{key: prev},
			delegatedPDs: map[string][]DelegatedPrefix{},
			stateDir:     stateDir,
			onAddressChange: func() {
				notifyCount.Add(1)
			},
			applyAddressForTest: func(_ string, _ *Lease) error {
				applyCalls++
				return nil
			},
		}
		m.removeAddressResultForTest = func(iface string, lease *Lease) (addrRemoveOutcome, error) {
			return m.removeAddressViaOps(iface, lease,
				func(string) (netlink.Link, error) { return dummyLink, nil },
				func(netlink.Link, *netlink.Addr) error { return syscall.EBUSY },
			)
		}
		if !m.persistLease(key, prev) {
			t.Fatal("failed to persist initial lease")
		}

		err := m.commitLease(key, next, prev, nil, nil, false)
		if err == nil {
			t.Fatal("expected commitLease error when required AddrDel fails with EBUSY")
		}
		if !errors.Is(err, syscall.EBUSY) {
			t.Fatalf("commitLease err = %v, want wrapped EBUSY", err)
		}
		if applyCalls != 0 {
			t.Fatalf("applyAddress called %d times, want 0 after uncertain prerequisite delete", applyCalls)
		}
		if got := m.LeaseFor("wan0", AFInet); got == nil || got.Address != prev.Address {
			t.Fatalf("LeaseFor = %+v, want authoritative prev %s", got, prev.Address)
		}
		persisted, _, ok := m.loadPersistedLease(key, "", time.Now())
		if !ok || persisted == nil || persisted.Address != prev.Address {
			t.Fatalf("persisted lease = (%+v, %v), want intact prev %s", persisted, ok, prev.Address)
		}
		time.Sleep(40 * time.Millisecond)
		if notifyCount.Load() != 0 {
			t.Fatalf("onAddressChange count = %d, want 0 on aborted replacement", notifyCount.Load())
		}
	})

	t.Run("SameIPDiffPrefixUncertainLinkLookupAbortsAndPreservesPrev", func(t *testing.T) {
		prev := &Lease{
			Interface: "wan0",
			Family:    AFInet,
			Address:   netip.MustParsePrefix("198.51.100.10/24"),
			LeaseTime: time.Hour,
			Obtained:  time.Now(),
		}
		next := &Lease{
			Interface: "wan0",
			Family:    AFInet,
			Address:   netip.MustParsePrefix("198.51.100.10/25"),
			LeaseTime: time.Hour,
			Obtained:  time.Now(),
		}
		var applyCalls int
		m := &Manager{
			leases:       map[clientKey]*Lease{key: prev},
			delegatedPDs: map[string][]DelegatedPrefix{},
			applyAddressForTest: func(_ string, _ *Lease) error {
				applyCalls++
				return nil
			},
		}
		m.removeAddressResultForTest = func(iface string, lease *Lease) (addrRemoveOutcome, error) {
			return m.removeAddressViaOps(iface, lease,
				func(string) (netlink.Link, error) { return nil, syscall.EBUSY },
				func(netlink.Link, *netlink.Addr) error { return nil },
			)
		}
		if err := m.commitLease(key, next, prev, nil, nil, false); !errors.Is(err, syscall.EBUSY) {
			t.Fatalf("commitLease err = %v, want wrapped EBUSY", err)
		}
		if applyCalls != 0 {
			t.Fatalf("applyAddress called %d times, want 0", applyCalls)
		}
		if got := m.LeaseFor("wan0", AFInet); got == nil || got.Address != prev.Address {
			t.Fatalf("LeaseFor = %+v, want intact prev %s", got, prev.Address)
		}
	})

	t.Run("SameSubnetIPv4ConfirmedAbsentAllowsReplacement", func(t *testing.T) {
		stateDir := t.TempDir()
		prev := &Lease{
			Interface: "wan0",
			Family:    AFInet,
			Address:   netip.MustParsePrefix("198.51.100.10/24"),
			LeaseTime: time.Hour,
			Obtained:  time.Now(),
		}
		next := &Lease{
			Interface: "wan0",
			Family:    AFInet,
			Address:   netip.MustParsePrefix("198.51.100.11/24"),
			LeaseTime: time.Hour,
			Obtained:  time.Now(),
		}

		var notifyCount atomic.Int32
		var ops []string
		m := &Manager{
			leases:       map[clientKey]*Lease{key: prev},
			delegatedPDs: map[string][]DelegatedPrefix{},
			stateDir:     stateDir,
			onAddressChange: func() {
				notifyCount.Add(1)
			},
			applyAddressForTest: func(_ string, l *Lease) error {
				ops = append(ops, "apply:"+l.Address.String())
				return nil
			},
		}
		m.removeAddressResultForTest = func(iface string, lease *Lease) (addrRemoveOutcome, error) {
			ops = append(ops, "remove:"+lease.Address.String())
			return m.removeAddressViaOps(iface, lease,
				func(string) (netlink.Link, error) { return dummyLink, nil },
				func(netlink.Link, *netlink.Addr) error { return syscall.EADDRNOTAVAIL },
			)
		}

		if err := m.commitLease(key, next, prev, nil, nil, false); err != nil {
			t.Fatalf("commitLease: %v", err)
		}
		if len(ops) != 2 || ops[0] != "remove:198.51.100.10/24" || ops[1] != "apply:198.51.100.11/24" {
			t.Fatalf("ops = %v, want [remove:198.51.100.10/24 apply:198.51.100.11/24]", ops)
		}
		if got := m.LeaseFor("wan0", AFInet); got == nil || got.Address != next.Address {
			t.Fatalf("LeaseFor = %+v, want %s", got, next.Address)
		}
		deadline := time.Now().Add(time.Second)
		for time.Now().Before(deadline) && notifyCount.Load() == 0 {
			time.Sleep(10 * time.Millisecond)
		}
		if notifyCount.Load() < 1 {
			t.Fatalf("onAddressChange count = %d, want >= 1", notifyCount.Load())
		}
	})

	t.Run("SameSubnetIPv4ConfirmedDeletedAllowsReplacement", func(t *testing.T) {
		prev := &Lease{
			Interface: "wan0",
			Family:    AFInet,
			Address:   netip.MustParsePrefix("198.51.100.10/24"),
			LeaseTime: time.Hour,
			Obtained:  time.Now(),
		}
		next := &Lease{
			Interface: "wan0",
			Family:    AFInet,
			Address:   netip.MustParsePrefix("198.51.100.11/24"),
			LeaseTime: time.Hour,
			Obtained:  time.Now(),
		}

		var ops []string
		m := &Manager{
			leases:       map[clientKey]*Lease{key: prev},
			delegatedPDs: map[string][]DelegatedPrefix{},
			applyAddressForTest: func(_ string, l *Lease) error {
				ops = append(ops, "apply:"+l.Address.String())
				return nil
			},
		}
		m.removeAddressResultForTest = func(iface string, lease *Lease) (addrRemoveOutcome, error) {
			ops = append(ops, "remove:"+lease.Address.String())
			return m.removeAddressViaOps(iface, lease,
				func(string) (netlink.Link, error) { return dummyLink, nil },
				func(netlink.Link, *netlink.Addr) error { return nil },
			)
		}

		if err := m.commitLease(key, next, prev, nil, nil, false); err != nil {
			t.Fatalf("commitLease: %v", err)
		}
		if len(ops) != 2 || ops[0] != "remove:198.51.100.10/24" || ops[1] != "apply:198.51.100.11/24" {
			t.Fatalf("ops = %v, want [remove:198.51.100.10/24 apply:198.51.100.11/24]", ops)
		}
		if got := m.LeaseFor("wan0", AFInet); got == nil || got.Address != next.Address {
			t.Fatalf("LeaseFor = %+v, want %s", got, next.Address)
		}
	})
}
