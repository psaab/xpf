package dhcp

import (
	"errors"
	"net/netip"
	"os"
	"sync/atomic"
	"testing"
	"time"
)

func TestCommitLeaseReplacementPreservesOrWithdrawsConsistently19758(t *testing.T) {
	prevDebounce := recompileDebounce
	recompileDebounce = 15 * time.Millisecond
	t.Cleanup(func() { recompileDebounce = prevDebounce })

	key := clientKey{iface: "wan0", family: AFInet}

	t.Run("CrossSubnetIPv4ApplyFailureNeverRemovesPreviousAddress", func(t *testing.T) {
		prev := &Lease{
			Interface: "wan0",
			Family:    AFInet,
			Address:   netip.MustParsePrefix("192.0.2.10/24"),
			LeaseTime: time.Hour,
			Obtained:  time.Now(),
		}
		next := &Lease{
			Interface: "wan0",
			Family:    AFInet,
			Address:   netip.MustParsePrefix("198.51.100.20/24"),
			LeaseTime: time.Hour,
			Obtained:  time.Now(),
		}

		var ops []string
		m := &Manager{
			leases:       map[clientKey]*Lease{key: prev},
			delegatedPDs: map[string][]DelegatedPrefix{},
			applyAddressForTest: func(_ string, l *Lease) error {
				ops = append(ops, "apply:"+l.Address.String())
				return errors.New("netlink EBUSY")
			},
			removeAddressForTest: func(_ string, l *Lease) {
				ops = append(ops, "remove:"+l.Address.String())
			},
		}

		if err := m.commitLease(key, next, prev, nil, nil, false); err == nil {
			t.Fatal("expected commitLease error on applyAddress failure")
		}
		if len(ops) != 1 || ops[0] != "apply:198.51.100.20/24" {
			t.Fatalf("ops = %v, want only [apply:198.51.100.20/24] (prev must not be removed)", ops)
		}
		if got := m.LeaseFor("wan0", AFInet); got == nil || got.Address != prev.Address {
			t.Fatalf("LeaseFor = %+v, want intact prev %s", got, prev.Address)
		}
	})

	t.Run("CrossSubnetIPv4SuccessStagesNewBeforeRemovingOld", func(t *testing.T) {
		prev := &Lease{
			Interface: "wan0",
			Family:    AFInet,
			Address:   netip.MustParsePrefix("192.0.2.10/24"),
			LeaseTime: time.Hour,
			Obtained:  time.Now(),
		}
		next := &Lease{
			Interface: "wan0",
			Family:    AFInet,
			Address:   netip.MustParsePrefix("198.51.100.20/24"),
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
			removeAddressForTest: func(_ string, l *Lease) {
				ops = append(ops, "remove:"+l.Address.String())
			},
		}

		if err := m.commitLease(key, next, prev, nil, nil, false); err != nil {
			t.Fatalf("commitLease: %v", err)
		}
		if len(ops) != 2 || ops[0] != "apply:198.51.100.20/24" || ops[1] != "remove:192.0.2.10/24" {
			t.Fatalf("ops = %v, want [apply:198.51.100.20/24 remove:192.0.2.10/24]", ops)
		}
		if got := m.LeaseFor("wan0", AFInet); got == nil || got.Address != next.Address {
			t.Fatalf("LeaseFor = %+v, want %s", got, next.Address)
		}
	})

	t.Run("SameSubnetIPv4RemovesPrevBeforeApplyAvoidingSecondaryCascade", func(t *testing.T) {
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
			Address:   netip.MustParsePrefix("198.51.100.20/24"),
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
			removeAddressForTest: func(_ string, l *Lease) {
				ops = append(ops, "remove:"+l.Address.String())
			},
		}

		if err := m.commitLease(key, next, prev, nil, nil, false); err != nil {
			t.Fatalf("commitLease: %v", err)
		}
		wantOps := []string{"remove:198.51.100.10/24", "apply:198.51.100.20/24"}
		if len(ops) != len(wantOps) || ops[0] != wantOps[0] || ops[1] != wantOps[1] {
			t.Fatalf("ops = %v, want %v (prev must be removed first to prevent promote_secondaries=0 cascade)", ops, wantOps)
		}
		if got := m.LeaseFor("wan0", AFInet); got == nil || got.Address != next.Address {
			t.Fatalf("LeaseFor = %+v, want %s", got, next.Address)
		}
	})

	t.Run("SameSubnetIPv4ApplyFailureRestoresPreviousAddress", func(t *testing.T) {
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
			Address:   netip.MustParsePrefix("198.51.100.20/24"),
			LeaseTime: time.Hour,
			Obtained:  time.Now(),
		}

		var ops []string
		m := &Manager{
			leases:       map[clientKey]*Lease{key: prev},
			delegatedPDs: map[string][]DelegatedPrefix{},
			applyAddressForTest: func(_ string, l *Lease) error {
				ops = append(ops, "apply:"+l.Address.String())
				if l.Address == next.Address {
					return errors.New("apply .20 failed")
				}
				return nil
			},
			removeAddressForTest: func(_ string, l *Lease) {
				ops = append(ops, "remove:"+l.Address.String())
			},
		}

		if err := m.commitLease(key, next, prev, nil, nil, false); err == nil {
			t.Fatal("expected commitLease error")
		}
		wantOps := []string{"remove:198.51.100.10/24", "apply:198.51.100.20/24", "apply:198.51.100.10/24"}
		if len(ops) != len(wantOps) || ops[0] != wantOps[0] || ops[1] != wantOps[1] || ops[2] != wantOps[2] {
			t.Fatalf("ops = %v, want %v", ops, wantOps)
		}
		if got := m.LeaseFor("wan0", AFInet); got == nil || got.Address != prev.Address {
			t.Fatalf("LeaseFor = %+v, want restored prev %s", got, prev.Address)
		}
	})

	t.Run("SameSubnetIPv4UnrestorableFailureWithdrawsAndNotifies", func(t *testing.T) {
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
			Address:   netip.MustParsePrefix("198.51.100.20/24"),
			LeaseTime: time.Hour,
			Obtained:  time.Now(),
		}

		var notifyCount atomic.Int32
		m := &Manager{
			leases:       map[clientKey]*Lease{key: prev},
			delegatedPDs: map[string][]DelegatedPrefix{},
			stateDir:     stateDir,
			onAddressChange: func() {
				notifyCount.Add(1)
			},
			applyAddressForTest: func(_ string, _ *Lease) error {
				return errors.New("link down")
			},
			removeAddressForTest: func(_ string, _ *Lease) {},
		}
		if !m.persistLease(key, prev) {
			t.Fatal("failed to persist initial lease")
		}

		if err := m.commitLease(key, next, prev, nil, nil, false); err == nil {
			t.Fatal("expected commitLease error")
		}
		if got := m.LeaseFor("wan0", AFInet); got != nil {
			t.Fatalf("LeaseFor = %+v, want nil after unrestorable same-subnet removal", got)
		}
		deadline := time.Now().Add(time.Second)
		for time.Now().Before(deadline) && notifyCount.Load() == 0 {
			time.Sleep(10 * time.Millisecond)
		}
		if notifyCount.Load() < 1 {
			t.Fatalf("onAddressChange count = %d, want >= 1", notifyCount.Load())
		}
	})

	t.Run("SameSubnetIPv6StillStagesNewBeforeRemovingOld", func(t *testing.T) {
		key6 := clientKey{iface: "wan0", family: AFInet6}
		prev := &Lease{
			Interface: "wan0",
			Family:    AFInet6,
			Address:   netip.MustParsePrefix("2001:db8::10/64"),
			LeaseTime: time.Hour,
			Obtained:  time.Now(),
		}
		next := &Lease{
			Interface: "wan0",
			Family:    AFInet6,
			Address:   netip.MustParsePrefix("2001:db8::20/64"),
			LeaseTime: time.Hour,
			Obtained:  time.Now(),
		}

		var ops []string
		m := &Manager{
			leases:       map[clientKey]*Lease{key6: prev},
			delegatedPDs: map[string][]DelegatedPrefix{},
			applyAddressForTest: func(_ string, l *Lease) error {
				ops = append(ops, "apply:"+l.Address.String())
				return nil
			},
			removeAddressForTest: func(_ string, l *Lease) {
				ops = append(ops, "remove:"+l.Address.String())
			},
		}

		if err := m.commitLease(key6, next, prev, nil, nil, false); err != nil {
			t.Fatalf("commitLease v6: %v", err)
		}
		wantOps := []string{"apply:2001:db8::20/64", "remove:2001:db8::10/64"}
		if len(ops) != len(wantOps) || ops[0] != wantOps[0] || ops[1] != wantOps[1] {
			t.Fatalf("ops = %v, want %v", ops, wantOps)
		}
	})

	t.Run("SameIPDiffPrefixFailureRestoresPreviousAddress", func(t *testing.T) {
		prev := &Lease{
			Interface: "wan0",
			Family:    AFInet,
			Address:   netip.MustParsePrefix("192.0.2.10/24"),
			LeaseTime: time.Hour,
			Obtained:  time.Now(),
		}
		next := &Lease{
			Interface: "wan0",
			Family:    AFInet,
			Address:   netip.MustParsePrefix("192.0.2.10/25"),
			LeaseTime: time.Hour,
			Obtained:  time.Now(),
		}

		var ops []string
		m := &Manager{
			leases:       map[clientKey]*Lease{key: prev},
			delegatedPDs: map[string][]DelegatedPrefix{},
			applyAddressForTest: func(_ string, l *Lease) error {
				ops = append(ops, "apply:"+l.Address.String())
				if l.Address == next.Address {
					return errors.New("apply /25 failed")
				}
				return nil // restore /24 succeeds
			},
			removeAddressForTest: func(_ string, l *Lease) {
				ops = append(ops, "remove:"+l.Address.String())
			},
		}

		if err := m.commitLease(key, next, prev, nil, nil, false); err == nil {
			t.Fatal("expected commitLease error")
		}
		wantOps := []string{"remove:192.0.2.10/24", "apply:192.0.2.10/25", "apply:192.0.2.10/24"}
		if len(ops) != len(wantOps) {
			t.Fatalf("ops = %v, want %v", ops, wantOps)
		}
		for i := range wantOps {
			if ops[i] != wantOps[i] {
				t.Fatalf("ops[%d] = %q, want %q (all=%v)", i, ops[i], wantOps[i], ops)
			}
		}
		if got := m.LeaseFor("wan0", AFInet); got == nil || got.Address != prev.Address {
			t.Fatalf("LeaseFor = %+v, want restored prev %s", got, prev.Address)
		}
	})

	t.Run("SameIPDiffPrefixUnrestorableFailureWithdrawsAndNotifies", func(t *testing.T) {
		stateDir := t.TempDir()
		prev := &Lease{
			Interface: "wan0",
			Family:    AFInet,
			Address:   netip.MustParsePrefix("192.0.2.10/24"),
			LeaseTime: time.Hour,
			Obtained:  time.Now(),
		}
		next := &Lease{
			Interface: "wan0",
			Family:    AFInet,
			Address:   netip.MustParsePrefix("192.0.2.10/25"),
			LeaseTime: time.Hour,
			Obtained:  time.Now(),
		}

		var notifyCount atomic.Int32
		m := &Manager{
			leases:       map[clientKey]*Lease{key: prev},
			delegatedPDs: map[string][]DelegatedPrefix{},
			stateDir:     stateDir,
			onAddressChange: func() {
				notifyCount.Add(1)
			},
			applyAddressForTest: func(_ string, _ *Lease) error {
				return errors.New("link vanished")
			},
			removeAddressForTest: func(_ string, _ *Lease) {},
		}
		if !m.persistLease(key, prev) {
			t.Fatal("failed to persist initial lease")
		}
		leaseFile, err := m.leaseStatePath(key.iface, key.family)
		if err != nil {
			t.Fatalf("leaseStatePath: %v", err)
		}

		if err := m.commitLease(key, next, prev, nil, nil, false); err == nil {
			t.Fatal("expected commitLease error")
		}
		if got := m.LeaseFor("wan0", AFInet); got != nil {
			t.Fatalf("LeaseFor = %+v, want nil after unrestorable removal", got)
		}
		if _, err := os.Stat(leaseFile); !os.IsNotExist(err) {
			t.Fatalf("persisted lease file still present after withdrawal: err=%v", err)
		}
		deadline := time.Now().Add(time.Second)
		for time.Now().Before(deadline) && notifyCount.Load() == 0 {
			time.Sleep(10 * time.Millisecond)
		}
		if notifyCount.Load() < 1 {
			t.Fatalf("onAddressChange count = %d, want >= 1", notifyCount.Load())
		}
	})
}
