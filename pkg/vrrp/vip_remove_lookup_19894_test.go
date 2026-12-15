package vrrp

import (
	"errors"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/l2announce"
)

// #19894: removeVIPsResultLocked must distinguish confirmed interface absence
// (LinkNotFoundError / ENODEV / ENOENT) from uncertain lookup errors
// (ENOBUFS / timeout / EPERM). Treating a transient lookup error as proof of
// deletion drops the VIP from stored kernel truth and suppresses retry.

func TestVIPRemoveLookupFailureClassified_19894(t *testing.T) {
	cases := []struct {
		name       string
		linkErr    error
		wantFailed int
		wantErr    bool
	}{
		{
			name:       "confirmed-absent-LinkNotFoundError",
			linkErr:    netlink.LinkNotFoundError{},
			wantFailed: 0,
			wantErr:    false,
		},
		{
			name:       "confirmed-absent-wrapped-LinkNotFoundError",
			linkErr:    fmt.Errorf("lookup: %w", netlink.LinkNotFoundError{}),
			wantFailed: 0,
			wantErr:    false,
		},
		{
			name:       "confirmed-absent-ENODEV",
			linkErr:    unix.ENODEV,
			wantFailed: 0,
			wantErr:    false,
		},
		{
			name:       "confirmed-absent-ENOENT",
			linkErr:    unix.ENOENT,
			wantFailed: 0,
			wantErr:    false,
		},
		{
			name:       "transient-ENOBUFS",
			linkErr:    unix.ENOBUFS,
			wantFailed: 2,
			wantErr:    true,
		},
		{
			name:       "transient-EPERM",
			linkErr:    unix.EPERM,
			wantFailed: 2,
			wantErr:    true,
		},
		{
			name:       "transient-timeout",
			linkErr:    errors.New("netlink receive timeout"),
			wantFailed: 2,
			wantErr:    true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			vi := newInstance(Instance{
				Interface:        "xpf-19894",
				GroupID:          1,
				Priority:         200,
				Family:           "inet",
				VirtualAddresses: []string{"10.0.94.1/24", "10.0.94.2/24"},
			}, &net.Interface{Name: "xpf-19894", Index: 94}, make(chan VRRPEvent, 4), nil)
			vi.linkByNameFn = func(string) (netlink.Link, error) {
				return nil, tc.linkErr
			}
			vi.vipMu.Lock()
			failed, err := vi.removeVIPsResultLocked(nil)
			vi.vipMu.Unlock()

			if (err != nil) != tc.wantErr {
				t.Fatalf("err = %v, wantErr = %v", err, tc.wantErr)
			}
			if len(failed) != tc.wantFailed {
				t.Fatalf("failed = %v (len %d), want len %d", failed, len(failed), tc.wantFailed)
			}
		})
	}
}

func TestVIPUpdateTransientLinkLookupRetainsAndRetries_19894(t *testing.T) {
	const iface = "reth19894"
	const keepVIP = "10.94.0.1/24"
	const dropVIP = "10.94.0.2/24"

	m, _ := newTestManagerNoNetwork()
	defer stopManagerForTest(m)

	key := instanceKey{iface: iface, groupID: 101}
	vi := seedRunningInstance(m, key, Instance{
		Interface:        iface,
		GroupID:          101,
		Priority:         200,
		VirtualAddresses: []string{keepVIP, dropVIP},
	}, 1)
	vi.setState(StateMaster)
	vi.addrsFn = func() ([]net.Addr, error) { return nil, nil }

	var kernelMu sync.Mutex
	kernelVIPs := map[string]bool{
		config.VRRPVIPIdentity(keepVIP): true,
		config.VRRPVIPIdentity(dropVIP): true,
	}
	var lookupTransientFail atomic.Bool
	lookupTransientFail.Store(true)

	vi.linkByNameFn = func(name string) (netlink.Link, error) {
		if lookupTransientFail.Load() {
			return nil, unix.ENOBUFS
		}
		return fiveZeroEightTwoLink(name), nil
	}
	vi.addrAddFn = func(_ netlink.Link, addr *netlink.Addr) error {
		kernelMu.Lock()
		defer kernelMu.Unlock()
		kernelVIPs[config.VRRPVIPIdentity(addr.IPNet.String())] = true
		return nil
	}
	vi.addrDelFn = func(_ netlink.Link, addr *netlink.Addr) error {
		kernelMu.Lock()
		defer kernelMu.Unlock()
		delete(kernelVIPs, config.VRRPVIPIdentity(addr.IPNet.String()))
		return nil
	}

	oldSend, oldGARP, oldNA, oldProbe := sendPacketFn, garpBurstFn, naBurstFn, arpProbeFn
	t.Cleanup(func() {
		sendPacketFn, garpBurstFn, naBurstFn, arpProbeFn = oldSend, oldGARP, oldNA, oldProbe
	})
	sendPacketFn = func(*vrrpInstance, *VRRPPacket, bool) error { return nil }
	garpBurstFn = func(string, net.IP, int, l2announce.BurstStillValid) error { return nil }
	naBurstFn = func(string, net.IP, int, l2announce.BurstStillValid) error { return nil }
	arpProbeFn = func(string, net.IP, net.IP) error { return nil }

	desired := []*Instance{{
		Interface:        iface,
		GroupID:          101,
		Priority:         200,
		VirtualAddresses: []string{keepVIP},
	}}

	// Pass 1: transient link lookup failure while dropping dropVIP.
	if err := m.UpdateInstances(desired); err != nil {
		t.Fatalf("UpdateInstances pass 1: %v", err)
	}
	if got := vi.vipsSnapshot(); !vipsEqual(got, []string{keepVIP, dropVIP}) {
		t.Fatalf("stored VIPs after transient lookup failure = %v, want [%s %s]", got, keepVIP, dropVIP)
	}
	if !vi.vipUpdateDiverged.Load() {
		t.Fatal("vipUpdateDiverged must be true after transient link lookup failure during VIP remove")
	}
	if ready, _ := m.RGVRRPReady(1, true); ready {
		t.Fatal("RGVRRPReady(1) must be false while dropVIP removal failed transiently")
	}
	kernelMu.Lock()
	stillInKernel := kernelVIPs[config.VRRPVIPIdentity(dropVIP)]
	kernelMu.Unlock()
	if !stillInKernel {
		t.Fatal("test invariant broken: dropVIP unexpectedly removed from fake kernel")
	}

	// Pass 2: lookup recovers; identical desired config must retry and delete dropVIP.
	lookupTransientFail.Store(false)
	if err := m.UpdateInstances(desired); err != nil {
		t.Fatalf("UpdateInstances pass 2: %v", err)
	}
	if got := vi.vipsSnapshot(); !vipsEqual(got, []string{keepVIP}) {
		t.Fatalf("stored VIPs after retry = %v, want [%s]", got, keepVIP)
	}
	if vi.vipUpdateDiverged.Load() {
		t.Fatal("vipUpdateDiverged must clear after successful retry")
	}
	if ready, reasons := m.RGVRRPReady(1, true); !ready {
		t.Fatalf("RGVRRPReady(1) should be true after retry, reasons=%v", reasons)
	}
	kernelMu.Lock()
	presentAfterRetry := kernelVIPs[config.VRRPVIPIdentity(dropVIP)]
	kernelMu.Unlock()
	if presentAfterRetry {
		t.Fatal("dropVIP still present in fake kernel after retry")
	}
}

func TestBecomeBackupTransientLinkLookupSurfacesStaleVIP_19894(t *testing.T) {
	const iface = "xpf-19894-bk"
	const vip = "10.94.1.1/24"

	vi := newInstance(Instance{
		Interface:        iface,
		GroupID:          1,
		Priority:         200,
		Family:           "inet",
		VirtualAddresses: []string{vip},
	}, &net.Interface{Name: iface, Index: 95}, make(chan VRRPEvent, 8), nil)
	vi.vipReconcileBackoff = 5 * time.Millisecond
	vi.setState(StateMaster)
	defer close(vi.stopCh)

	var failLookup atomic.Bool
	failLookup.Store(true)
	var deleted atomic.Int32
	vi.linkByNameFn = func(name string) (netlink.Link, error) {
		if failLookup.Load() {
			return nil, unix.ENOBUFS
		}
		return fiveZeroEightTwoLink(name), nil
	}
	vi.addrDelFn = func(netlink.Link, *netlink.Addr) error {
		deleted.Add(1)
		return nil
	}

	masterDown := time.NewTimer(time.Hour)
	advert := time.NewTimer(time.Hour)
	defer masterDown.Stop()
	defer advert.Stop()

	if err := vi.becomeBackup(masterDown, advert); err == nil {
		t.Fatal("becomeBackup must return error on transient link lookup failure")
	}
	if !vi.vipDiverged.Load() || vi.vipRemoveFailures.Load() != 1 {
		t.Fatalf("expected vipDiverged=true vipRemoveFailures=1, got %v/%d",
			vi.vipDiverged.Load(), vi.vipRemoveFailures.Load())
	}

	// Allow async stale-VIP reconcile to succeed and clear vipDiverged.
	failLookup.Store(false)
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && vi.vipDiverged.Load() {
		time.Sleep(5 * time.Millisecond)
	}
	if vi.vipDiverged.Load() {
		t.Fatal("async stale-VIP reconcile did not clear vipDiverged after link lookup recovered")
	}
	if deleted.Load() == 0 {
		t.Fatal("async stale-VIP reconcile never called AddrDel")
	}
}
