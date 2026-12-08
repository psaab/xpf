package daemon

import (
	"bytes"
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	gnft "github.com/google/nftables"
	"github.com/psaab/xpf/internal/testguard"
	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/dataplane"
	xnft "github.com/psaab/xpf/pkg/nftables"
	"github.com/psaab/xpf/pkg/ra"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sync/semaphore"
	"golang.org/x/sys/unix"
)

// #19355 regression tests: the transit gate must not clear
// /proc/sys/net/ipv6/conf/all/forwarding during temporary runtime closed-gate
// windows while the dataplane is armed and the unconditional inet+bridge
// nftables forward-DROP barrier is active (which would make Linux answer
// solicited NUD Neighbor Solicitations with Router=0 and cause RFC 4861 hosts
// to drop their IPv6 default router for up to 600s). Any barrier install
// failure (including missing bridge family or nil installer) or disarmed state
// must still fail closed to forwarding=0, and any 0 -> 1 reopen transition
// must trigger d.ra.ResendBurst() outside d.transitGateMu.

func readTransitKnob19355(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return strings.TrimSpace(string(b))
}

func assertTransitKnobsPair19355(t *testing.T, v4, v6, wantV4, wantV6, when string) {
	t.Helper()
	if got := readTransitKnob19355(t, v4); got != wantV4 {
		t.Errorf("IPv4 ip_forward = %q %s, want %q", got, when, wantV4)
	}
	if got := readTransitKnob19355(t, v6); got != wantV6 {
		t.Errorf("IPv6 conf.all.forwarding = %q %s, want %q", got, when, wantV6)
	}
}

func spyTransitGateRABurst19355(t *testing.T, d *Daemon) (*int, *bool) {
	t.Helper()
	var calls int
	var heldLock bool
	orig := transitGateRABurstFn
	transitGateRABurstFn = func(got *Daemon) {
		calls++
		if got != nil {
			if got.transitGateMu.TryLock() {
				got.transitGateMu.Unlock()
			} else {
				heldLock = true
			}
		}
	}
	t.Cleanup(func() { transitGateRABurstFn = orig })
	return &calls, &heldLock
}

// TestTransitGateHelperRestartPreservesIPv6RouterFlagWithBarrier19355 pins
// that during temporary runtime closed-gate windows while armed (helper
// restart/respawn or zero attached XDP links) with the unconditional
// inet+bridge forward-DROP barrier installed:
//   - the unconditional barrier is installed (blocking all routed + bridged
//     IPv4 and IPv6 transit);
//   - IPv4 ip_forward drops to "0";
//   - IPv6 conf.all.forwarding stays "1" so solicited NUD NAs carry Router=1;
//   - reopening does not spuriously spam ResendBurst when IPv6 never dropped.
func TestTransitGateHelperRestartPreservesIPv6RouterFlagWithBarrier19355(t *testing.T) {
	v4, v6 := withTempTransitForwardSysctls(t, "1")
	f := withBarrierRecorder(t)

	rt := &supervisorRuntime12159{
		gateRuntime9725: &gateRuntime9725{RuntimeDataPlane: &armedRecorderDP{}},
	}
	rt.setCount(1, false)
	rt.running.Store(true)

	d := &Daemon{}
	d.setDataplane(dataplane.RuntimeDataPlane(rt))
	d.transitGateOwned.Store(true)
	d.dataplaneArmed.Store(true)
	burstCalls, heldLock := spyTransitGateRABurst19355(t, d)

	// Healthy open baseline.
	d.reassertTransitGate("healthy")
	assertTransitKnobsPair19355(t, v4, v6, "1", "1", "while gate is open")
	if got := lastFenceCall10302(f); got != "install" {
		t.Fatalf("open fence call = %q, want install", got)
	}

	// Temporary helper restart/respawn window: barrier installed, v4 closed,
	// v6 preserved at "1" so kernel keeps answering NUD with Router=1.
	f.barrierCalls = nil
	rt.running.Store(false)
	d.reassertTransitGate("helper-restart")
	if got := lastBarrierCall(f); got != "install" {
		t.Fatalf("helper restart barrier call = %q, want install", got)
	}
	assertTransitKnobsPair19355(t, v4, v6, "0", "1", "during helper restart with active DROP barrier")

	// Temporary zero attached XDP links while armed: same protection.
	f.barrierCalls = nil
	rt.running.Store(true)
	rt.setCount(0, false)
	d.reassertTransitGate("xdp-detach")
	if got := lastBarrierCall(f); got != "install" {
		t.Fatalf("xdp detach barrier call = %q, want install", got)
	}
	assertTransitKnobsPair19355(t, v4, v6, "0", "1", "during transient zero XDP links with active DROP barrier")

	// Reopen after temporary window: v6 never dropped to "0", so no RA burst spam.
	rt.setCount(1, false)
	d.reassertTransitGate("recovered")
	assertTransitKnobsPair19355(t, v4, v6, "1", "1", "after recovery")
	if *burstCalls != 0 {
		t.Fatalf("ResendBurst calls = %d, want 0 when ipv6.conf.all.forwarding stayed 1", *burstCalls)
	}
	if *heldLock {
		t.Fatal("ResendBurst invoked while holding transitGateMu")
	}

	// Open-path armed fence install failure while armed with successful
	// unconditional DROP barrier restore (open && err != nil, barrierErr == nil):
	// barrier is restored, ip_forward drops to "0", and ipv6.conf.all.forwarding
	// stays "1" (fail-on-revert for writeTransitGateStatusLocked open-error path).
	f.barrierCalls = nil
	f.fenceInstall10302 = func(xnft.ForwardFenceSpec) error {
		return errors.New("transient armed fence install error")
	}
	d.reassertTransitGate("open-fence-failed-barrier-ok")
	if got := lastBarrierCall(f); got != "install" {
		t.Fatalf("open fence failure fallback barrier call = %q, want install", got)
	}
	assertTransitKnobsPair19355(t, v4, v6, "0", "1", "when armed fence fails but unconditional DROP barrier succeeds")

	// Clearing the armed fence error reopens v4 without spurious RA burst.
	f.fenceInstall10302 = nil
	d.reassertTransitGate("open-fence-recovered")
	assertTransitKnobsPair19355(t, v4, v6, "1", "1", "after armed fence recovery")
	if *burstCalls != 0 {
		t.Fatalf("ResendBurst calls = %d, want 0 when ipv6 stayed 1 across fence fallback", *burstCalls)
	}
}

// TestTransitGateBarrierFailureFailsClosedIPv6Forwarding19355 pins the
// fail-closed security invariant: whenever the unconditional inet+bridge
// forward-DROP barrier is missing, fails to install (missing bridge family,
// netlink error, nil installer), or the dataplane is disarmed/unarmed/booting,
// ipv6.conf.all.forwarding MUST be driven to "0" (never left open without an
// active DROP fence) and must never be raised from "0" while closed.
func TestTransitGateBarrierFailureFailsClosedIPv6Forwarding19355(t *testing.T) {
	cases := []struct {
		name string
		run  func(t *testing.T, d *Daemon, rt *supervisorRuntime12159, f *fakeNftInstaller)
	}{
		{
			name: "bridge-family-unsupported",
			run: func(t *testing.T, d *Daemon, rt *supervisorRuntime12159, f *fakeNftInstaller) {
				f.barrierInstall = func() error {
					return errors.Join(xnft.ErrTransitBarrierBridgeUnsupported)
				}
				rt.running.Store(false)
				d.reassertTransitGate("helper-restart-no-bridge")
			},
		},
		{
			name: "kernel-netlink-error",
			run: func(t *testing.T, d *Daemon, rt *supervisorRuntime12159, f *fakeNftInstaller) {
				f.barrierInstall = func() error { return errors.New("netlink EPERM") }
				rt.running.Store(false)
				d.reassertTransitGate("helper-restart-eperm")
			},
		},
		{
			name: "nil-nft-installer",
			run: func(t *testing.T, d *Daemon, rt *supervisorRuntime12159, _ *fakeNftInstaller) {
				nftInstallerImpl = nil
				rt.running.Store(false)
				d.reassertTransitGate("helper-restart-nil-nft")
			},
		},
		{
			name: "armed-fence-and-barrier-both-fail",
			run: func(t *testing.T, d *Daemon, _ *supervisorRuntime12159, f *fakeNftInstaller) {
				errNoBridge := errors.Join(xnft.ErrTransitBarrierBridgeUnsupported)
				f.fenceInstall10302 = func(xnft.ForwardFenceSpec) error { return errNoBridge }
				f.barrierInstall = func() error { return errNoBridge }
				d.reassertTransitGate("open-fail-no-bridge")
			},
		},
		{
			name: "disarm-arm-failed-always-closes-ipv6",
			run: func(t *testing.T, d *Daemon, _ *supervisorRuntime12159, _ *fakeNftInstaller) {
				d.markDataplaneArmFailed("test", "remediation", errors.New("start failed"))
			},
		},
		{
			name: "disarm-not-armed-shutdown-always-closes-ipv6",
			run: func(t *testing.T, d *Daemon, _ *supervisorRuntime12159, _ *fakeNftInstaller) {
				d.markDataplaneNotArmed("shutdown", "fail-closed stop")
			},
		},
		{
			name: "boot-close-before-arm-stays-zero-while-closed",
			run: func(t *testing.T, d *Daemon, rt *supervisorRuntime12159, _ *fakeNftInstaller) {
				d.dataplaneArmed.Store(false)
				d.closeTransitUntilAttached("boot")
				// Arming with 0 attached XDP links must keep v6 at "0"
				// (preserve never raises "0" -> "1" while closed).
				rt.setCount(0, false)
				d.markDataplaneArmed("boot-pre-attach")
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			v4, v6 := withTempTransitForwardSysctls(t, "1")
			f := withBarrierRecorder(t)
			rt := &supervisorRuntime12159{
				gateRuntime9725: &gateRuntime9725{RuntimeDataPlane: &armedRecorderDP{}},
			}
			rt.setCount(1, false)
			rt.running.Store(true)

			d := &Daemon{}
			d.setDataplane(dataplane.RuntimeDataPlane(rt))
			d.transitGateOwned.Store(true)
			d.dataplaneArmed.Store(true)

			tc.run(t, d, rt, f)
			assertTransitKnobsPair19355(t, v4, v6, "0", "0", "in fail-closed case "+tc.name)
		})
	}
}

// TestTransitGateReopenTriggersRABurstOutsideLock19355 verifies that EVERY
// 0 -> 1 transition of ipv6.conf.all.forwarding (after barrier failure, boot,
// or apply-coverage disarm) immediately triggers RA ResendBurst outside
// d.transitGateMu, while steady-state open ticks do not spam bursts.
func TestTransitGateReopenTriggersRABurstOutsideLock19355(t *testing.T) {
	t.Run("reassert-after-barrier-failure-and-steady-state", func(t *testing.T) {
		v4, v6 := withTempTransitForwardSysctls(t, "1")
		f := withBarrierRecorder(t)
		rt := &supervisorRuntime12159{
			gateRuntime9725: &gateRuntime9725{RuntimeDataPlane: &armedRecorderDP{}},
		}
		rt.setCount(1, false)
		rt.running.Store(true)

		d := &Daemon{}
		d.setDataplane(dataplane.RuntimeDataPlane(rt))
		d.transitGateOwned.Store(true)
		d.dataplaneArmed.Store(true)
		burstCalls, heldLock := spyTransitGateRABurst19355(t, d)

		// Fail barrier during helper stop -> fail closed to v6="0".
		f.barrierInstall = func() error { return errors.New("nft unavailable") }
		rt.running.Store(false)
		d.reassertTransitGate("barrier-failed")
		assertTransitKnobsPair19355(t, v4, v6, "0", "0", "after barrier failure")
		if *burstCalls != 0 {
			t.Fatalf("burstCalls while closed = %d, want 0", *burstCalls)
		}

		// Recover barrier + helper -> v6 transitions 0 -> 1 -> immediate RA burst.
		f.barrierInstall = nil
		rt.running.Store(true)
		d.reassertTransitGate("recovered")
		assertTransitKnobsPair19355(t, v4, v6, "1", "1", "after reopen")
		if *burstCalls != 1 {
			t.Fatalf("burstCalls after 0->1 reopen = %d, want 1", *burstCalls)
		}
		if *heldLock {
			t.Fatal("ResendBurst ran while d.transitGateMu was held")
		}

		// Steady-state open ticks must NOT spam ResendBurst.
		for range 5 {
			d.reassertTransitGate("xdp-link-tick")
		}
		if *burstCalls != 1 {
			t.Fatalf("steady-state open ticks spammed ResendBurst: calls=%d, want 1", *burstCalls)
		}
	})

	t.Run("mark-armed-after-boot-close", func(t *testing.T) {
		v4, v6 := withTempTransitForwardSysctls(t, "0")
		withBarrierRecorder(t)
		d := &Daemon{}
		d.setDataplane(&armedRecorderDP{})
		burstCalls, heldLock := spyTransitGateRABurst19355(t, d)

		d.markDataplaneArmed("boot")
		assertTransitKnobsPair19355(t, v4, v6, "1", "1", "after boot markDataplaneArmed")
		if *burstCalls != 1 {
			t.Fatalf("burstCalls after boot 0->1 = %d, want 1", *burstCalls)
		}
		if *heldLock {
			t.Fatal("markDataplaneArmed called ResendBurst while holding transitGateMu")
		}

		// Re-calling markDataplaneArmed while already open must not spam.
		d.markDataplaneArmed("boot-repeat")
		if *burstCalls != 1 {
			t.Fatalf("repeat markDataplaneArmed spammed ResendBurst: calls=%d, want 1", *burstCalls)
		}
	})

	t.Run("rearm-from-apply-after-coverage-disarm", func(t *testing.T) {
		v4, v6 := withTempTransitForwardSysctls(t, "1")
		withBarrierRecorder(t)
		dp := &fakeCoverageDP{uncovered: 1, total: 2, ran: true, seen: true}
		d := &Daemon{}
		d.setDataplane(dp)
		d.markDataplaneArmed("boot")
		burstCalls, heldLock := spyTransitGateRABurst19355(t, d)

		// Apply coverage disarm drops v6 -> "0".
		d.applyKernelTuning(&config.Config{})
		assertTransitKnobsPair19355(t, v4, v6, "0", "0", "after apply coverage disarm")
		if *burstCalls != 0 {
			t.Fatalf("burstCalls after disarm = %d, want 0", *burstCalls)
		}

		// Recovery re-arms and raises v6 0 -> 1 -> immediate RA burst.
		dp.uncovered = 0
		d.applyKernelTuning(&config.Config{})
		assertTransitKnobsPair19355(t, v4, v6, "1", "1", "after apply re-arm")
		if *burstCalls != 1 {
			t.Fatalf("burstCalls after apply re-arm = %d, want 1", *burstCalls)
		}
		if *heldLock {
			t.Fatal("rearmDataplaneFromApply called ResendBurst while holding transitGateMu")
		}
	})

	t.Run("production-callback-nil-and-real-ra-manager", func(t *testing.T) {
		v4, v6 := withTempTransitForwardSysctls(t, "0")
		withBarrierRecorder(t)
		d := &Daemon{}
		d.setDataplane(&armedRecorderDP{})

		// Nil d.ra must not panic.
		d.markDataplaneArmed("nil-ra")
		assertTransitKnobsPair19355(t, v4, v6, "1", "1", "with nil d.ra")

		// Real *ra.Manager must execute ResendBurst cleanly without deadlock.
		d.ra = ra.New()
		t.Cleanup(func() { _ = d.ra.Clear() })
		if err := os.WriteFile(v6, []byte("0\n"), 0o644); err != nil {
			t.Fatalf("reset v6: %v", err)
		}
		d.reassertTransitGate("real-ra")
		assertTransitKnobsPair19355(t, v4, v6, "1", "1", "with real d.ra")
	})

	t.Run("skips-burst-when-disarmed-or-shutting-down", func(t *testing.T) {
		v4, v6 := withTempTransitForwardSysctls(t, "0")
		withBarrierRecorder(t)
		d := &Daemon{}
		d.setDataplane(&armedRecorderDP{})
		d.transitGateOwned.Store(true)
		burstCalls, _ := spyTransitGateRABurst19355(t, d)

		// Post-unlock race: dataplane disarmed before callback runs -> no burst.
		d.dataplaneArmed.Store(false)
		d.resendRABurstAfterTransitReopen("post-unlock-disarmed")
		if *burstCalls != 0 {
			t.Fatalf("burstCalls when disarmed = %d, want 0", *burstCalls)
		}

		// Post-unlock race: shutdown latched before callback runs -> no burst.
		d.dataplaneArmed.Store(true)
		d.directVIPShuttingDown.Store(true)
		d.resendRABurstAfterTransitReopen("post-unlock-shutting-down")
		if *burstCalls != 0 {
			t.Fatalf("burstCalls when directVIPShuttingDown = %d, want 0", *burstCalls)
		}

		// Reopen 0 -> 1 while directVIPShuttingDown is latched must not burst.
		d.reassertTransitGate("reopen-while-shutting-down")
		assertTransitKnobsPair19355(t, v4, v6, "1", "1", "reopen while shutting down")
		if *burstCalls != 0 {
			t.Fatalf("burstCalls after reopen while shutting down = %d, want 0", *burstCalls)
		}

		// Armed and not shutting down -> burst fires.
		d.directVIPShuttingDown.Store(false)
		d.resendRABurstAfterTransitReopen("armed-and-active")
		if *burstCalls != 1 {
			t.Fatalf("burstCalls when armed and active = %d, want 1", *burstCalls)
		}
	})
}

// TestRxVlanQuarantineReopenTriggersRABurstOutsideLock19355 pins that
// quarantineRxVlanBinding triggers RA ResendBurst strictly outside
// d.transitGateMu when it temporarily drops sysctls to "0" during detach and
// reopens the transit gate 0 -> 1 because another XDP link remains attached.
func TestRxVlanQuarantineReopenTriggersRABurstOutsideLock19355(t *testing.T) {
	v4, v6 := withTempTransitForwardSysctls(t, "1")
	withBarrierRecorder(t)

	links := map[string]netlink.Link{
		"ge-0-0-0": &netlink.Device{LinkAttrs: netlink.LinkAttrs{Index: 40, Name: "ge-0-0-0", Flags: net.FlagUp}},
		"ge-0-0-1": &netlink.Device{LinkAttrs: netlink.LinkAttrs{Index: 41, Name: "ge-0-0-1", Flags: net.FlagUp}},
	}
	oldByName := rxVlanAuditLinkByName
	rxVlanAuditLinkByName = func(name string) (netlink.Link, error) {
		link, ok := links[name]
		if !ok {
			return nil, errors.New("unexpected link " + name)
		}
		return link, nil
	}
	t.Cleanup(func() { rxVlanAuditLinkByName = oldByName })
	oldFenceLinks := transitFenceLinkList
	transitFenceLinkList = func() ([]netlink.Link, error) {
		return []netlink.Link{links["ge-0-0-0"], links["ge-0-0-1"]}, nil
	}
	t.Cleanup(func() { transitFenceLinkList = oldFenceLinks })

	rt := &rxVlanAuditRuntime11446{
		attached: map[int]bool{40: true, 41: true},
	}
	d := &Daemon{
		store:    storeWithPlainVLANParents11446(t),
		applySem: semaphore.NewWeighted(1),
	}
	d.setDataplane(rt)
	d.transitGateOwned.Store(true)
	d.dataplaneArmed.Store(true)
	burstCalls, heldLock := spyTransitGateRABurst19355(t, d)

	// Detaching ge-0-0-0 (40) drops sysctls to 0 then reopens because 41 remains
	// attached -> ipv6 transitions 0 -> 1 -> RA burst fires outside transitGateMu.
	state := newRxVlanAuditState()
	quarantined, err := d.quarantineRxVlanBinding(context.Background(), "ge-0-0-0", state)
	if err != nil {
		t.Fatalf("quarantineRxVlanBinding(ge-0-0-0): %v", err)
	}
	if !quarantined {
		t.Fatal("quarantineRxVlanBinding(ge-0-0-0) = false, want true")
	}
	assertTransitKnobsPair19355(t, v4, v6, "1", "1", "after rxvlan quarantine reopen with remaining XDP link")
	if *burstCalls != 1 {
		t.Fatalf("burstCalls after rxvlan quarantine 0->1 reopen = %d, want 1", *burstCalls)
	}
	if *heldLock {
		t.Fatal("quarantineRxVlanBinding invoked ResendBurst while holding transitGateMu")
	}

	// Detaching the final link ge-0-0-1 (41) leaves 0 attached links so the gate
	// stays closed -> no additional RA burst.
	quarantined, err = d.quarantineRxVlanBinding(context.Background(), "ge-0-0-1", state)
	if err != nil {
		t.Fatalf("quarantineRxVlanBinding(ge-0-0-1): %v", err)
	}
	if !quarantined {
		t.Fatal("quarantineRxVlanBinding(ge-0-0-1) = false, want true")
	}
	assertTransitKnobsPair19355(t, v4, v6, "0", "0", "after rxvlan quarantine closes last XDP link")
	if *burstCalls != 1 {
		t.Fatalf("burstCalls after rxvlan quarantine closed last link = %d, want 1", *burstCalls)
	}
}

type kernelFenceRuntime19355 struct {
	*supervisorRuntime12159
	ifindexes []int
}

func (r *kernelFenceRuntime19355) AttachedXDPIfindexes() []int {
	return append([]int(nil), r.ifindexes...)
}

// runTransitGateIPv6RouterFlagKernelNetns19355 runs inside the private netns
// established by TestTransitBarrierNetlinkParity9852 (unshare -rn) against the
// REAL Linux kernel IPv6 NDP stack, REAL /proc/sys/net/ipv6/conf/all/forwarding,
// and REAL nftables inet+bridge xpf_transit_barrier:
//  1. With conf/all/forwarding=0, Linux answers a solicited unicast NS (NUD
//     probe) with Router=0 (reproducing the RFC 4861 #19355 defect).
//  2. With the transit gate open (conf/all/forwarding=1 + armed fence), Linux
//     answers solicited NS with Router=1 AND forwards IPv6 transit packets.
//  3. During a helper-restart closed-gate window while armed, the real
//     inet+bridge xpf_transit_barrier forward-DROP chain is installed while
//     conf/all/forwarding stays 1: Linux answers solicited NS with Router=1
//     AND drops 100% of IPv6 transit packets across the router.
//  4. When barrier install fails (missing bridge family), the gate fails
//     closed to conf/all/forwarding=0 (Router=0); subsequent reopen transitions
//     0 -> 1, triggers RA ResendBurst, restores Router=1, and resumes transit.
func runTransitGateIPv6RouterFlagKernelNetns19355(t *testing.T) {
	// #19088: lock the OS thread through testguard BEFORE any netns call, and
	// register Release + namespace handle Close in t.Cleanup BEFORE veth/nft
	// cleanups so LIFO deletes links/barriers in routerNS while handles are
	// still open, then closes handles, then releases the thread lock.
	threadNS, err := testguard.LockThreadNetns()
	if err != nil {
		t.Fatalf("lock thread netns: %v", err)
	}
	t.Cleanup(func() {
		if err := threadNS.Release(); err != nil {
			t.Errorf("%v", err)
		}
	})

	routerNS, err := netns.Get()
	if err != nil {
		t.Fatalf("get router netns: %v", err)
	}
	t.Cleanup(func() { _ = routerNS.Close() })

	clientNS, err := netns.New()
	if err != nil {
		t.Fatalf("create client netns: %v", err)
	}
	t.Cleanup(func() { _ = clientNS.Close() })

	dstNS, err := netns.New()
	if err != nil {
		t.Fatalf("create dst netns: %v", err)
	}
	t.Cleanup(func() { _ = dstNS.Close() })

	// netns.New switched the locked OS thread into dstNS; restore routerNS
	// before creating router-side links.
	if err := netns.Set(routerNS); err != nil {
		t.Fatalf("restore router netns: %v", err)
	}

	lanVeth := &netlink.Veth{
		LinkAttrs: netlink.LinkAttrs{Name: "lan-r19355"},
		PeerName:  "lan-c19355",
	}
	wanVeth := &netlink.Veth{
		LinkAttrs: netlink.LinkAttrs{Name: "wan-r19355"},
		PeerName:  "wan-d19355",
	}
	for _, v := range []*netlink.Veth{lanVeth, wanVeth} {
		if err := netlink.LinkAdd(v); err != nil {
			t.Fatalf("add veth %s: %v", v.Name, err)
		}
		vName := v.Name
		t.Cleanup(func() {
			_ = netns.Set(routerNS)
			if l, err := netlink.LinkByName(vName); err == nil {
				_ = netlink.LinkDel(l)
			}
		})
	}

	lanR, err := netlink.LinkByName("lan-r19355")
	if err != nil {
		t.Fatalf("lookup lan-r19355: %v", err)
	}
	lanC, err := netlink.LinkByName("lan-c19355")
	if err != nil {
		t.Fatalf("lookup lan-c19355: %v", err)
	}
	wanR, err := netlink.LinkByName("wan-r19355")
	if err != nil {
		t.Fatalf("lookup wan-r19355: %v", err)
	}
	wanD, err := netlink.LinkByName("wan-d19355")
	if err != nil {
		t.Fatalf("lookup wan-d19355: %v", err)
	}
	if err := netlink.LinkSetNsFd(lanC, int(clientNS)); err != nil {
		t.Fatalf("move lan-c19355 to clientNS: %v", err)
	}
	if err := netlink.LinkSetNsFd(wanD, int(dstNS)); err != nil {
		t.Fatalf("move wan-d19355 to dstNS: %v", err)
	}

	configureV6Link19355(t, "lan-r19355", "2001:db8:9355:1::1/64", "", "")
	configureV6Link19355(t, "wan-r19355", "2001:db8:9355:2::1/64", "", "")

	withNetns19355(t, routerNS, clientNS, func() {
		configureV6Link19355(t, "lan-c19355", "2001:db8:9355:1::2/64", "2001:db8:9355:2::/64", "2001:db8:9355:1::1")
	})
	withNetns19355(t, routerNS, dstNS, func() {
		configureV6Link19355(t, "wan-d19355", "2001:db8:9355:2::2/64", "2001:db8:9355:1::/64", "2001:db8:9355:2::1")
	})
	// Both veth ends are now UP, so carrier is up and kernel link-local is ready.
	routerLL := waitLinkLocal19355(t, "lan-r19355")

	// Isolate daemon state markers and point nftInstallerImpl at the REAL
	// netlink installer inside this private netns.
	tmpDir := t.TempDir()
	origMarker := applianceMarkerFile
	origOwned := transitOwnershipRecordFile
	origNFT := nftInstallerImpl
	applianceMarkerFile = filepath.Join(tmpDir, "appliance")
	transitOwnershipRecordFile = filepath.Join(tmpDir, "transit-gate-owned")
	if err := os.WriteFile(applianceMarkerFile, []byte("appliance\n"), 0o644); err != nil {
		t.Fatalf("seed appliance marker: %v", err)
	}
	realNFT := xnft.NewNetlinkInstaller()
	nftInstallerImpl = realNFT
	t.Cleanup(func() {
		_ = netns.Set(routerNS)
		_ = realNFT.RemoveTransitBarrier()
		nftInstallerImpl = origNFT
		applianceMarkerFile = origMarker
		transitOwnershipRecordFile = origOwned
	})

	baseRT := &supervisorRuntime12159{
		gateRuntime9725: &gateRuntime9725{RuntimeDataPlane: &armedRecorderDP{}},
	}
	baseRT.setCount(1, false)
	baseRT.running.Store(true)
	rt := &kernelFenceRuntime19355{
		supervisorRuntime12159: baseRT,
		ifindexes:              []int{lanR.Attrs().Index, wanR.Attrs().Index},
	}

	d := &Daemon{}
	d.setDataplane(dataplane.RuntimeDataPlane(rt))
	burstCalls, heldLock := spyTransitGateRABurst19355(t, d)

	// Phase 1: Boot fail-closed (conf/all/forwarding=0) reproduces the RFC 4861
	// Router=0 NA response from the Linux kernel.
	d.closeTransitUntilAttached("kernel-boot")
	assertTransitKnobsPair19355(t, ipv4ForwardSysctlPath, ipv6ForwardSysctlPath, "0", "0", "after boot close")
	if routerFlag := probeSolicitedNA19355(t, routerNS, clientNS, "lan-c19355", routerLL); routerFlag {
		t.Fatal("kernel answered solicited NS with Router=1 when conf/all/forwarding=0; expected Router=0 baseline reproduction")
	}

	// Phase 2: Open gate -> conf/all/forwarding=1, armed fence allows lan-r19355,
	// RA burst fires on 0 -> 1, kernel answers Router=1 AND forwards IPv6 transit.
	d.dataplaneArmed.Store(true)
	d.reassertTransitGate("kernel-open")
	assertTransitKnobsPair19355(t, ipv4ForwardSysctlPath, ipv6ForwardSysctlPath, "1", "1", "after kernel open")
	if *burstCalls != 1 {
		t.Fatalf("burstCalls after boot 0->1 open = %d, want 1", *burstCalls)
	}
	if routerFlag := probeSolicitedNA19355(t, routerNS, clientNS, "lan-c19355", routerLL); !routerFlag {
		t.Fatal("kernel answered solicited NS with Router=0 when transit gate is open")
	}
	if !probeIPv6Transit19355(t, routerNS, clientNS, dstNS, "2001:db8:9355:2::2") {
		t.Fatal("IPv6 transit packet did not reach dstNS while transit gate was open")
	}

	// Phase 3: Helper restart closed-gate window while armed -> real inet+bridge
	// xpf_transit_barrier forward-DROP installed, ip_forward=0, IPv6
	// conf/all/forwarding stays 1 -> kernel STILL answers Router=1 AND drops
	// 100% of IPv6 transit packets!
	rt.running.Store(false)
	d.reassertTransitGate("kernel-helper-restart")
	assertTransitKnobsPair19355(t, ipv4ForwardSysctlPath, ipv6ForwardSysctlPath, "0", "1", "during kernel helper restart")
	for _, family := range []gnft.TableFamily{gnft.TableFamilyINet, gnft.TableFamilyBridge} {
		got := transitBarrierReadShape9852(t, family)
		want := transitBarrierShape9852{
			family: family, table: xnft.TransitBarrierTableName, chain: "forward",
			hook: *gnft.ChainHookForward, priority: 0,
			typ: gnft.ChainTypeFilter, policy: gnft.ChainPolicyDrop, rules: 0,
		}
		if got != want {
			t.Fatalf("family %d barrier shape during helper restart = %+v, want %+v", family, got, want)
		}
	}
	if routerFlag := probeSolicitedNA19355(t, routerNS, clientNS, "lan-c19355", routerLL); !routerFlag {
		t.Fatal("kernel answered solicited NS with Router=0 during helper restart; #19355 fix must keep Router=1")
	}
	if probeIPv6Transit19355(t, routerNS, clientNS, dstNS, "2001:db8:9355:2::2") {
		t.Fatal("IPv6 transit packet leaked through router while xpf_transit_barrier was armed")
	}

	// Phase 4: Barrier failure (missing bridge family) STILL fails closed to
	// conf/all/forwarding=0; recovery reopens 0 -> 1 and fires RA ResendBurst.
	nftInstallerImpl = &fakeNftInstaller{
		barrierInstall: func() error { return errors.Join(xnft.ErrTransitBarrierBridgeUnsupported) },
	}
	d.reassertTransitGate("kernel-barrier-failed")
	assertTransitKnobsPair19355(t, ipv4ForwardSysctlPath, ipv6ForwardSysctlPath, "0", "0", "after barrier failure")
	if routerFlag := probeSolicitedNA19355(t, routerNS, clientNS, "lan-c19355", routerLL); routerFlag {
		t.Fatal("kernel answered solicited NS with Router=1 after barrier-failure fail-closed")
	}

	nftInstallerImpl = realNFT
	rt.running.Store(true)
	d.reassertTransitGate("kernel-reopen")
	assertTransitKnobsPair19355(t, ipv4ForwardSysctlPath, ipv6ForwardSysctlPath, "1", "1", "after reopen")
	if *burstCalls != 2 {
		t.Fatalf("burstCalls after fail-closed 0->1 reopen = %d, want 2", *burstCalls)
	}
	if *heldLock {
		t.Fatal("ResendBurst ran while holding transitGateMu")
	}
	if routerFlag := probeSolicitedNA19355(t, routerNS, clientNS, "lan-c19355", routerLL); !routerFlag {
		t.Fatal("kernel answered solicited NS with Router=0 after reopen")
	}
	if !probeIPv6Transit19355(t, routerNS, clientNS, dstNS, "2001:db8:9355:2::2") {
		t.Fatal("IPv6 transit did not resume after reopen")
	}
}

func withNetns19355(t *testing.T, routerNS, targetNS netns.NsHandle, fn func()) {
	t.Helper()
	if err := netns.Set(targetNS); err != nil {
		t.Fatalf("enter netns: %v", err)
	}
	defer func() {
		if err := netns.Set(routerNS); err != nil {
			t.Fatalf("restore router netns: %v", err)
		}
	}()
	fn()
}

func configureV6Link19355(t *testing.T, ifname, cidr, routeDST, routeGW string) {
	t.Helper()
	for _, knob := range []struct{ name, val string }{
		{"disable_ipv6", "0"},
		{"accept_dad", "0"},
		{"dad_transmits", "0"},
	} {
		_ = os.WriteFile(filepath.Join("/proc/sys/net/ipv6/conf", ifname, knob.name), []byte(knob.val+"\n"), 0o644)
	}
	link, err := netlink.LinkByName(ifname)
	if err != nil {
		t.Fatalf("lookup %s: %v", ifname, err)
	}
	if err := netlink.LinkSetUp(link); err != nil {
		t.Fatalf("link up %s: %v", ifname, err)
	}
	addr, err := netlink.ParseAddr(cidr)
	if err != nil {
		t.Fatalf("parse addr %s: %v", cidr, err)
	}
	addr.Flags = unix.IFA_F_NODAD
	if err := netlink.AddrAdd(link, addr); err != nil {
		t.Fatalf("addr add %s on %s: %v", cidr, ifname, err)
	}
	if routeDST != "" {
		_, dstNet, err := net.ParseCIDR(routeDST)
		if err != nil {
			t.Fatalf("parse route dst %s: %v", routeDST, err)
		}
		if err := netlink.RouteAdd(&netlink.Route{
			LinkIndex: link.Attrs().Index,
			Dst:       dstNet,
			Gw:        net.ParseIP(routeGW),
		}); err != nil {
			t.Fatalf("route add %s via %s: %v", routeDST, routeGW, err)
		}
	}
}

func waitLinkLocal19355(t *testing.T, ifname string) net.IP {
	t.Helper()
	link, err := netlink.LinkByName(ifname)
	if err != nil {
		t.Fatalf("lookup %s: %v", ifname, err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		addrs, err := netlink.AddrList(link, netlink.FAMILY_V6)
		if err == nil {
			for _, a := range addrs {
				if a.IP != nil && a.IP.IsLinkLocalUnicast() && a.Flags&unix.IFA_F_TENTATIVE == 0 {
					return a.IP.To16()
				}
			}
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("no ready link-local IPv6 address on %s", ifname)
	return nil
}

// probeSolicitedNA19355 sends a unicast RFC 4861 Neighbor Solicitation (NUD
// probe, Hop Limit 255) from clientNS targeting targetLL and returns the
// Router (R) flag from the kernel's Neighbor Advertisement reply.
func probeSolicitedNA19355(t *testing.T, routerNS, clientNS netns.NsHandle, clientIfname string, targetLL net.IP) bool {
	t.Helper()
	var routerFlag bool
	var gotReply bool
	withNetns19355(t, routerNS, clientNS, func() {
		link, err := netlink.LinkByName(clientIfname)
		if err != nil {
			t.Fatalf("lookup %s: %v", clientIfname, err)
		}
		mac := link.Attrs().HardwareAddr
		if len(mac) != 6 {
			t.Fatalf("%s MAC len = %d, want 6", clientIfname, len(mac))
		}
		fd, err := unix.Socket(unix.AF_INET6, unix.SOCK_RAW, unix.IPPROTO_ICMPV6)
		if err != nil {
			t.Fatalf("open raw icmpv6 socket: %v", err)
		}
		defer unix.Close(fd)
		if err := unix.SetsockoptString(fd, unix.SOL_SOCKET, unix.SO_BINDTODEVICE, clientIfname); err != nil {
			t.Fatalf("SO_BINDTODEVICE(%s): %v", clientIfname, err)
		}
		if err := unix.SetsockoptInt(fd, unix.IPPROTO_IPV6, unix.IPV6_UNICAST_HOPS, 255); err != nil {
			t.Fatalf("IPV6_UNICAST_HOPS: %v", err)
		}
		if err := unix.SetsockoptInt(fd, unix.IPPROTO_IPV6, unix.IPV6_MULTICAST_HOPS, 255); err != nil {
			t.Fatalf("IPV6_MULTICAST_HOPS: %v", err)
		}
		tv := unix.NsecToTimeval((250 * time.Millisecond).Nanoseconds())
		if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv); err != nil {
			t.Fatalf("SO_RCVTIMEO: %v", err)
		}

		// RFC 4861 §4.3 Neighbor Solicitation + Source Link-Layer Address option.
		ns := make([]byte, 32)
		ns[0] = 135 // Neighbor Solicitation
		copy(ns[8:24], targetLL.To16())
		ns[24] = 1 // Option Type: Source Link-Layer Address
		ns[25] = 1 // Option Length: 1 (8 octets)
		copy(ns[26:32], mac)

		var dstArr [16]byte
		copy(dstArr[:], targetLL.To16())
		sa := &unix.SockaddrInet6{Addr: dstArr, ZoneId: uint32(link.Attrs().Index)}

		buf := make([]byte, 256)
		for attempt := 0; attempt < 5 && !gotReply; attempt++ {
			if err := unix.Sendto(fd, ns, 0, sa); err != nil {
				t.Fatalf("send NS attempt %d: %v", attempt, err)
			}
			readDeadline := time.Now().Add(250 * time.Millisecond)
			for time.Now().Before(readDeadline) {
				n, _, err := unix.Recvfrom(fd, buf, 0)
				if err != nil {
					break
				}
				if n >= 24 && buf[0] == 136 && bytes.Equal(buf[8:24], targetLL.To16()) {
					routerFlag = (buf[4] & 0x80) != 0
					gotReply = true
					break
				}
			}
		}
	})
	if !gotReply {
		t.Fatalf("no Neighbor Advertisement reply received for %s", targetLL)
	}
	return routerFlag
}

// probeIPv6Transit19355 sends UDPv6 datagrams from clientNS to dstIP in dstNS
// across the router and reports whether any packet was delivered.
func probeIPv6Transit19355(t *testing.T, routerNS, clientNS, dstNS netns.NsHandle, dstIP string) bool {
	t.Helper()
	var recvConn *net.UDPConn
	var dstPort int
	withNetns19355(t, routerNS, dstNS, func() {
		var err error
		recvConn, err = net.ListenUDP("udp6", &net.UDPAddr{IP: net.ParseIP(dstIP), Port: 0})
		if err != nil {
			t.Fatalf("listen udp6 in dstNS: %v", err)
		}
		dstPort = recvConn.LocalAddr().(*net.UDPAddr).Port
	})
	defer recvConn.Close()

	done := make(chan bool, 1)
	go func() {
		_ = recvConn.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
		buf := make([]byte, 64)
		n, _, err := recvConn.ReadFromUDP(buf)
		done <- (err == nil && n > 0 && string(buf[:n]) == "xpf-19355-transit")
	}()

	withNetns19355(t, routerNS, clientNS, func() {
		conn, err := net.DialUDP("udp6", nil, &net.UDPAddr{IP: net.ParseIP(dstIP), Port: dstPort})
		if err != nil {
			t.Fatalf("dial udp6 in clientNS: %v", err)
		}
		defer conn.Close()
		for range 3 {
			_, _ = conn.Write([]byte("xpf-19355-transit"))
			time.Sleep(30 * time.Millisecond)
		}
	})

	return <-done
}
