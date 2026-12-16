package daemon

import (
	"context"
	"errors"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/config"
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
	"github.com/psaab/xpf/pkg/tailscale"
	"github.com/vishvananda/netlink"
)

type fakeTailscaleLinkOps struct {
	mu      sync.Mutex
	links   map[string]*netlink.Tuntap
	nextIdx int
	addCnt  int
	upCnt   int
	mtuCnt  int
	masters map[string]int
}

func newFakeTailscaleLinkOps() *fakeTailscaleLinkOps {
	return &fakeTailscaleLinkOps{
		links:   make(map[string]*netlink.Tuntap),
		nextIdx: 50,
		masters: make(map[string]int),
	}
}

func (f *fakeTailscaleLinkOps) LinkByName(name string) (netlink.Link, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if l, ok := f.links[name]; ok {
		return l, nil
	}
	return nil, os.ErrNotExist
}

func (f *fakeTailscaleLinkOps) LinkAdd(link netlink.Link) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	tun, ok := link.(*netlink.Tuntap)
	if !ok {
		return errors.New("expected netlink.Tuntap")
	}
	cp := *tun
	cp.LinkAttrs.Index = f.nextIdx
	f.nextIdx++
	f.links[cp.LinkAttrs.Name] = &cp
	f.addCnt++
	return nil
}

func (f *fakeTailscaleLinkOps) LinkSetMTU(link netlink.Link, mtu int) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if l, ok := f.links[link.Attrs().Name]; ok {
		l.LinkAttrs.MTU = mtu
		f.mtuCnt++
	}
	return nil
}

func (f *fakeTailscaleLinkOps) LinkSetUp(link netlink.Link) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.upCnt++
	return nil
}

func (f *fakeTailscaleLinkOps) LinkSetMaster(link netlink.Link, master netlink.Link) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if l, ok := f.links[link.Attrs().Name]; ok {
		l.LinkAttrs.MasterIndex = master.Attrs().Index
		f.masters[l.LinkAttrs.Name] = master.Attrs().Index
	}
	return nil
}

func (f *fakeTailscaleLinkOps) LinkSetNoMaster(link netlink.Link) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if l, ok := f.links[link.Attrs().Name]; ok {
		l.LinkAttrs.MasterIndex = 0
		delete(f.masters, l.LinkAttrs.Name)
	}
	return nil
}

func TestDaemonTailscaleCreatesLogicalInterfaceTs0_19970(t *testing.T) {
	ops := newFakeTailscaleLinkOps()
	// Pre-seed a VRF link to test optional VRF enslavement.
	ops.links["vrf-edge"] = &netlink.Tuntap{LinkAttrs: netlink.LinkAttrs{Name: "vrf-edge", Index: 99}}

	tc := &config.TailscaleConfig{
		Interface:       "ts0",
		RoutingInstance: "edge",
	}
	idx, err := ensureTailscaleLogicalLink(tc, ops)
	if err != nil {
		t.Fatalf("ensureTailscaleLogicalLink: %v", err)
	}
	if idx != 50 {
		t.Fatalf("ifindex = %d, want 50", idx)
	}
	if ops.addCnt != 1 || ops.upCnt != 1 || ops.mtuCnt != 1 {
		t.Fatalf("ops counts: add=%d up=%d mtu=%d, want 1/1/1", ops.addCnt, ops.upCnt, ops.mtuCnt)
	}
	tun := ops.links["ts0"]
	if tun == nil || tun.Mode != netlink.TUNTAP_MODE_TUN || tun.NonPersist || tun.MTU != defaultTailscaleTunMTU {
		t.Fatalf("unexpected created TUN attrs: %+v", tun)
	}
	if ops.masters["ts0"] != 99 {
		t.Fatalf("ts0 master index = %d, want 99 (vrf-edge)", ops.masters["ts0"])
	}

	// Second call reuses existing link idempotently without recreating.
	idx2, err := ensureTailscaleLogicalLink(tc, ops)
	if err != nil || idx2 != 50 || ops.addCnt != 1 {
		t.Fatalf("second ensureTailscaleLogicalLink: idx=%d addCnt=%d err=%v", idx2, ops.addCnt, err)
	}

	// Drifted MTU on an existing reused TUN link MUST be reconciled back to 1280 (#19970).
	ops.links["ts0"].LinkAttrs.MTU = 1500
	if _, err := ensureTailscaleLogicalLink(tc, ops); err != nil {
		t.Fatalf("reconcile drifted MTU: %v", err)
	}
	if ops.links["ts0"].LinkAttrs.MTU != defaultTailscaleTunMTU || ops.mtuCnt != 2 {
		t.Fatalf("drifted MTU was not reconciled: mtu=%d mtuCnt=%d", ops.links["ts0"].LinkAttrs.MTU, ops.mtuCnt)
	}

	// Missing VRF MUST return an error instead of silently warning (#19970).
	missingVRFCfg := &config.TailscaleConfig{Interface: "ts0", RoutingInstance: "nonexistent"}
	if _, err := ensureTailscaleLogicalLink(missingVRFCfg, ops); err == nil {
		t.Fatal("expected error when configured RoutingInstance VRF does not exist")
	}
}

type daemonReleaseRetryDP struct {
	daemonTestTailscaleDP
	failReleases atomic.Int32
	releaseCalls atomic.Int32
}

func (f *daemonReleaseRetryDP) TailscaleClaim(req dpuserspace.TailscaleClaimRequest) (*dpuserspace.TailscaleStatusWire, error) {
	if req.Release {
		f.releaseCalls.Add(1)
		if f.failReleases.Add(-1) >= 0 {
			return nil, errors.New("transient release failure")
		}
	}
	return f.daemonTestTailscaleDP.TailscaleClaim(req)
}

func TestDaemonTailscaleDeleteSchedulesReleaseRetry20184(t *testing.T) {
	origBase := tailscaleRetryBaseInterval
	origMax := tailscaleRetryMaxInterval
	tailscaleRetryBaseInterval = 20 * time.Millisecond
	tailscaleRetryMaxInterval = 40 * time.Millisecond
	defer func() {
		tailscaleRetryBaseInterval = origBase
		tailscaleRetryMaxInterval = origMax
	}()

	ops := newFakeTailscaleLinkOps()
	tailscaleLinkOpsMu.Lock()
	origOps := tailscaleLinkOpsFn
	tailscaleLinkOpsFn = ops
	tailscaleLinkOpsMu.Unlock()
	defer func() {
		tailscaleLinkOpsMu.Lock()
		tailscaleLinkOpsFn = origOps
		tailscaleLinkOpsMu.Unlock()
	}()

	ctx := context.Background()
	srv := tailscale.NewLocalControlServer("tskey-rel")
	defer srv.Close()

	dp := &daemonReleaseRetryDP{}
	dp.failReleases.Store(1)

	d := &Daemon{}
	defer d.stopTailscale(500 * time.Millisecond)

	cfg := &config.Config{
		Services: config.ServicesConfig{
			Tailscale: &config.TailscaleConfig{
				Interface:   "ts0",
				Hostname:    "del-retry-gw",
				AuthKey:     config.NewSecret("tskey-rel"),
				LoginServer: srv.URL(),
				Ephemeral:   true,
				ListenPort:  41641,
			},
		},
	}
	d.reconcileTailscale(ctx, cfg)
	d.tailscaleMu.Lock()
	ctrl := d.tailscale
	d.tailscaleMu.Unlock()
	ctrl.SetDataplane(dp)
	if err := ctrl.Reconcile(ctx, cfg.Services.Tailscale, true); err != nil {
		t.Fatalf("active Reconcile: %v", err)
	}

	// Delete services tailscale -> first release fails -> daemon schedules background cleanup loop.
	d.reconcileTailscale(ctx, &config.Config{})

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if dp.releaseCalls.Load() >= 2 && !ctrl.HasPendingRelease() {
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatalf("background release retry did not converge: releaseCalls=%d pending=%v",
		dp.releaseCalls.Load(), ctrl.HasPendingRelease())
}
