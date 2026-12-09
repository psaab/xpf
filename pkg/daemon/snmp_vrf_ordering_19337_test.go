package daemon

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"

	"github.com/vishvananda/netlink"
	"golang.org/x/sync/semaphore"

	"github.com/psaab/xpf/pkg/config"
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
	"github.com/psaab/xpf/pkg/routing"
	"github.com/psaab/xpf/pkg/snmp"
	"github.com/psaab/xpf/pkg/vrrp"
)

// snmpOrderingFakeLinkOps19337 models a thread-safe in-memory kernel link table
// where LinkAdd assigns a fresh nonzero ifindex (just like the Linux kernel)
// and LinkSetMaster updates MasterIndex.
type snmpOrderingFakeLinkOps19337 struct {
	mu      sync.Mutex
	links   map[string]netlink.Link
	nextIdx int
	addFail map[string]error
}

func newSNMPOrderingFakeLinkOps19337() *snmpOrderingFakeLinkOps19337 {
	return &snmpOrderingFakeLinkOps19337{
		links:   map[string]netlink.Link{},
		nextIdx: 77,
		addFail: map[string]error{},
	}
}

func (f *snmpOrderingFakeLinkOps19337) LinkByName(name string) (netlink.Link, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if l, ok := f.links[name]; ok {
		return l, nil
	}
	return nil, netlink.LinkNotFoundError{}
}

func (f *snmpOrderingFakeLinkOps19337) LinkAdd(l netlink.Link) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	name := l.Attrs().Name
	if err, ok := f.addFail[name]; ok {
		return err
	}
	if _, exists := f.links[name]; exists {
		return syscall.EEXIST
	}
	idx := f.nextIdx
	f.nextIdx++
	if vrf, ok := l.(*netlink.Vrf); ok {
		cp := *vrf
		cp.Index = idx
		f.links[name] = &cp
		return nil
	}
	l.Attrs().Index = idx
	f.links[name] = l
	return nil
}

func (f *snmpOrderingFakeLinkOps19337) LinkDel(l netlink.Link) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.links, l.Attrs().Name)
	return nil
}

func (f *snmpOrderingFakeLinkOps19337) LinkSetUp(netlink.Link) error   { return nil }
func (f *snmpOrderingFakeLinkOps19337) LinkSetDown(netlink.Link) error { return nil }
func (f *snmpOrderingFakeLinkOps19337) LinkSetMaster(link, master netlink.Link) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if cur, ok := f.links[link.Attrs().Name]; ok {
		cur.Attrs().MasterIndex = master.Attrs().Index
	}
	return nil
}
func (f *snmpOrderingFakeLinkOps19337) LinkSetNoMaster(link netlink.Link) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if cur, ok := f.links[link.Attrs().Name]; ok {
		cur.Attrs().MasterIndex = 0
	}
	return nil
}
func (f *snmpOrderingFakeLinkOps19337) LinkSetMTU(netlink.Link, int) error { return nil }
func (f *snmpOrderingFakeLinkOps19337) LinkList() ([]netlink.Link, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]netlink.Link, 0, len(f.links))
	for _, l := range f.links {
		out = append(out, l)
	}
	return out, nil
}
func (f *snmpOrderingFakeLinkOps19337) AddrAdd(netlink.Link, *netlink.Addr) error { return nil }
func (f *snmpOrderingFakeLinkOps19337) AddrDel(netlink.Link, *netlink.Addr) error { return nil }
func (f *snmpOrderingFakeLinkOps19337) AddrList(netlink.Link, int) ([]netlink.Addr, error) {
	return nil, nil
}

func (f *snmpOrderingFakeLinkOps19337) setLink(name string, l netlink.Link) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.links[name] = l
}

func (f *snmpOrderingFakeLinkOps19337) deleteLink(name string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.links, name)
}

func (f *snmpOrderingFakeLinkOps19337) vrfIndex(name string) (int, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	l, ok := f.links[name]
	if !ok {
		return 0, false
	}
	vrf, ok := l.(*netlink.Vrf)
	if !ok {
		return 0, false
	}
	return vrf.Index, true
}

// snmpBindToDeviceServeSeam19337 enforces Linux SO_BINDTODEVICE semantics on
// the injected snmpServe seam: if the agent was configured with a non-empty VRF
// device and that device does not exist in ops, Bind fails synchronously with
// syscall.ENODEV — matching Agent.Bind -> snmpVRFSocketControl.
type snmpBindToDeviceServeSeam19337 struct {
	ops *snmpOrderingFakeLinkOps19337

	mu         sync.Mutex
	starts     int
	bindErrors int
	boundDevs  []string
}

func (s *snmpBindToDeviceServeSeam19337) serve(ctx context.Context, a *snmp.Agent, ready chan<- error) {
	dev := a.VRFDevice()
	if dev != "" {
		if _, err := s.ops.LinkByName(dev); err != nil {
			s.mu.Lock()
			s.bindErrors++
			s.mu.Unlock()
			ready <- fmt.Errorf("snmp: bind socket to VRF device %q: %w", dev, syscall.ENODEV)
			return
		}
	}
	s.mu.Lock()
	s.starts++
	s.boundDevs = append(s.boundDevs, dev)
	s.mu.Unlock()
	ready <- nil
	<-ctx.Done()
}

func (s *snmpBindToDeviceServeSeam19337) counts() (starts, bindErrors int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.starts, s.bindErrors
}

func newSNMPOrderingDaemon19337(t *testing.T, dp *runtimeOnlyApplyTestDP) (*Daemon, *snmpOrderingFakeLinkOps19337, *snmpBindToDeviceServeSeam19337) {
	t.Helper()
	installFakeNetworkctl(t)
	ops := newSNMPOrderingFakeLinkOps19337()
	// Provide fxp0 in the fake kernel so BindInterfaceToVRF succeeds once
	// applyVRFReconcile creates vrf-mgmt.
	ops.setLink("fxp0", &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{
		Name: "fxp0", Index: 10, Flags: net.FlagUp,
	}})
	seam := &snmpBindToDeviceServeSeam19337{ops: ops}
	store := newConfigStore(t, filepath.Join(t.TempDir(), "config.db"))
	d := &Daemon{
		applySem:         semaphore.NewWeighted(1),
		vrrpMgr:          vrrp.NewManager(),
		store:            store,
		opts:             Options{NoDataplane: true},
		daemonCtx:        context.Background(),
		snmpBootReady:    true,
		snmpServe:        seam.serve,
		snmpBootsPath:    filepath.Join(t.TempDir(), "engineboots"),
		snmpEngineIDPath: filepath.Join(t.TempDir(), "snmp-engine-id"),
		routing:          routing.NewManagerWithLinkTermAndRuleOpsForTest(ops, &startupTerminator10421{}, startupRuleOps10421{}),
		linkByNameFn:     ops.LinkByName,
		linkStateSubscribe: func(_ chan<- netlink.LinkUpdate, done <-chan struct{}, _ func(error)) error {
			go func() { <-done }()
			return nil
		},
		linkStateList: func() ([]netlink.Link, error) { return nil, nil },
	}
	if dp == nil {
		dp = &runtimeOnlyApplyTestDP{}
	}
	d.setDataplane(dp)
	t.Cleanup(d.teardownSNMP)
	return d, ops, seam
}

func commitSets19337(t *testing.T, d *Daemon, sets string) *config.Config {
	t.Helper()
	if err := d.store.EnterConfigure(); err != nil {
		t.Fatalf("EnterConfigure: %v", err)
	}
	defer d.store.ExitConfigure()
	if _, err := d.store.LoadSet(sets); err != nil {
		t.Fatalf("LoadSet: %v", err)
	}
	cfg, err := d.store.Commit()
	if err != nil {
		t.Fatalf("Commit: %v", err)
	}
	return cfg
}

func readSNMPEngineBoots19337(t *testing.T, path string) int {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read snmp engineBoots %s: %v", path, err)
	}
	v, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	if err != nil {
		t.Fatalf("parse snmp engineBoots %q: %v", string(raw), err)
	}
	return v
}

// TestApplyConfigLockedFirstMgmtInterfaceRebindsSNMPAfterVRFCreate19337 is the
// primary #19337 RED-on-revert test: when SNMP is running in the main table and
// a commit adds the first management interface (fxp0), applyConfigLocked must
// bind SNMP to vrf-mgmt AFTER applyVRFReconcile creates vrf-mgmt, rather than
// tearing down SNMP pre-VRF and failing SO_BINDTODEVICE with ENODEV.
func TestApplyConfigLockedFirstMgmtInterfaceRebindsSNMPAfterVRFCreate19337(t *testing.T) {
	d, ops, seam := newSNMPOrderingDaemon19337(t, nil)

	// Step 1: SNMP running in the main table (no management interfaces, no vrf-mgmt).
	mainCfg := commitSets19337(t, d, "set snmp community public authorization read-only\n")
	if err := d.applyConfigLocked(context.Background(), mainCfg); err != nil {
		t.Fatalf("applyConfigLocked(main SNMP): %v", err)
	}
	if d.snmpAgent == nil || d.snmpVRFDevice != "" {
		t.Fatalf("precondition: expected main-table SNMP agent, got agent=%v vrf=%q",
			d.snmpAgent != nil, d.snmpVRFDevice)
	}
	firstAgent := d.snmpAgent
	if got := readSNMPEngineBoots19337(t, d.snmpBootsPath); got != 1 {
		t.Fatalf("engineBoots after initial main-table start = %d, want 1", got)
	}
	if _, ok := ops.vrfIndex(config.ManagementVRFDeviceName); ok {
		t.Fatal("precondition: vrf-mgmt must not exist before first management interface commit")
	}

	// Step 2: Add first management interface fxp0 in the next commit.
	mgmtCfg := commitSets19337(t, d, "set interfaces fxp0 unit 0 family inet address 192.0.2.2/24\n")
	if err := d.applyConfigLocked(context.Background(), mgmtCfg); err != nil {
		t.Fatalf("applyConfigLocked(add first fxp0): %v", err)
	}

	vrfIdx, ok := ops.vrfIndex(config.ManagementVRFDeviceName)
	if !ok || vrfIdx == 0 {
		t.Fatalf("applyVRFReconcile did not create vrf-mgmt (ok=%v idx=%d)", ok, vrfIdx)
	}
	starts, bindErrors := seam.counts()
	if bindErrors != 0 {
		t.Fatalf("SNMP attempted VRF bind before vrf-mgmt existed: bindErrors=%d, want 0 (#19337)", bindErrors)
	}
	if d.snmpAgent == nil {
		t.Fatal("SNMP agent was left stopped after first management-interface commit (#19337)")
	}
	if d.snmpAgent == firstAgent {
		t.Fatal("SNMP agent was not rebound from main table to vrf-mgmt")
	}
	if d.snmpVRFDevice != config.ManagementVRFDeviceName || d.snmpVRFIndex != vrfIdx {
		t.Fatalf("SNMP VRF state = (%q, %d), want (%q, %d)",
			d.snmpVRFDevice, d.snmpVRFIndex, config.ManagementVRFDeviceName, vrfIdx)
	}
	if starts != 2 {
		t.Fatalf("SNMP starts = %d, want 2 (initial main + post-VRF mgmt)", starts)
	}
	if got := readSNMPEngineBoots19337(t, d.snmpBootsPath); got != 2 {
		t.Fatalf("engineBoots after main->vrf-mgmt rebind = %d, want 2 (must not burn an extra boot on ENODEV)", got)
	}

	// Step 3: An identical follow-up commit must be an idempotent no-op.
	secondAgent := d.snmpAgent
	if err := d.applyConfigLocked(context.Background(), mgmtCfg); err != nil {
		t.Fatalf("applyConfigLocked(unchanged): %v", err)
	}
	starts, bindErrors = seam.counts()
	if starts != 2 || bindErrors != 0 || d.snmpAgent != secondAgent {
		t.Fatalf("unchanged commit bounced SNMP: starts=%d bindErrors=%d sameAgent=%v",
			starts, bindErrors, d.snmpAgent == secondAgent)
	}
	if got := readSNMPEngineBoots19337(t, d.snmpBootsPath); got != 2 {
		t.Fatalf("engineBoots after unchanged commit = %d, want 2", got)
	}
}

// TestApplyConfigLockedEnableSNMPAndFirstMgmtTogether19337 verifies that
// enabling SNMP and adding the first management interface in a SINGLE commit
// starts the SNMP agent bound to the newly-created vrf-mgmt without ENODEV.
func TestApplyConfigLockedEnableSNMPAndFirstMgmtTogether19337(t *testing.T) {
	d, ops, seam := newSNMPOrderingDaemon19337(t, nil)

	cfg := commitSets19337(t, d,
		"set snmp community public authorization read-only\n"+
			"set interfaces fxp0 unit 0 family inet address 192.0.2.2/24\n")
	if err := d.applyConfigLocked(context.Background(), cfg); err != nil {
		t.Fatalf("applyConfigLocked(enable SNMP + first fxp0): %v", err)
	}

	vrfIdx, ok := ops.vrfIndex(config.ManagementVRFDeviceName)
	if !ok || vrfIdx == 0 {
		t.Fatalf("vrf-mgmt not created by applyVRFReconcile (ok=%v idx=%d)", ok, vrfIdx)
	}
	starts, bindErrors := seam.counts()
	if bindErrors != 0 {
		t.Fatalf("SNMP attempted VRF bind before vrf-mgmt existed: bindErrors=%d, want 0 (#19337)", bindErrors)
	}
	if d.snmpAgent == nil {
		t.Fatal("SNMP agent is nil after enabling SNMP + first fxp0 in one commit (#19337)")
	}
	if d.snmpVRFDevice != config.ManagementVRFDeviceName || d.snmpVRFIndex != vrfIdx {
		t.Fatalf("SNMP VRF state = (%q, %d), want (%q, %d)",
			d.snmpVRFDevice, d.snmpVRFIndex, config.ManagementVRFDeviceName, vrfIdx)
	}
	if starts != 1 {
		t.Fatalf("SNMP starts = %d, want 1", starts)
	}
	if got := readSNMPEngineBoots19337(t, d.snmpBootsPath); got != 1 {
		t.Fatalf("engineBoots after combined enable + first fxp0 = %d, want 1", got)
	}
}

// TestApplyConfigLockedOutOfBandVRFDeleteHealsSNMPInSameCommit19337 covers
// committing while vrf-mgmt is absent after an out-of-band `ip link del
// vrf-mgmt`: the commit re-creates vrf-mgmt and rebinds SNMP in the same apply
// instead of tearing SNMP down pre-VRF and failing ENODEV.
func TestApplyConfigLockedOutOfBandVRFDeleteHealsSNMPInSameCommit19337(t *testing.T) {
	d, ops, seam := newSNMPOrderingDaemon19337(t, nil)

	cfg := commitSets19337(t, d,
		"set snmp community public authorization read-only\n"+
			"set interfaces fxp0 unit 0 family inet address 192.0.2.2/24\n")
	if err := d.applyConfigLocked(context.Background(), cfg); err != nil {
		t.Fatalf("applyConfigLocked(initial): %v", err)
	}
	initialIdx, ok := ops.vrfIndex(config.ManagementVRFDeviceName)
	if !ok || d.snmpAgent == nil || d.snmpVRFIndex != initialIdx {
		t.Fatalf("precondition failed: vrfOk=%v idx=%d agent=%v recordedIdx=%d",
			ok, initialIdx, d.snmpAgent != nil, d.snmpVRFIndex)
	}
	if got := readSNMPEngineBoots19337(t, d.snmpBootsPath); got != 1 {
		t.Fatalf("engineBoots after initial start = %d, want 1", got)
	}
	firstAgent := d.snmpAgent

	// Out-of-band deletion of vrf-mgmt before the next commit.
	ops.deleteLink(config.ManagementVRFDeviceName)

	// Operator commits while vrf-mgmt is missing.
	if err := d.applyConfigLocked(context.Background(), cfg); err != nil {
		t.Fatalf("applyConfigLocked(after out-of-band vrf-mgmt loss): %v", err)
	}

	newIdx, ok := ops.vrfIndex(config.ManagementVRFDeviceName)
	if !ok || newIdx == initialIdx {
		t.Fatalf("applyVRFReconcile did not re-create vrf-mgmt at new index (ok=%v old=%d new=%d)",
			ok, initialIdx, newIdx)
	}
	starts, bindErrors := seam.counts()
	if bindErrors != 0 {
		t.Fatalf("SNMP attempted VRF bind before vrf-mgmt was re-created: bindErrors=%d, want 0 (#19337)", bindErrors)
	}
	if d.snmpAgent == nil || d.snmpAgent == firstAgent {
		t.Fatal("SNMP agent was not cleanly rebound to the re-created vrf-mgmt (#19337)")
	}
	if d.snmpVRFDevice != config.ManagementVRFDeviceName || d.snmpVRFIndex != newIdx {
		t.Fatalf("SNMP VRF state = (%q, %d), want (%q, %d)",
			d.snmpVRFDevice, d.snmpVRFIndex, config.ManagementVRFDeviceName, newIdx)
	}
	if starts != 2 {
		t.Fatalf("SNMP starts = %d, want 2", starts)
	}
	if got := readSNMPEngineBoots19337(t, d.snmpBootsPath); got != 2 {
		t.Fatalf("engineBoots after out-of-band VRF delete heal = %d, want 2", got)
	}
}

// TestApplyConfigLockedMgmtSNMPDowngradeBeforeDataplaneAbort19337 proves that
// deferring vrf-mgmt starts past applyVRFReconcile preserves monotonic SNMP
// authorization revocation on early-aborting applies (#2008/#3967/#19337).
func TestApplyConfigLockedMgmtSNMPDowngradeBeforeDataplaneAbort19337(t *testing.T) {
	t.Run("existing vrf-mgmt in-place downgrade before dataplane abort", func(t *testing.T) {
		dp := &runtimeOnlyApplyTestDP{}
		d, _, seam := newSNMPOrderingDaemon19337(t, dp)

		cfgRW := commitSets19337(t, d,
			"set snmp community private authorization read-write\n"+
				"set interfaces fxp0 unit 0 family inet address 192.0.2.2/24\n")
		if err := d.applyConfigLocked(context.Background(), cfgRW); err != nil {
			t.Fatalf("applyConfigLocked(initial rw): %v", err)
		}
		if d.snmpAgent == nil || !d.snmpAgent.SETAuthorized("private") {
			t.Fatal("precondition: SNMP agent must start read-write on vrf-mgmt")
		}
		firstAgent := d.snmpAgent
		if got := readSNMPEngineBoots19337(t, d.snmpBootsPath); got != 1 {
			t.Fatalf("engineBoots before in-place downgrade = %d, want 1", got)
		}

		dp.applyErr = dpuserspace.ErrPolicySchedulerProtocolIncompatible
		cfgRO := commitSets19337(t, d, "set snmp community private authorization read-only\n")
		err := d.applyConfigLocked(context.Background(), cfgRO)
		if !errors.Is(err, dpuserspace.ErrPolicySchedulerProtocolIncompatible) {
			t.Fatalf("applyConfigLocked error = %v, want ErrPolicySchedulerProtocolIncompatible", err)
		}
		if d.snmpAgent != firstAgent {
			t.Fatal("in-place community downgrade unexpectedly bounced the vrf-mgmt listener")
		}
		if d.snmpAgent.SETAuthorized("private") {
			t.Fatal("community downgrade did not take effect before dataplane abort")
		}
		starts, bindErrors := seam.counts()
		if starts != 1 || bindErrors != 0 {
			t.Fatalf("starts=%d bindErrors=%d, want 1/0", starts, bindErrors)
		}
		if got := readSNMPEngineBoots19337(t, d.snmpBootsPath); got != 1 {
			t.Fatalf("engineBoots after in-place downgrade = %d, want 1", got)
		}
	})

	t.Run("first mgmt iface plus downgrade still binds before dataplane abort", func(t *testing.T) {
		dp := &runtimeOnlyApplyTestDP{}
		d, ops, seam := newSNMPOrderingDaemon19337(t, dp)

		cfgRW := commitSets19337(t, d, "set snmp community private authorization read-write\n")
		if err := d.applyConfigLocked(context.Background(), cfgRW); err != nil {
			t.Fatalf("applyConfigLocked(initial main rw): %v", err)
		}
		if d.snmpAgent == nil || !d.snmpAgent.SETAuthorized("private") {
			t.Fatal("precondition: SNMP agent must start read-write in main table")
		}

		dp.applyErr = dpuserspace.ErrPolicySchedulerProtocolIncompatible
		cfgRO := commitSets19337(t, d,
			"set snmp community private authorization read-only\n"+
				"set interfaces fxp0 unit 0 family inet address 192.0.2.2/24\n")
		err := d.applyConfigLocked(context.Background(), cfgRO)
		if !errors.Is(err, dpuserspace.ErrPolicySchedulerProtocolIncompatible) {
			t.Fatalf("applyConfigLocked error = %v, want ErrPolicySchedulerProtocolIncompatible", err)
		}
		vrfIdx, ok := ops.vrfIndex(config.ManagementVRFDeviceName)
		if !ok {
			t.Fatal("vrf-mgmt was not created before dataplane abort")
		}
		if d.snmpAgent == nil {
			t.Fatal("SNMP agent stayed nil after post-VRF reconcile before dataplane abort")
		}
		if d.snmpVRFDevice != config.ManagementVRFDeviceName || d.snmpVRFIndex != vrfIdx {
			t.Fatalf("SNMP VRF state = (%q, %d), want (%q, %d)",
				d.snmpVRFDevice, d.snmpVRFIndex, config.ManagementVRFDeviceName, vrfIdx)
		}
		if d.snmpAgent.SETAuthorized("private") {
			t.Fatal("downgraded community remained read-write after post-VRF rebind")
		}
		starts, bindErrors := seam.counts()
		if starts != 2 || bindErrors != 0 {
			t.Fatalf("starts=%d bindErrors=%d, want 2/0", starts, bindErrors)
		}
	})

	t.Run("pre-VRF cancel revokes stale main-table read-write listener fail-closed", func(t *testing.T) {
		d, _, seam := newSNMPOrderingDaemon19337(t, nil)

		cfgRW := commitSets19337(t, d, "set snmp community private authorization read-write\n")
		if err := d.applyConfigLocked(context.Background(), cfgRW); err != nil {
			t.Fatalf("applyConfigLocked(initial main rw): %v", err)
		}
		if d.snmpAgent == nil || !d.snmpAgent.SETAuthorized("private") {
			t.Fatal("precondition: SNMP agent must start read-write in main table")
		}

		cfgRO := commitSets19337(t, d,
			"set snmp community private authorization read-only\n"+
				"set interfaces fxp0 unit 0 family inet address 192.0.2.2/24\n")
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		err := d.applyConfigLocked(ctx, cfgRO)
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("applyConfigLocked(canceled) error = %v, want context.Canceled", err)
		}
		if d.snmpAgent != nil {
			t.Fatal("pre-VRF cancel left stale read-write main-table SNMP agent running")
		}
		_, bindErrors := seam.counts()
		if bindErrors != 0 {
			t.Fatalf("pre-VRF cancel attempted doomed VRF bind: bindErrors=%d, want 0", bindErrors)
		}
	})
}

// TestReassertMgmtVRFStartsStoppedSNMPAgent19337 pins the background recovery
// owner gap in #19337: when d.snmpAgent is nil (e.g. after a failed apply,
// pre-VRF abort, or transient bind failure) while SNMP + management interfaces
// are active, mgmtVRFReassertOnce must recover the agent once vrf-mgmt is
// re-created or already present as a live *netlink.Vrf — while leaving disabled
// SNMP, boot-not-ready daemons, and foreign non-VRF occupants untouched.
func TestReassertMgmtVRFStartsStoppedSNMPAgent19337(t *testing.T) {
	prevRoute := mgmtVRFRouteReconcileFn
	mgmtVRFRouteReconcileFn = func(*Daemon) error { return nil }
	t.Cleanup(func() { mgmtVRFRouteReconcileFn = prevRoute })

	t.Run("vrf-mgmt recreated by tick recovers stopped agent", func(t *testing.T) {
		d, ops, seam := newSNMPOrderingDaemon19337(t, nil)
		cfg := commitSets19337(t, d,
			"set snmp community public authorization read-only\n"+
				"set interfaces fxp0 unit 0 family inet address 192.0.2.2/24\n")
		if err := d.applyConfigLocked(context.Background(), cfg); err != nil {
			t.Fatalf("applyConfigLocked(initial): %v", err)
		}
		// Simulate agent left nil while vrf-mgmt is deleted out-of-band.
		d.teardownSNMP()
		ops.deleteLink(config.ManagementVRFDeviceName)
		if d.snmpAgent != nil {
			t.Fatal("precondition: agent must be nil")
		}

		d.reassertMgmtVRFOnce(context.Background())

		vrfIdx, ok := ops.vrfIndex(config.ManagementVRFDeviceName)
		if !ok || vrfIdx == 0 {
			t.Fatalf("reassert tick did not re-create vrf-mgmt (ok=%v idx=%d)", ok, vrfIdx)
		}
		if d.snmpAgent == nil {
			t.Fatal("reassertMgmtVRFOnce did not restart stopped SNMP agent after recreating vrf-mgmt (#19337)")
		}
		if d.snmpVRFDevice != config.ManagementVRFDeviceName || d.snmpVRFIndex != vrfIdx {
			t.Fatalf("SNMP VRF state = (%q, %d), want (%q, %d)",
				d.snmpVRFDevice, d.snmpVRFIndex, config.ManagementVRFDeviceName, vrfIdx)
		}
		starts, bindErrors := seam.counts()
		if starts != 2 || bindErrors != 0 {
			t.Fatalf("starts=%d bindErrors=%d, want 2/0", starts, bindErrors)
		}

		// Healthy second tick must not bounce SNMP.
		d.reassertMgmtVRFOnce(context.Background())
		starts, _ = seam.counts()
		if starts != 2 {
			t.Fatalf("healthy follow-up tick bounced SNMP: starts=%d, want 2", starts)
		}
	})

	t.Run("already-present live vrf-mgmt recovers stopped agent without commit", func(t *testing.T) {
		d, ops, seam := newSNMPOrderingDaemon19337(t, nil)
		cfg := commitSets19337(t, d,
			"set snmp community public authorization read-only\n"+
				"set interfaces fxp0 unit 0 family inet address 192.0.2.2/24\n")
		if err := d.applyConfigLocked(context.Background(), cfg); err != nil {
			t.Fatalf("applyConfigLocked(initial): %v", err)
		}
		vrfIdx, ok := ops.vrfIndex(config.ManagementVRFDeviceName)
		if !ok {
			t.Fatal("precondition: vrf-mgmt must exist")
		}
		// Keep vrf-mgmt and fxp0 membership completely healthy (no missing, no drift)
		// while SNMP agent is nil (e.g., transient bind failure or pre-VRF abort).
		d.teardownSNMP()
		if !d.snmpVRFNeedsIndexReconcile() {
			t.Fatal("snmpVRFNeedsIndexReconcile() = false for stopped SNMP agent with live vrf-mgmt (#19337)")
		}

		d.reassertMgmtVRFOnce(context.Background())

		if d.snmpAgent == nil {
			t.Fatal("reassertMgmtVRFOnce did not start stopped SNMP agent against live vrf-mgmt (#19337)")
		}
		if d.snmpVRFDevice != config.ManagementVRFDeviceName || d.snmpVRFIndex != vrfIdx {
			t.Fatalf("SNMP VRF state = (%q, %d), want (%q, %d)",
				d.snmpVRFDevice, d.snmpVRFIndex, config.ManagementVRFDeviceName, vrfIdx)
		}
		if d.snmpVRFNeedsIndexReconcile() {
			t.Fatal("snmpVRFNeedsIndexReconcile() still true after agent converged")
		}
		starts, bindErrors := seam.counts()
		if starts != 2 || bindErrors != 0 {
			t.Fatalf("starts=%d bindErrors=%d, want 2/0", starts, bindErrors)
		}

		// Healthy follow-up tick must be a no-op.
		d.reassertMgmtVRFOnce(context.Background())
		starts, _ = seam.counts()
		if starts != 2 {
			t.Fatalf("healthy follow-up tick bounced SNMP: starts=%d, want 2", starts)
		}
	})

	t.Run("disabled SNMP stays stopped across VRF recreate", func(t *testing.T) {
		d, ops, seam := newSNMPOrderingDaemon19337(t, nil)
		cfg := commitSets19337(t, d, "set interfaces fxp0 unit 0 family inet address 192.0.2.2/24\n")
		if err := d.applyConfigLocked(context.Background(), cfg); err != nil {
			t.Fatalf("applyConfigLocked(no SNMP): %v", err)
		}
		if d.snmpVRFNeedsIndexReconcile() {
			t.Fatal("snmpVRFNeedsIndexReconcile() = true when SNMP is disabled")
		}
		ops.deleteLink(config.ManagementVRFDeviceName)
		d.reassertMgmtVRFOnce(context.Background())

		starts, bindErrors := seam.counts()
		if d.snmpAgent != nil || starts != 0 || bindErrors != 0 {
			t.Fatalf("disabled SNMP started during reassert: agent=%v starts=%d bindErrors=%d",
				d.snmpAgent != nil, starts, bindErrors)
		}
	})

	t.Run("foreign non-VRF link does not trigger start until real VRF returns", func(t *testing.T) {
		d, ops, seam := newSNMPOrderingDaemon19337(t, nil)
		cfg := commitSets19337(t, d,
			"set snmp community public authorization read-only\n"+
				"set interfaces fxp0 unit 0 family inet address 192.0.2.2/24\n")
		if err := d.applyConfigLocked(context.Background(), cfg); err != nil {
			t.Fatalf("applyConfigLocked(initial): %v", err)
		}
		d.teardownSNMP()
		ops.setLink(config.ManagementVRFDeviceName, &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{
			Name: config.ManagementVRFDeviceName, Index: 150,
		}})

		if d.snmpVRFNeedsIndexReconcile() {
			t.Fatal("snmpVRFNeedsIndexReconcile() = true for foreign non-VRF link (#17686)")
		}
		d.reassertMgmtVRFOnce(context.Background())
		starts, bindErrors := seam.counts()
		if d.snmpAgent != nil || starts != 1 || bindErrors != 0 {
			t.Fatalf("foreign link triggered SNMP start: agent=%v starts=%d bindErrors=%d",
				d.snmpAgent != nil, starts, bindErrors)
		}

		// Replace foreign occupant with a real VRF -> next tick heals cleanly.
		ops.setLink(config.ManagementVRFDeviceName, &netlink.Vrf{LinkAttrs: netlink.LinkAttrs{
			Name: config.ManagementVRFDeviceName, Index: 151,
		}})
		if !d.snmpVRFNeedsIndexReconcile() {
			t.Fatal("snmpVRFNeedsIndexReconcile() = false after real VRF replaced foreign link")
		}
		d.reassertMgmtVRFOnce(context.Background())
		if d.snmpAgent == nil || d.snmpVRFIndex != 151 {
			t.Fatalf("SNMP did not recover after real VRF returned: agent=%v idx=%d",
				d.snmpAgent != nil, d.snmpVRFIndex)
		}
	})

	t.Run("boot-not-ready gate blocks reassert start", func(t *testing.T) {
		d, _, seam := newSNMPOrderingDaemon19337(t, nil)
		cfg := commitSets19337(t, d,
			"set snmp community public authorization read-only\n"+
				"set interfaces fxp0 unit 0 family inet address 192.0.2.2/24\n")
		if err := d.applyConfigLocked(context.Background(), cfg); err != nil {
			t.Fatalf("applyConfigLocked(initial): %v", err)
		}
		d.teardownSNMP()
		d.snmpReconMu.Lock()
		d.snmpBootReady = false
		d.snmpReconMu.Unlock()

		if d.snmpVRFNeedsIndexReconcile() {
			t.Fatal("snmpVRFNeedsIndexReconcile() = true while snmpBootReady is false")
		}
		d.reassertMgmtVRFOnce(context.Background())
		starts, _ := seam.counts()
		if d.snmpAgent != nil || starts != 1 {
			t.Fatalf("reassert started SNMP before boot handoff: agent=%v starts=%d",
				d.snmpAgent != nil, starts)
		}
	})

	t.Run("stopped main-table SNMP is not started by management-VRF reassert", func(t *testing.T) {
		d, ops, seam := newSNMPOrderingDaemon19337(t, nil)
		// Commit SNMP without any management interfaces (main-table SNMP),
		// leaving d.snmpAgent nil while a live *netlink.Vrf vrf-mgmt exists.
		_ = commitSets19337(t, d, "set snmp community public authorization read-only\n")
		ops.setLink(config.ManagementVRFDeviceName, &netlink.Vrf{LinkAttrs: netlink.LinkAttrs{
			Name: config.ManagementVRFDeviceName, Index: 160,
		}})

		if d.snmpVRFNeedsIndexReconcile() {
			t.Fatal("snmpVRFNeedsIndexReconcile() = true for stopped main-table SNMP without management interfaces")
		}
		d.reassertMgmtVRFOnce(context.Background())
		d.restartSNMPForVRFRecreate()
		starts, bindErrors := seam.counts()
		if d.snmpAgent != nil || starts != 0 || bindErrors != 0 {
			t.Fatalf("management-VRF reassert started stopped main-table SNMP: agent=%v starts=%d bindErrors=%d",
				d.snmpAgent != nil, starts, bindErrors)
		}
	})
}

// TestSNMPNilAgentRecoveryBlockedOnShutdownAndCancel19337 proves that neither
// nil-agent recovery nor management-VRF reassert can resurrect a zombie SNMP
// agent after d.daemonCtx cancellation, shutdown fencing (fenceBackgroundApplies),
// or tick-context cancellation — including when shutdown races an in-flight
// reassertMgmtVRFOnce tick after teardownSNMP.
func TestSNMPNilAgentRecoveryBlockedOnShutdownAndCancel19337(t *testing.T) {
	t.Run("cancelled daemonCtx blocks nil-agent recovery", func(t *testing.T) {
		d, ops, seam := newSNMPOrderingDaemon19337(t, nil)
		daemonCtx, cancelDaemon := context.WithCancel(context.Background())
		d.daemonCtx = daemonCtx
		cfg := commitSets19337(t, d,
			"set snmp community public authorization read-only\n"+
				"set interfaces fxp0 unit 0 family inet address 192.0.2.2/24\n")
		ops.setLink(config.ManagementVRFDeviceName, &netlink.Vrf{LinkAttrs: netlink.LinkAttrs{
			Name: config.ManagementVRFDeviceName, Index: 77,
		}})
		d.publishMgmtVRFIfaces(map[string]bool{"fxp0": true})
		cancelDaemon()

		if d.snmpVRFNeedsIndexReconcile() {
			t.Fatal("snmpVRFNeedsIndexReconcile() = true after d.daemonCtx cancellation")
		}
		d.reassertMgmtVRFOnce(context.Background())
		d.restartSNMPForVRFRecreate()
		if d.reconcileSNMP(cfg) {
			t.Fatal("reconcileSNMP started an agent after d.daemonCtx cancellation")
		}
		starts, bindErrors := seam.counts()
		if d.snmpAgent != nil || starts != 0 || bindErrors != 0 {
			t.Fatalf("cancelled daemonCtx resurrected SNMP: agent=%v starts=%d bindErrors=%d",
				d.snmpAgent != nil, starts, bindErrors)
		}
	})

	t.Run("fenceBackgroundApplies blocks nil-agent recovery", func(t *testing.T) {
		d, ops, seam := newSNMPOrderingDaemon19337(t, nil)
		cfg := commitSets19337(t, d,
			"set snmp community public authorization read-only\n"+
				"set interfaces fxp0 unit 0 family inet address 192.0.2.2/24\n")
		ops.setLink(config.ManagementVRFDeviceName, &netlink.Vrf{LinkAttrs: netlink.LinkAttrs{
			Name: config.ManagementVRFDeviceName, Index: 77,
		}})
		d.publishMgmtVRFIfaces(map[string]bool{"fxp0": true})
		d.fenceBackgroundApplies()

		if d.snmpVRFNeedsIndexReconcile() {
			t.Fatal("snmpVRFNeedsIndexReconcile() = true after fenceBackgroundApplies")
		}
		d.reassertMgmtVRFOnce(context.Background())
		d.restartSNMPForVRFRecreate()
		if d.reconcileSNMP(cfg) {
			t.Fatal("reconcileSNMP started an agent after fenceBackgroundApplies")
		}
		starts, bindErrors := seam.counts()
		if d.snmpAgent != nil || starts != 0 || bindErrors != 0 {
			t.Fatalf("shutdown fence resurrected SNMP: agent=%v starts=%d bindErrors=%d",
				d.snmpAgent != nil, starts, bindErrors)
		}
	})

	t.Run("cancelled reassertMgmtVRFOnce ctx blocks recovery", func(t *testing.T) {
		d, ops, seam := newSNMPOrderingDaemon19337(t, nil)
		_ = commitSets19337(t, d,
			"set snmp community public authorization read-only\n"+
				"set interfaces fxp0 unit 0 family inet address 192.0.2.2/24\n")
		ops.setLink(config.ManagementVRFDeviceName, &netlink.Vrf{LinkAttrs: netlink.LinkAttrs{
			Name: config.ManagementVRFDeviceName, Index: 77,
		}})
		d.publishMgmtVRFIfaces(map[string]bool{"fxp0": true})

		// Pre-cancelled context.
		preCtx, preCancel := context.WithCancel(context.Background())
		preCancel()
		d.reassertMgmtVRFOnce(preCtx)
		starts, bindErrors := seam.counts()
		if d.snmpAgent != nil || starts != 0 || bindErrors != 0 {
			t.Fatalf("pre-cancelled reassert tick started SNMP: agent=%v starts=%d bindErrors=%d",
				d.snmpAgent != nil, starts, bindErrors)
		}

		// Mid-tick cancellation after applySem is acquired (with drifted fxp0
		// reaching the route refresh right before restartSNMPForVRFRecreate).
		midCtx, midCancel := context.WithCancel(context.Background())
		prevRoute := mgmtVRFRouteReconcileFn
		mgmtVRFRouteReconcileFn = func(*Daemon) error {
			midCancel()
			return nil
		}
		t.Cleanup(func() { mgmtVRFRouteReconcileFn = prevRoute })

		d.reassertMgmtVRFOnce(midCtx)
		starts, bindErrors = seam.counts()
		if d.snmpAgent != nil || starts != 0 || bindErrors != 0 {
			t.Fatalf("mid-tick cancelled reassert started SNMP: agent=%v starts=%d bindErrors=%d",
				d.snmpAgent != nil, starts, bindErrors)
		}
	})

	t.Run("mid-tick shutdown fence after teardownSNMP does not resurrect zombie agent", func(t *testing.T) {
		d, ops, seam := newSNMPOrderingDaemon19337(t, nil)
		_ = commitSets19337(t, d,
			"set snmp community public authorization read-only\n"+
				"set interfaces fxp0 unit 0 family inet address 192.0.2.2/24\n")
		ops.setLink(config.ManagementVRFDeviceName, &netlink.Vrf{LinkAttrs: netlink.LinkAttrs{
			Name: config.ManagementVRFDeviceName, Index: 77,
		}})
		d.publishMgmtVRFIfaces(map[string]bool{"fxp0": true})

		// Simulate daemon shutdown Tier 0 (fenceBackgroundApplies) + Tier 3
		// (teardownSNMP) completing while an unjoined reassertMgmtVRFOnce tick
		// is still executing before its restartSNMPForVRFRecreate call.
		prevRoute := mgmtVRFRouteReconcileFn
		mgmtVRFRouteReconcileFn = func(dm *Daemon) error {
			dm.fenceBackgroundApplies()
			dm.teardownSNMP()
			return nil
		}
		t.Cleanup(func() { mgmtVRFRouteReconcileFn = prevRoute })

		d.reassertMgmtVRFOnce(context.Background())
		starts, bindErrors := seam.counts()
		if d.snmpAgent != nil || starts != 0 || bindErrors != 0 {
			t.Fatalf("mid-tick shutdown resurrected zombie SNMP agent: agent=%v starts=%d bindErrors=%d",
				d.snmpAgent != nil, starts, bindErrors)
		}
	})
}
