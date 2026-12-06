package daemon

import (
	"context"
	"errors"
	"fmt"
	"net"
	"path/filepath"
	"sync"
	"testing"

	"github.com/vishvananda/netlink"
	"golang.org/x/sync/semaphore"

	"github.com/psaab/xpf/pkg/api"
	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/routing"
	"github.com/psaab/xpf/pkg/sysservices"
)

// #19561: web-management sibling of #16626/#844.
// After vrf-mgmt (or a tenant vrf-<inst>) is deleted and re-created under the
// same name (new kernel ifindex), SO_BINDTODEVICE-scoped web-management legs
// stayed pinned to the dead ifindex, falsely reported Listening, and were
// never rebound by reassert ticks or unchanged commits.

type webMgmtVRFFixture19561 struct {
	d   *Daemon
	m   *managementReconciler
	ops *mgmtVRFBindRecorder11448

	mu        sync.Mutex
	liveIndex map[string]int
	linkErr   map[string]error
	binds     map[string][]*fakeLn
}

func newWebMgmtVRFFixture19561(t *testing.T, setLines string, initialVRFs map[string]int, ifaceAddrs map[string][]net.Addr, mgmtSet map[string]bool) *webMgmtVRFFixture19561 {
	t.Helper()
	f := &webMgmtVRFFixture19561{
		ops:       &mgmtVRFBindRecorder11448{reconcileFakeLinkOps: newReconcileFakeLinkOps()},
		liveIndex: make(map[string]int, len(initialVRFs)),
		linkErr:   make(map[string]error),
		binds:     make(map[string][]*fakeLn),
	}
	for dev, idx := range initialVRFs {
		f.liveIndex[dev] = idx
		f.ops.links[dev] = &netlink.Vrf{LinkAttrs: netlink.LinkAttrs{Name: dev, Index: idx}}
	}
	f.ops.links["fxp0"] = &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "fxp0", Index: 10, MasterIndex: initialVRFs[config.ManagementVRFDeviceName]}}
	f.ops.links["ge-0-0-5"] = &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "ge-0-0-5", Index: 11, MasterIndex: initialVRFs["vrf-blue"]}}
	f.ops.links["ge-0-0-0"] = &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "ge-0-0-0", Index: 12, MasterIndex: 0}}

	prevAddrs := interfaceAddrsByName
	t.Cleanup(func() { interfaceAddrsByName = prevAddrs })
	interfaceAddrsByName = func(kernelName string) ([]net.Addr, error) {
		if addrs, ok := ifaceAddrs[kernelName]; ok {
			return addrs, nil
		}
		return nil, fmt.Errorf("no such kernel interface: %s", kernelName)
	}

	store := newConfigStore(t, filepath.Join(t.TempDir(), "config.db"))
	mgmtAuthCommit(t, store, setLines)

	listen := func(_, bindAddr string) (net.Listener, error) {
		ln := &fakeLn{addr: bindAddr, closed: make(chan struct{})}
		f.mu.Lock()
		f.binds[bindAddr] = append(f.binds[bindAddr], ln)
		f.mu.Unlock()
		return ln, nil
	}

	f.d = &Daemon{
		applySem: semaphore.NewWeighted(1),
		store:    store,
		opts:     Options{NoDataplane: true, APIAddr: "127.0.0.1:8080"},
		routing:  routing.NewManagerWithLinkOpsForTest(f.ops),
	}
	f.d.linkByNameFn = func(name string) (netlink.Link, error) {
		f.mu.Lock()
		err := f.linkErr[name]
		idx := f.liveIndex[name]
		f.mu.Unlock()
		if err != nil {
			return nil, err
		}
		link, ok := f.ops.links[name]
		if !ok {
			return nil, netlink.LinkNotFoundError{}
		}
		if _, isVRF := link.(*netlink.Vrf); isVRF {
			if idx <= 0 {
				idx = link.Attrs().Index
			}
			return &netlink.Vrf{LinkAttrs: netlink.LinkAttrs{Name: name, Index: idx}}, nil
		}
		return link, nil
	}
	if len(mgmtSet) > 0 {
		f.d.publishMgmtVRFIfaces(mgmtSet)
	}

	f.m = newManagementReconciler(f.d, api.Config{
		Addr:             "127.0.0.1:8080",
		ListenFunc:       listen,
		TLSSelfSignedDir: t.TempDir(),
	})
	f.d.mgmt.Store(f.m)

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() {
		cancel()
		f.m.wait()
	})
	if err := f.m.start(ctx); err != nil {
		t.Fatalf("management start: %v", err)
	}
	return f
}

func (f *webMgmtVRFFixture19561) bindCount(addr string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.binds[addr])
}

func (f *webMgmtVRFFixture19561) latestLn(addr string) *fakeLn {
	f.mu.Lock()
	defer f.mu.Unlock()
	lns := f.binds[addr]
	if len(lns) == 0 {
		return nil
	}
	return lns[len(lns)-1]
}

func (f *webMgmtVRFFixture19561) deleteVRF(dev string) {
	f.mu.Lock()
	delete(f.liveIndex, dev)
	f.mu.Unlock()
	delete(f.ops.links, dev)
}

func (f *webMgmtVRFFixture19561) setVRFIndex(dev string, idx int) {
	f.mu.Lock()
	f.liveIndex[dev] = idx
	f.mu.Unlock()
	if link, ok := f.ops.links[dev]; ok {
		link.Attrs().Index = idx
	}
}

func fxp0WebMgmtSetLines19561() string {
	secret := mgmtAuthTestSecret("secret-19561")
	return "set interfaces fxp0 unit 0 family inet address 192.0.2.5/24\n" +
		"set system services web-management https system-generated-certificate\n" +
		"set system services web-management https interface fxp0.0\n" +
		"set system services web-management api-auth expires 2099-01-01\n" +
		`set system services web-management api-auth user webadmin password "` + secret + `"` + "\n"
}

func tenantWebMgmtSetLines19561() string {
	secret := mgmtAuthTestSecret("secret-19561")
	return "set interfaces ge-0/0/5 unit 0 family inet address 10.20.30.5/24\n" +
		"set routing-instances blue instance-type virtual-router\n" +
		"set routing-instances blue interface ge-0/0/5.0\n" +
		"set system services web-management https system-generated-certificate\n" +
		"set system services web-management https interface ge-0/0/5.0\n" +
		"set system services web-management api-auth expires 2099-01-01\n" +
		`set system services web-management api-auth user webadmin password "` + secret + `"` + "\n"
}

func defaultVRFWebMgmtSetLines19561() string {
	secret := mgmtAuthTestSecret("secret-19561")
	return "set interfaces fxp0 unit 0 family inet address 192.0.2.5/24\n" +
		"set interfaces ge-0/0/0 unit 0 family inet address 10.0.1.10/24\n" +
		"set system services web-management https system-generated-certificate\n" +
		"set system services web-management https interface ge-0/0/0.0\n" +
		"set system services web-management api-auth expires 2099-01-01\n" +
		`set system services web-management api-auth user webadmin password "` + secret + `"` + "\n"
}

// TestMgmtVRFRecreateRebindsWebMgmtInSameTick19561 is the primary #19561
// RED-on-revert acceptance cell (sibling of TestReassertRecreatedMgmtVRFRestartsSNMP16626):
// deleting vrf-mgmt and letting one reassertMgmtVRFOnce tick re-create it at a
// new ifindex (77 -> 99) must rebind the vrf-mgmt-scoped HTTPS web-management
// leg in that same tick (both when fxp0 drifted and in the no-drift early arm),
// retire the dead-ifindex socket, restore Listening status, and not bounce on
// a healthy second tick.
func TestMgmtVRFRecreateRebindsWebMgmtInSameTick19561(t *testing.T) {
	for _, tc := range []struct {
		name      string
		fxp0Drift bool
	}{
		{name: "with_fxp0_drift", fxp0Drift: true},
		{name: "no_drift_early_arm", fxp0Drift: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const httpsAddr = "192.0.2.5:443"
			f := newWebMgmtVRFFixture19561(t,
				fxp0WebMgmtSetLines19561(),
				map[string]int{config.ManagementVRFDeviceName: 77},
				map[string][]net.Addr{"fxp0": {ip4Addr("192.0.2.5")}},
				map[string]bool{"fxp0": true},
			)
			if f.bindCount(httpsAddr) != 1 {
				t.Fatalf("initial HTTPS binds = %d, want 1", f.bindCount(httpsAddr))
			}
			firstLn := f.latestLn(httpsAddr)
			if got := f.d.effectiveListeners().HTTPS.State; got != sysservices.StateListening {
				t.Fatalf("initial HTTPS state = %v, want Listening", got)
			}

			// Simulate out-of-band `ip link del vrf-mgmt`.
			f.deleteVRF(config.ManagementVRFDeviceName)
			if tc.fxp0Drift {
				f.ops.links["fxp0"].Attrs().MasterIndex = 0
			} else {
				f.ops.links["fxp0"].Attrs().MasterIndex = 99
			}
			// Before re-creation: status must be Stale (NOT Listening) and
			// mgmtListenerDown must report true.
			if got := f.d.effectiveListeners().HTTPS.State; got != sysservices.StateStale {
				t.Fatalf("HTTPS state with deleted vrf-mgmt = %v, want Stale (never Listening on dead ifindex)", got)
			}
			if rows := f.d.effectiveListeners().HTTPSs; len(rows) != 1 || rows[0].State != sysservices.StateStale {
				t.Fatalf("plural HTTPS rows with deleted vrf-mgmt = %+v, want [StateStale]", rows)
			}
			if !f.d.mgmtListenerDown() {
				t.Fatal("mgmtListenerDown = false while vrf-mgmt is deleted")
			}

			// Kernel assigns ifindex 99 when reassertMgmtVRFOnce re-creates vrf-mgmt.
			f.setVRFIndex(config.ManagementVRFDeviceName, 99)

			prevRoute := mgmtVRFRouteReconcileFn
			mgmtVRFRouteReconcileFn = func(*Daemon) error { return nil }
			t.Cleanup(func() { mgmtVRFRouteReconcileFn = prevRoute })

			f.d.reassertMgmtVRFOnce(context.Background())

			if _, ok := f.ops.links[config.ManagementVRFDeviceName]; !ok {
				t.Fatal("reassert tick did not re-create vrf-mgmt")
			}
			if f.bindCount(httpsAddr) != 2 {
				t.Fatalf("HTTPS binds after vrf-mgmt recreate tick = %d, want 2 (rebound in same tick)", f.bindCount(httpsAddr))
			}
			waitClosed(t, firstLn)
			if got := f.d.effectiveListeners().HTTPS.State; got != sysservices.StateListening {
				t.Fatalf("HTTPS state after rebind = %v, want Listening", got)
			}
			if f.d.mgmtListenerDown() {
				t.Fatal("mgmtListenerDown = true after successful rebind")
			}

			// Healthy second tick must NOT bounce the listener again.
			f.d.reassertMgmtVRFOnce(context.Background())
			if f.bindCount(httpsAddr) != 2 {
				t.Fatalf("healthy second tick bounced web-management: binds = %d, want 2", f.bindCount(httpsAddr))
			}
		})
	}
}

// TestMgmtVRFReassertHealsWebMgmtWhenAnotherOwnerRecreatedVRF19561 mirrors
// #17686: if vrf-mgmt was already re-created by another owner at ifindex 99
// before the mgmt-VRF tick ran (recreated == false, no member drift), the
// tick must still detect the stale web-management binding and rebind it.
func TestMgmtVRFReassertHealsWebMgmtWhenAnotherOwnerRecreatedVRF19561(t *testing.T) {
	const httpsAddr = "192.0.2.5:443"
	f := newWebMgmtVRFFixture19561(t,
		fxp0WebMgmtSetLines19561(),
		map[string]int{config.ManagementVRFDeviceName: 77},
		map[string][]net.Addr{"fxp0": {ip4Addr("192.0.2.5")}},
		map[string]bool{"fxp0": true},
	)
	firstLn := f.latestLn(httpsAddr)

	// Another owner already re-created vrf-mgmt at index 99 and re-enslaved fxp0.
	f.ops.links[config.ManagementVRFDeviceName] = &netlink.Vrf{LinkAttrs: netlink.LinkAttrs{
		Name: config.ManagementVRFDeviceName, Index: 99,
	}}
	f.setVRFIndex(config.ManagementVRFDeviceName, 99)
	f.ops.links["fxp0"].Attrs().MasterIndex = 99

	prevRoute := mgmtVRFRouteReconcileFn
	mgmtVRFRouteReconcileFn = func(*Daemon) error { return nil }
	t.Cleanup(func() { mgmtVRFRouteReconcileFn = prevRoute })

	f.d.reassertMgmtVRFOnce(context.Background())

	if f.bindCount(httpsAddr) != 2 {
		t.Fatalf("HTTPS binds after external vrf-mgmt recreate = %d, want 2", f.bindCount(httpsAddr))
	}
	waitClosed(t, firstLn)
	if got := f.d.effectiveListeners().HTTPS.State; got != sysservices.StateListening {
		t.Fatalf("HTTPS state after heal = %v, want Listening", got)
	}
}

// TestTenantVRFRecreateRebindsWebMgmtInSameTick19561 pins the tenant VRF half:
// deleting vrf-blue and letting reassertRIMemberVRFOnce re-create it at a new
// ifindex (50 -> 88) must re-enslave ge-0-0-5 AND rebind web-management legs
// scoped to vrf-blue in the same tick.
func TestTenantVRFRecreateRebindsWebMgmtInSameTick19561(t *testing.T) {
	const httpsAddr = "10.20.30.5:443"
	f := newWebMgmtVRFFixture19561(t,
		tenantWebMgmtSetLines19561(),
		map[string]int{"vrf-blue": 50},
		map[string][]net.Addr{"ge-0-0-5": {ip4Addr("10.20.30.5")}},
		nil,
	)
	if f.bindCount(httpsAddr) != 1 {
		t.Fatalf("initial tenant HTTPS binds = %d, want 1", f.bindCount(httpsAddr))
	}
	firstLn := f.latestLn(httpsAddr)

	// Out-of-band deletion of tenant vrf-blue; member falls back to default table.
	f.deleteVRF("vrf-blue")
	f.ops.links["ge-0-0-5"].Attrs().MasterIndex = 0
	if got := f.d.effectiveListeners().HTTPS.State; got != sysservices.StateStale {
		t.Fatalf("tenant HTTPS state while vrf-blue deleted = %v, want Stale", got)
	}

	// Re-creation assigns new ifindex 88.
	f.setVRFIndex("vrf-blue", 88)
	f.d.reassertRIMemberVRFOnce(context.Background())

	if _, ok := f.ops.links["vrf-blue"]; !ok {
		t.Fatal("RI reassert tick did not re-create vrf-blue")
	}
	if f.bindCount(httpsAddr) != 2 {
		t.Fatalf("tenant HTTPS binds after vrf-blue recreate = %d, want 2", f.bindCount(httpsAddr))
	}
	waitClosed(t, firstLn)
	if got := f.d.effectiveListeners().HTTPS.State; got != sysservices.StateListening {
		t.Fatalf("tenant HTTPS state after rebind = %v, want Listening", got)
	}

	// Healthy second tick does not bounce.
	f.d.reassertRIMemberVRFOnce(context.Background())
	if f.bindCount(httpsAddr) != 2 {
		t.Fatalf("healthy second RI tick bounced tenant HTTPS: binds = %d, want 2", f.bindCount(httpsAddr))
	}
}

// TestPeriodicMgmtListenerReassertSelfHealsStaleVRFIfIndex19561 pins the
// independent periodic self-heal owner (mgmt_listener_reassert.go): even if a
// VRF delete+recreate happens with no VRF-reassert tick and no commit,
// mgmtBindStaleLegs + mgmtListenerDown detect the stale ifindex, show system
// services reports Stale, and one reassertMgmtListenersOnce tick rebinds it.
func TestPeriodicMgmtListenerReassertSelfHealsStaleVRFIfIndex19561(t *testing.T) {
	const httpsAddr = "192.0.2.5:443"
	f := newWebMgmtVRFFixture19561(t,
		fxp0WebMgmtSetLines19561(),
		map[string]int{config.ManagementVRFDeviceName: 77},
		map[string][]net.Addr{"fxp0": {ip4Addr("192.0.2.5")}},
		map[string]bool{"fxp0": true},
	)
	firstLn := f.latestLn(httpsAddr)

	// Re-create vrf-mgmt at 99 out of band (no VRF reassert tick, no commit).
	f.setVRFIndex(config.ManagementVRFDeviceName, 99)

	_, httpsStale, ok := f.d.mgmtBindStaleLegs()
	if !ok || !httpsStale {
		t.Fatalf("mgmtBindStaleLegs = (httpsStale=%v, ok=%v), want true/true", httpsStale, ok)
	}
	if !f.d.mgmtListenerDown() {
		t.Fatal("mgmtListenerDown = false on stale VRF ifindex")
	}
	if got := f.d.effectiveListeners().HTTPS.State; got != sysservices.StateStale {
		t.Fatalf("effectiveListeners().HTTPS.State = %v, want Stale", got)
	}

	f.d.reassertMgmtListenersOnce(context.Background())

	if f.bindCount(httpsAddr) != 2 {
		t.Fatalf("HTTPS binds after periodic mgmt reassert = %d, want 2", f.bindCount(httpsAddr))
	}
	waitClosed(t, firstLn)
	if f.d.mgmtListenerDown() {
		t.Fatal("mgmtListenerDown = true after periodic self-heal")
	}
	if got := f.d.effectiveListeners().HTTPS.State; got != sysservices.StateListening {
		t.Fatalf("effectiveListeners().HTTPS.State after heal = %v, want Listening", got)
	}
}

// TestUnchangedCommitRebindsStaleVRFWebMgmtAndControls19561 pins:
//  1. An unchanged config commit (d.reconcileWebManagement(cfg)) rebinds a
//     stale-ifindex web-management leg while leaving an unchanged-ifindex leg
//     untouched.
//  2. Transient lookup errors and foreign non-VRF same-name links never bounce
//     a healthy listener.
func TestUnchangedCommitRebindsStaleVRFWebMgmtAndControls19561(t *testing.T) {
	const httpsAddr = "192.0.2.5:443"
	f := newWebMgmtVRFFixture19561(t,
		fxp0WebMgmtSetLines19561(),
		map[string]int{config.ManagementVRFDeviceName: 77},
		map[string][]net.Addr{"fxp0": {ip4Addr("192.0.2.5")}},
		map[string]bool{"fxp0": true},
	)
	cfg := f.d.store.ActiveConfig()

	// Control 1: unchanged ifindex -> idempotent no-op.
	if err := f.d.reconcileWebManagement(cfg); err != nil {
		t.Fatalf("unchanged reconcile: %v", err)
	}
	if f.bindCount(httpsAddr) != 1 {
		t.Fatalf("unchanged reconcile bounced HTTPS: binds = %d, want 1", f.bindCount(httpsAddr))
	}

	// Control 2: transient lookup error -> must not bounce or report stale.
	f.mu.Lock()
	f.linkErr[config.ManagementVRFDeviceName] = errors.New("transient netlink dump interrupted")
	f.mu.Unlock()
	if f.d.mgmtListenerDown() {
		t.Fatal("transient lookup error triggered mgmtListenerDown")
	}
	if err := f.d.reconcileWebManagement(cfg); err != nil {
		t.Fatalf("reconcile during transient error: %v", err)
	}
	if f.bindCount(httpsAddr) != 1 {
		t.Fatalf("transient lookup error bounced HTTPS: binds = %d, want 1", f.bindCount(httpsAddr))
	}
	f.mu.Lock()
	delete(f.linkErr, config.ManagementVRFDeviceName)
	f.mu.Unlock()

	// Control 3: foreign non-VRF link occupying vrf-mgmt must not bounce a
	// running listener onto the foreign link (#17686 discipline).
	f.ops.links[config.ManagementVRFDeviceName] = &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{
		Name: config.ManagementVRFDeviceName, Index: 99,
	}}
	if err := f.d.reconcileWebManagement(cfg); err != nil {
		t.Fatalf("reconcile with foreign non-VRF link: %v", err)
	}
	if f.bindCount(httpsAddr) != 1 {
		t.Fatalf("foreign non-VRF occupant bounced HTTPS: binds = %d, want 1", f.bindCount(httpsAddr))
	}

	// Real VRF re-created at ifindex 99 -> unchanged config commit MUST rebind.
	firstLn := f.latestLn(httpsAddr)
	f.ops.links[config.ManagementVRFDeviceName] = &netlink.Vrf{LinkAttrs: netlink.LinkAttrs{
		Name: config.ManagementVRFDeviceName, Index: 99,
	}}
	f.setVRFIndex(config.ManagementVRFDeviceName, 99)
	if err := f.d.reconcileWebManagement(cfg); err != nil {
		t.Fatalf("reconcile after VRF recreate: %v", err)
	}
	if f.bindCount(httpsAddr) != 2 {
		t.Fatalf("unchanged commit after VRF recreate binds = %d, want 2", f.bindCount(httpsAddr))
	}
	waitClosed(t, firstLn)
}

// TestMgmtVRFRecreateLeavesUnscopedWebMgmtUntouched19561 is the scope control:
// when web-management is bound to a default-VRF interface (ge-0/0/0, unscoped),
// deleting and re-creating vrf-mgmt must never mark it stale or bounce it.
func TestMgmtVRFRecreateLeavesUnscopedWebMgmtUntouched19561(t *testing.T) {
	const httpsAddr = "10.0.1.10:443"
	f := newWebMgmtVRFFixture19561(t,
		defaultVRFWebMgmtSetLines19561(),
		map[string]int{config.ManagementVRFDeviceName: 77},
		map[string][]net.Addr{
			"fxp0":     {ip4Addr("192.0.2.5")},
			"ge-0-0-0": {ip4Addr("10.0.1.10")},
		},
		map[string]bool{"fxp0": true},
	)
	if f.bindCount(httpsAddr) != 1 {
		t.Fatalf("initial unscoped HTTPS binds = %d, want 1", f.bindCount(httpsAddr))
	}

	f.deleteVRF(config.ManagementVRFDeviceName)
	f.setVRFIndex(config.ManagementVRFDeviceName, 99)
	f.ops.links["fxp0"].Attrs().MasterIndex = 99

	prevRoute := mgmtVRFRouteReconcileFn
	mgmtVRFRouteReconcileFn = func(*Daemon) error { return nil }
	t.Cleanup(func() { mgmtVRFRouteReconcileFn = prevRoute })

	if f.d.mgmtListenerDown() {
		t.Fatal("unscoped web-management leg reported down on vrf-mgmt delete")
	}
	f.d.reassertMgmtVRFOnce(context.Background())

	if f.bindCount(httpsAddr) != 1 {
		t.Fatalf("unscoped web-management leg bounced on vrf-mgmt recreate: binds = %d, want 1", f.bindCount(httpsAddr))
	}
	if got := f.d.effectiveListeners().HTTPS.State; got != sysservices.StateListening {
		t.Fatalf("unscoped HTTPS state = %v, want Listening", got)
	}
}

// TestTenantVRFReassertHealsExternalRecreateAndSkipsFailedRecreate19561 pins
// the remaining tenant-VRF reassert contracts (#19561):
//  1. When another owner already re-created vrf-blue at a new ifindex and
//     re-enslaved ge-0-0-5 (so riMembersOutsideTheirVRF is empty), one
//     reassertRIMemberVRFOnce tick still heals the stale web-management leg.
//  2. webMgmtStaleTenantVRFDevices excludes vrf-mgmt (owned by mgmtVRFReassert).
//  3. When ensureVRFDeviceForReassert fails for a deleted tenant VRF,
//     rebindRIMembersOutsideTheirVRF filters it out via failedVRFs and does
//     not trigger a doomed ENODEV web-management rebind in that same tick.
func TestTenantVRFReassertHealsExternalRecreateAndSkipsFailedRecreate19561(t *testing.T) {
	t.Run("external_recreate_no_member_drift", func(t *testing.T) {
		const httpsAddr = "10.20.30.5:443"
		f := newWebMgmtVRFFixture19561(t,
			tenantWebMgmtSetLines19561(),
			map[string]int{"vrf-blue": 50},
			map[string][]net.Addr{"ge-0-0-5": {ip4Addr("10.20.30.5")}},
			nil,
		)
		firstLn := f.latestLn(httpsAddr)

		// Another owner already re-created vrf-blue at 88 and re-enslaved ge-0-0-5.
		f.ops.links["vrf-blue"] = &netlink.Vrf{LinkAttrs: netlink.LinkAttrs{Name: "vrf-blue", Index: 88}}
		f.setVRFIndex("vrf-blue", 88)
		f.ops.links["ge-0-0-5"].Attrs().MasterIndex = 88

		if drift := f.d.riMembersOutsideTheirVRF(f.d.store.ActiveConfig()); len(drift) != 0 {
			t.Fatalf("premise broken: expected empty member drift, got %+v", drift)
		}
		if devs := f.d.webMgmtStaleTenantVRFDevices(); len(devs) != 1 || devs[0] != "vrf-blue" {
			t.Fatalf("webMgmtStaleTenantVRFDevices = %v, want [vrf-blue]", devs)
		}

		f.d.reassertRIMemberVRFOnce(context.Background())

		if f.bindCount(httpsAddr) != 2 {
			t.Fatalf("tenant HTTPS binds after external recreate tick = %d, want 2", f.bindCount(httpsAddr))
		}
		waitClosed(t, firstLn)
		if got := f.d.effectiveListeners().HTTPS.State; got != sysservices.StateListening {
			t.Fatalf("tenant HTTPS state after external-recreate heal = %v, want Listening", got)
		}
	})

	t.Run("excludes_vrf_mgmt", func(t *testing.T) {
		f := newWebMgmtVRFFixture19561(t,
			fxp0WebMgmtSetLines19561(),
			map[string]int{config.ManagementVRFDeviceName: 77},
			map[string][]net.Addr{"fxp0": {ip4Addr("192.0.2.5")}},
			map[string]bool{"fxp0": true},
		)
		f.setVRFIndex(config.ManagementVRFDeviceName, 99)
		if devs := f.d.webMgmtStaleTenantVRFDevices(); len(devs) != 0 {
			t.Fatalf("webMgmtStaleTenantVRFDevices must exclude vrf-mgmt, got %v", devs)
		}
	})

	t.Run("failed_recreate_skips_rebind", func(t *testing.T) {
		const httpsAddr = "10.20.30.5:443"
		f := newWebMgmtVRFFixture19561(t,
			tenantWebMgmtSetLines19561(),
			map[string]int{"vrf-blue": 50},
			map[string][]net.Addr{"ge-0-0-5": {ip4Addr("10.20.30.5")}},
			nil,
		)
		// Delete vrf-blue and fail LinkAdd so ensureVRFDeviceForReassert returns false.
		f.deleteVRF("vrf-blue")
		f.ops.links["ge-0-0-5"].Attrs().MasterIndex = 0
		f.ops.addFail["vrf-blue"] = errors.New("injected CreateVRF failure")

		f.d.reassertRIMemberVRFOnce(context.Background())

		if f.bindCount(httpsAddr) != 1 {
			t.Fatalf("failed tenant VRF recreate still attempted web-management rebind: binds = %d, want 1",
				f.bindCount(httpsAddr))
		}
		if got := f.d.effectiveListeners().HTTPS.State; got != sysservices.StateStale {
			t.Fatalf("HTTPS state after failed VRF recreate = %v, want Stale", got)
		}
	})
}
