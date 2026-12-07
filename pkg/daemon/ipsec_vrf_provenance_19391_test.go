package daemon

import (
	"testing"

	"github.com/vishvananda/netlink"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/logging"
	"github.com/psaab/xpf/pkg/nfqueue"
	"github.com/psaab/xpf/pkg/routing"
)

// #19391: end-to-end daemon tests for VRF-enslaved route-based VPN capture
// provenance and non-leak fail-closed OTHER_DOMAIN refusal.

func TestStageVRFEnforcesMasterProvenanceAndEmitsOtherDomainDeny19391(t *testing.T) {
	ops := &masterApplyingOps16420{bindRecorderOps: &bindRecorderOps{reconcileFakeLinkOps: newReconcileFakeLinkOps()}}
	ops.links["vrf-blue"] = &netlink.Vrf{LinkAttrs: netlink.LinkAttrs{Name: "vrf-blue", Index: 22}}
	ops.links["st1.0"] = &netlink.Xfrmi{LinkAttrs: netlink.LinkAttrs{Name: "st1.0", Index: 31, MasterIndex: 0}}

	cfg := vrfCaptureCfg16420()
	// Co-configure an unenslaved main-table VPN to prove tunnelRowsSnapshot
	// omits only the VRF tunnel while retaining the main-table tunnel.
	cfg.Security.IPsec.VPNs["vpn-main"] = &config.IPsecVPN{Name: "vpn-main", BindInterface: "st1.0"}
	cfg.Security.Zones["vpn"].Interfaces = append(cfg.Security.Zones["vpn"].Interfaces, "st1.0")

	d := &Daemon{routing: routing.NewManagerWithLinkOpsForTest(ops), eventBuf: logging.NewEventBuffer(16)}
	stubCaptureLinks16420(t, ops)
	var capturedCfg IpsecCapturePipelineConfig
	prevNew := ipsecCaptureNewPipeline
	ipsecCaptureNewPipeline = func(cfg IpsecCapturePipelineConfig) (*IpsecCapturePipeline, error) {
		capturedCfg = cfg
		return prevNew(cfg)
	}

	if err := d.applyInterfaceReconcile(cfg); err != nil {
		t.Fatalf("applyInterfaceReconcile: %v", err)
	}
	_, staged, err := d.stageIpsecCapture(cfg)
	if err != nil {
		t.Fatalf("stageIpsecCapture: %v", err)
	}
	if staged == nil || staged.spec.QuarantineAll {
		t.Fatalf("unexpected staged quarantine: %+v", staged)
	}
	defer staged.close()

	// Find the inet/forward queue for VRF-enslaved st0.0 and verify its
	// registered CaptureOrigin carries OwnedIfindex=st0 and MasterIfindex=22.
	var vrfFwdHandle ipsecQueueHandle
	var found bool
	for _, h := range staged.handles {
		if h.Key.STN == "st0.0" && h.Key.Family == ipsecFamilyInet && h.Key.Hook == ipsecHookForward {
			vrfFwdHandle = h
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("missing inet/forward handle for st0.0: %+v", staged.handles)
	}
	origin, ok := staged.registry.Lookup(vrfFwdHandle.Number)
	if !ok {
		t.Fatalf("registry missing queue %d", vrfFwdHandle.Number)
	}
	if origin.OwnedIfindex != uint32(vrfFwdHandle.Key.Ifindex) || origin.MasterIfindex != 22 {
		t.Fatalf("registered origin=%+v, want OwnedIfindex=%d MasterIfindex=22",
			origin, vrfFwdHandle.Key.Ifindex)
	}
	if origin.ExpectedIndevIfindex() != 22 || !origin.IsVRFEnslaved() {
		t.Fatalf("origin ExpectedIndevIfindex=%d IsVRFEnslaved=%v, want 22/true",
			origin.ExpectedIndevIfindex(), origin.IsVRFEnslaved())
	}

	// Verify pmechZoneSnapshot.ValidateOrigin binds MasterIfindex as well.
	if reason := staged.zoneSnapshot.ValidateOrigin(origin); reason != nfqueue.ZoneReasonZoned {
		t.Fatalf("ValidateOrigin(matching VRF origin)=%v, want ZoneReasonZoned", reason)
	}
	wrongMaster := origin
	wrongMaster.MasterIfindex = 99
	if reason := staged.zoneSnapshot.ValidateOrigin(wrongMaster); reason != nfqueue.ZoneReasonStaleGeneration {
		t.Fatalf("ValidateOrigin(wrong MasterIfindex)=%v, want ZoneReasonStaleGeneration", reason)
	}

	// Verify VRF is propagated onto IpsecCaptureQueue.
	var queueFound bool
	for _, q := range staged.queues {
		if q.QueueNumber == vrfFwdHandle.Number {
			queueFound = true
			if q.VRF != 22 {
				t.Fatalf("staged queue VRF=%d, want 22", q.VRF)
			}
		}
	}
	if !queueFound {
		t.Fatalf("staged queues missing %d", vrfFwdHandle.Number)
	}

	// Defense-in-depth: tunnelRowsSnapshot must omit VRF-enslaved st0.0 so
	// Rust's main-table IpsecTunnelRows never admits it, while preserving st1.0.
	rows := staged.tunnelRowsSnapshot()
	if len(rows) != 1 || rows[0].STN != "st1.0" {
		t.Fatalf("tunnelRowsSnapshot=%+v, want only main-table st1.0 (VRF st0.0 omitted)", rows)
	}

	// Verify the production DenyEvents sink delivers D11 OTHER_DOMAIN into d.eventBuf.
	if capturedCfg.Pipeline.DenyEvents == nil {
		t.Fatal("staged pipeline missing DenyEvents sink")
	}
	if !capturedCfg.Pipeline.DenyEvents.EmitIpsecInnerDeny(nfqueue.IpsecInnerDeny{
		Reason:     nfqueue.ReasonOtherDomain,
		Origin:     origin,
		OriginSet:  true,
		QueueID:    vrfFwdHandle.Number,
		Tunnel:     origin.STN,
		Generation: vrfFwdHandle.Key.Generation,
	}) {
		t.Fatal("production DenyEvents sink refused ReasonOtherDomain")
	}
	events := d.eventBuf.Latest(8)
	if len(events) != 1 {
		t.Fatalf("eventBuf len=%d, want 1 (%+v)", len(events), events)
	}
	ev := events[0]
	if ev.Type != "POLICY_DENY" || ev.Action != "deny" ||
		ev.Reason != "D11 OTHER_DOMAIN" || ev.IngressIface != "st0.0" {
		t.Fatalf("event=%+v, want POLICY_DENY deny 'D11 OTHER_DOMAIN' on st0.0", ev)
	}
}

func TestQueuePlanQuarantinesWhenConfiguredVRFDeviceMissing19391(t *testing.T) {
	origLink, origFence := ipsecCaptureLinkByName, ipsecFenceLinkByIndex
	t.Cleanup(func() { ipsecCaptureLinkByName, ipsecFenceLinkByIndex = origLink, origFence })
	ipsecCaptureLinkByName = func(name string) (netlink.Link, error) {
		if name == "st0.0" {
			return &netlink.Xfrmi{LinkAttrs: netlink.LinkAttrs{Name: "st0.0", Index: 11, MasterIndex: 0}}, nil
		}
		return nil, netlink.LinkNotFoundError{}
	}
	ipsecFenceLinkByIndex = func(index int) (netlink.Link, error) {
		return nil, netlink.LinkNotFoundError{}
	}

	plan, err := buildIpsecCaptureQueuePlan(vrfCaptureCfg16420(), 5)
	if err != nil {
		t.Fatalf("buildIpsecCaptureQueuePlan: %v", err)
	}
	if !plan.Quarantine.QuarantineAll || len(plan.Keys) != 0 {
		t.Fatalf("missing configured VRF device must quarantine (never stage MasterIfindex=0): keys=%d quarantine=%+v",
			len(plan.Keys), plan.Quarantine)
	}
}

func TestCensusAndSameKeysDetectVRFMasterIfindexChange19391(t *testing.T) {
	// Simulate vrf-blue deleted and recreated with the same name but new ifindex 33.
	vrfRecreated := &netlink.Vrf{LinkAttrs: netlink.LinkAttrs{Name: "vrf-blue", Index: 33}}
	xfrmi := &netlink.Xfrmi{LinkAttrs: netlink.LinkAttrs{Name: "st0.0", Index: 11, MasterIndex: 33}}
	outlet := &netlink.Tuntap{LinkAttrs: netlink.LinkAttrs{Name: "xpf-usp1", Index: 44}}
	stubTopology15067(t, []netlink.Link{xfrmi, vrfRecreated, outlet}, map[int]netlink.Link{33: vrfRecreated})

	installed := &ipsecCaptureRuntime{handles: vrfHandles14974()} // Master="vrf-blue", MasterIfindex=22
	d := &Daemon{ipsecS4: newIpsecSupervisor(), ipsecCapture: installed}
	d.ipsecTopologySubscribed.Store(true)
	d.pollIpsecTopology()
	snap := d.ipsecS4.watch.Load()
	if snap == nil || snap.Ready != ipsecReadyUnsafe {
		t.Fatalf("recreated VRF (same name, ifindex 22->33) ready=%v, want UNSAFE", snapshotReady(snap))
	}

	// sameKeys must treat a changed MasterIfindex as a new generation.
	nextKeys := make([]ipsecQueueKey, len(installed.handles))
	for i, h := range installed.handles {
		nextKeys[i] = h.Key
		nextKeys[i].MasterIfindex = 33
	}
	if installed.sameKeys(nextKeys) {
		t.Fatal("sameKeys returned true after MasterIfindex changed 22->33")
	}
}

func TestRegisterOriginsRejectsInconsistentMasterProvenance19391(t *testing.T) {
	for _, tc := range []struct {
		name          string
		master        string
		masterIfindex int
	}{
		{"master-without-ifindex", "vrf-blue", 0},
		{"ifindex-without-master", "", 22},
		{"negative-ifindex-without-master", "", -1},
		{"negative-ifindex-with-master", "vrf-blue", -1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			handles := vrfHandles14974()
			handles[0].Key.Master = tc.master
			handles[0].Key.MasterIfindex = tc.masterIfindex
			reg := new(nfqueue.OriginRegistry)
			if err := ipsecCaptureRegisterOrigins(reg, handles); err == nil {
				t.Fatalf("ipsecCaptureRegisterOrigins accepted %s, want error", tc.name)
			}
		})
	}
}

func TestQueuePlanQuarantinesNonVRFAndEmptyTypeMasters19391(t *testing.T) {
	// Live-enslaved non-VRF master (bridge) and pre-enslavement non-VRF /
	// empty-type links must both fail closed to quarantine.
	for _, tc := range []struct {
		name      string
		cfg       *config.Config
		stLink    netlink.Link
		masterByN netlink.Link
		masterByI netlink.Link
	}{
		{
			name: "live-bridge-master",
			cfg: &config.Config{
				Security: config.SecurityConfig{
					IPsec: config.IPsecConfig{
						VPNs: map[string]*config.IPsecVPN{"vpn-a": {BindInterface: "st0.0"}},
					},
				},
			},
			stLink:    &netlink.Xfrmi{LinkAttrs: netlink.LinkAttrs{Name: "st0.0", Index: 11, MasterIndex: 22}},
			masterByI: &netlink.Bridge{LinkAttrs: netlink.LinkAttrs{Name: "br0", Index: 22}},
		},
		{
			name: "live-empty-type-master",
			cfg: &config.Config{
				Security: config.SecurityConfig{
					IPsec: config.IPsecConfig{
						VPNs: map[string]*config.IPsecVPN{"vpn-a": {BindInterface: "st0.0"}},
					},
				},
			},
			stLink:    &netlink.Xfrmi{LinkAttrs: netlink.LinkAttrs{Name: "st0.0", Index: 11, MasterIndex: 22}},
			masterByI: &netlink.GenericLink{LinkAttrs: netlink.LinkAttrs{Name: "vrf-blue", Index: 22}},
		},
		{
			name:      "pre-enslaved-non-vrf-device",
			cfg:       vrfCaptureCfg16420(),
			stLink:    &netlink.Xfrmi{LinkAttrs: netlink.LinkAttrs{Name: "st0.0", Index: 11, MasterIndex: 0}},
			masterByN: &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "vrf-blue", Index: 22}},
		},
		{
			name:      "pre-enslaved-empty-type-device",
			cfg:       vrfCaptureCfg16420(),
			stLink:    &netlink.Xfrmi{LinkAttrs: netlink.LinkAttrs{Name: "st0.0", Index: 11, MasterIndex: 0}},
			masterByN: &netlink.GenericLink{LinkAttrs: netlink.LinkAttrs{Name: "vrf-blue", Index: 22}},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			origLink, origFence := ipsecCaptureLinkByName, ipsecFenceLinkByIndex
			t.Cleanup(func() { ipsecCaptureLinkByName, ipsecFenceLinkByIndex = origLink, origFence })
			ipsecCaptureLinkByName = func(name string) (netlink.Link, error) {
				if name == "st0.0" {
					return tc.stLink, nil
				}
				if tc.masterByN != nil && name == tc.masterByN.Attrs().Name {
					return tc.masterByN, nil
				}
				return nil, netlink.LinkNotFoundError{}
			}
			ipsecFenceLinkByIndex = func(index int) (netlink.Link, error) {
				if tc.masterByI != nil && index == tc.masterByI.Attrs().Index {
					return tc.masterByI, nil
				}
				return nil, netlink.LinkNotFoundError{}
			}
			plan, err := buildIpsecCaptureQueuePlan(tc.cfg, 5)
			if err != nil {
				t.Fatalf("buildIpsecCaptureQueuePlan: %v", err)
			}
			if !plan.Quarantine.QuarantineAll || len(plan.Keys) != 0 {
				t.Fatalf("%s must quarantine with no keys: keys=%d quarantine=%+v",
					tc.name, len(plan.Keys), plan.Quarantine)
			}
		})
	}
}

func TestCensusMarksDetachedXfrmiUnsafeAgainstInstalledVRFDivert19391(t *testing.T) {
	// Live st0.0 is unenslaved (MasterIndex=0) while installed divert expects
	// Master="vrf-blue", MasterIfindex=22 (e.g. VRF deleted or nomaster detach).
	// Census must classify UNSAFE so permit cannot OPEN and retire the fence.
	xfrmiDetached := &netlink.Xfrmi{LinkAttrs: netlink.LinkAttrs{Name: "st0.0", Index: 11, MasterIndex: 0}}
	outlet := &netlink.Tuntap{LinkAttrs: netlink.LinkAttrs{Name: "xpf-usp1", Index: 44}}
	stubTopology15067(t, []netlink.Link{xfrmiDetached, outlet}, nil)

	installed := &ipsecCaptureRuntime{handles: vrfHandles14974()} // Master="vrf-blue", MasterIfindex=22
	d := &Daemon{ipsecS4: newIpsecSupervisor(), ipsecCapture: installed}
	d.ipsecTopologySubscribed.Store(true)
	d.pollIpsecTopology()
	snap := d.ipsecS4.watch.Load()
	if snap == nil || snap.Ready != ipsecReadyUnsafe {
		t.Fatalf("detached xfrmi against installed VRF divert ready=%v, want UNSAFE", snapshotReady(snap))
	}

	// Control: unenslaved installed divert + unenslaved live xfrmi stays SAFE.
	plain := vrfHandles14974()
	for i := range plain {
		plain[i].Key.Master = ""
		plain[i].Key.MasterIfindex = 0
	}
	d2 := &Daemon{ipsecS4: newIpsecSupervisor(), ipsecCapture: &ipsecCaptureRuntime{handles: plain}}
	d2.ipsecTopologySubscribed.Store(true)
	d2.pollIpsecTopology()
	snap2 := d2.ipsecS4.watch.Load()
	if snap2 == nil || snap2.Ready != ipsecReadySafe {
		t.Fatalf("unenslaved control ready=%v, want SAFE", snapshotReady(snap2))
	}
}
