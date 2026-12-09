package userspace

import (
	"encoding/hex"
	"errors"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/dataplane"
)

// TestCompileClearZonesEndToEnd19349 drives the REAL Manager.Compile from a
// zoned config (2 zones, 1 permit policy, interfaces) to a strict-valid
// zone-less config (0 zones, 0 policies, interfaces kept) — the exact shape of
// `delete security zones` or a `commit confirmed` rollback to a zone-less
// target. The sent snapshot must carry ClearZones=true and ClearPolicies=true
// (with ClearInterfaces=false), and a subsequent partial clone must strip all
// clear markers and fullBuild provenance.
func TestCompileClearZonesEndToEnd19349(t *testing.T) {
	oldLinkSnapshot := buildLinkSnapshot
	t.Cleanup(func() { buildLinkSnapshot = oldLinkSnapshot })
	buildLinkSnapshot = func(name string) (int, int, string, []InterfaceAddressSnapshot) {
		switch name {
		case "ge-0-0-0":
			return 10, 1500, "02:00:00:00:00:10", nil
		case "ge-0-0-1":
			return 11, 1500, "02:00:00:00:00:11", nil
		default:
			return 0, 0, "", nil
		}
	}

	dir := t.TempDir()
	controlSock, reqCh := overlayControlServer(t, dir)
	cfg := overlayTestConfig()
	cfg.Interfaces.Interfaces = map[string]*config.InterfaceConfig{
		"ge-0/0/0": {
			Name:  "ge-0/0/0",
			Units: map[int]*config.InterfaceUnit{0: {Number: 0, Addresses: []string{"192.0.2.1/24"}}},
		},
		"ge-0/0/1": {
			Name:  "ge-0/0/1",
			Units: map[int]*config.InterfaceUnit{0: {Number: 0, Addresses: []string{"10.0.0.1/24"}}},
		},
	}
	seedPoliciesForOverlayFixture(cfg, 1)
	cfg.System.UserspaceDataplane = &config.UserspaceConfig{ControlSocket: controlSock}
	ucfg := deriveUserspaceConfig(cfg)

	m := New()
	proc, err := os.FindProcess(os.Getpid())
	if err != nil {
		t.Fatalf("FindProcess: %v", err)
	}
	m.proc = &exec.Cmd{Process: proc}
	m.cfg = ucfg
	m.syncCancel = func() {}
	m.syncClassifierMapsHook = func(*ConfigSnapshot) error { return nil }
	m.helperStatusCtrlMapHook = &fakeCtrlMap{}
	m.helperStatusBindingsMapHook = &fakeBindingsMap{}
	m.clearHelperHAStateHook = func() error { return nil }
	m.lastStatus = ProcessStatus{ConfigSnapshotProtocolVersion: ProtocolVersion}
	m.helperStatusObserved = true
	m.xskLivenessProven = true

	seed := mustBuildSnapshotWithSchedulerState(t, cfg, ucfg, 7, 0, nil, nil, nil)
	if len(seed.Zones) == 0 || len(seed.Policies) == 0 || len(seed.Interfaces) == 0 {
		t.Fatalf("premise broken: seed must have non-empty zones (%d), policies (%d), interfaces (%d)",
			len(seed.Zones), len(seed.Policies), len(seed.Interfaces))
	}
	m.lastSnapshot = seed
	m.generation = 7
	m.publishedSnapshot = 7
	m.publishedPlanKey = snapshotBindingPlanKey(seed)
	if h, ok := snapshotContentHash(seed); ok {
		m.lastSnapshotHash = h
	}
	m.compileUserspaceShimHook = func(_ *config.Config, preflight func(*dataplane.CompileResult) error) (*dataplane.CompileResult, error) {
		result := &dataplane.CompileResult{}
		if err := preflight(result); err != nil {
			return nil, err
		}
		return result, nil
	}
	m.expectedPolicyCount = len(seed.Policies)

	// Zone-less commit / rollback target: interfaces remain, zones and policies emptied.
	zoneless := overlayTestConfig()
	zoneless.Interfaces.Interfaces = cfg.Interfaces.Interfaces
	zoneless.Security.Zones = nil
	zoneless.Security.Policies = nil
	zoneless.Security.GlobalPolicies = nil
	zoneless.System.UserspaceDataplane = cfg.System.UserspaceDataplane
	if _, err := m.Compile(zoneless); err != nil {
		t.Fatalf("zone-less commit via Compile must succeed end-to-end: %v", err)
	}

	deadline := time.After(5 * time.Second)
	for {
		select {
		case req := <-reqCh:
			if req.Type != "apply_snapshot" || req.Snapshot == nil {
				continue
			}
			s := req.Snapshot
			if len(s.Zones) != 0 || s.Summary.ZoneCount != 0 {
				t.Fatalf("zone-less snapshot carries %d zones (summary %d), want 0", len(s.Zones), s.Summary.ZoneCount)
			}
			if len(s.Policies) != 0 || s.Summary.PolicyCount != 0 {
				t.Fatalf("zone-less snapshot carries %d policies (summary %d), want 0", len(s.Policies), s.Summary.PolicyCount)
			}
			if len(s.Interfaces) == 0 || s.Summary.InterfaceCount != len(s.Interfaces) {
				t.Fatalf("zone-less snapshot interfaces = %d (summary %d), want non-empty matching count", len(s.Interfaces), s.Summary.InterfaceCount)
			}
			if !s.ClearZones {
				t.Fatal("zone-less full-build snapshot reached the helper WITHOUT ClearZones=true")
			}
			if !s.ClearPolicies {
				t.Fatal("zone-less full-build snapshot reached the helper WITHOUT ClearPolicies=true")
			}
			if s.ClearInterfaces {
				t.Fatal("zone-less snapshot with non-empty interfaces must NOT set ClearInterfaces=true")
			}
			// Committed m.lastSnapshot must have its wire Clear* markers spent,
			// and a subsequent partial clone must strip all markers, provenance,
			// and fullBuild.
			m.mu.Lock()
			if m.lastSnapshot.ClearZones || m.lastSnapshot.ClearPolicies || m.lastSnapshot.ClearInterfaces {
				m.mu.Unlock()
				t.Fatalf("committed m.lastSnapshot retained unspent clear markers: ClearZones=%v ClearPolicies=%v ClearInterfaces=%v",
					m.lastSnapshot.ClearZones, m.lastSnapshot.ClearPolicies, m.lastSnapshot.ClearInterfaces)
			}
			clone, ok := m.cloneRetainedSnapshotLocked()
			m.mu.Unlock()
			if !ok {
				t.Fatal("cloneRetainedSnapshotLocked returned ok=false after Compile")
			}
			if clone.ClearZones || clone.ClearPolicies || clone.ClearInterfaces ||
				clone.clearZonesAuthorized || clone.clearPoliciesAuthorized || clone.clearInterfacesAuthorized ||
				clone.fullBuild {
				t.Fatalf("partial clone retained single-use markers/provenance: ClearZones=%v ClearPolicies=%v ClearInterfaces=%v auth=(%v,%v,%v) fullBuild=%v",
					clone.ClearZones, clone.ClearPolicies, clone.ClearInterfaces,
					clone.clearZonesAuthorized, clone.clearPoliciesAuthorized, clone.clearInterfacesAuthorized,
					clone.fullBuild)
			}
			return
		case <-deadline:
			t.Fatal("zone-less Compile never reached the helper")
		}
	}
}

// TestCompileClearInterfacesEndToEnd19349 drives REAL Manager.Compile to a
// config with zero interfaces, zero zones, and zero policies and verifies
// ClearInterfaces, ClearZones, and ClearPolicies are all emitted on the wire.
func TestCompileClearInterfacesEndToEnd19349(t *testing.T) {
	dir := t.TempDir()
	controlSock, reqCh := overlayControlServer(t, dir)
	cfg := overlayTestConfig()
	seedPoliciesForOverlayFixture(cfg, 1)
	cfg.System.UserspaceDataplane = &config.UserspaceConfig{ControlSocket: controlSock}
	ucfg := deriveUserspaceConfig(cfg)

	m := New()
	proc, err := os.FindProcess(os.Getpid())
	if err != nil {
		t.Fatalf("FindProcess: %v", err)
	}
	m.proc = &exec.Cmd{Process: proc}
	m.cfg = ucfg
	m.syncCancel = func() {}
	m.syncClassifierMapsHook = func(*ConfigSnapshot) error { return nil }
	m.helperStatusCtrlMapHook = &fakeCtrlMap{}
	m.helperStatusBindingsMapHook = &fakeBindingsMap{}
	m.clearHelperHAStateHook = func() error { return nil }
	m.lastStatus = ProcessStatus{ConfigSnapshotProtocolVersion: ProtocolVersion}
	m.helperStatusObserved = true
	m.xskLivenessProven = true

	seed := mustBuildSnapshotWithSchedulerState(t, cfg, ucfg, 7, 0, nil, nil, nil)
	m.lastSnapshot = seed
	m.generation = 7
	m.publishedSnapshot = 7
	m.publishedPlanKey = snapshotBindingPlanKey(seed)
	if h, ok := snapshotContentHash(seed); ok {
		m.lastSnapshotHash = h
	}
	m.compileUserspaceShimHook = func(_ *config.Config, preflight func(*dataplane.CompileResult) error) (*dataplane.CompileResult, error) {
		result := &dataplane.CompileResult{}
		if err := preflight(result); err != nil {
			return nil, err
		}
		return result, nil
	}
	m.expectedPolicyCount = len(seed.Policies)

	empty := &config.Config{}
	empty.System.HostName = "fw-empty"
	empty.System.DataplaneType = "userspace"
	empty.System.UserspaceDataplane = cfg.System.UserspaceDataplane
	empty.Security.DefaultPolicy = config.PolicyDeny
	if _, err := m.Compile(empty); err != nil {
		t.Fatalf("empty-interfaces Compile must succeed end-to-end: %v", err)
	}

	deadline := time.After(5 * time.Second)
	for {
		select {
		case req := <-reqCh:
			if req.Type != "apply_snapshot" || req.Snapshot == nil {
				continue
			}
			s := req.Snapshot
			if !s.ClearInterfaces || !s.ClearZones || !s.ClearPolicies {
				t.Fatalf("empty full build missing clear markers: ClearInterfaces=%v ClearZones=%v ClearPolicies=%v",
					s.ClearInterfaces, s.ClearZones, s.ClearPolicies)
			}
			if len(s.Interfaces) != 0 || len(s.Zones) != 0 || len(s.Policies) != 0 {
				t.Fatalf("empty full build carried rows: interfaces=%d zones=%d policies=%d",
					len(s.Interfaces), len(s.Zones), len(s.Policies))
			}
			m.mu.Lock()
			if m.lastSnapshot.ClearInterfaces || m.lastSnapshot.ClearZones || m.lastSnapshot.ClearPolicies {
				m.mu.Unlock()
				t.Fatalf("committed m.lastSnapshot retained unspent clear markers: ClearInterfaces=%v ClearZones=%v ClearPolicies=%v",
					m.lastSnapshot.ClearInterfaces, m.lastSnapshot.ClearZones, m.lastSnapshot.ClearPolicies)
			}
			clone, ok := m.cloneRetainedSnapshotLocked()
			m.mu.Unlock()
			if !ok {
				t.Fatal("cloneRetainedSnapshotLocked returned ok=false after empty Compile")
			}
			if clone.ClearInterfaces || clone.ClearZones || clone.ClearPolicies ||
				clone.clearInterfacesAuthorized || clone.clearZonesAuthorized || clone.clearPoliciesAuthorized ||
				clone.fullBuild {
				t.Fatalf("partial clone retained single-use markers/provenance: Clear=(%v,%v,%v) auth=(%v,%v,%v) fullBuild=%v",
					clone.ClearInterfaces, clone.ClearZones, clone.ClearPolicies,
					clone.clearInterfacesAuthorized, clone.clearZonesAuthorized, clone.clearPoliciesAuthorized,
					clone.fullBuild)
			}
			return
		case <-deadline:
			t.Fatal("empty-interfaces Compile never reached the helper")
		}
	}
}

// TestValidateSnapshotForSendClearMarkers19349 pins the send-site invariant:
// ClearZones / ClearInterfaces / ClearPolicies are admitted ONLY on a full
// build whose matching section and summary count are both zero. Any
// partial/non-full snapshot or non-empty/mismatched count fails closed with
// errSnapshotPolicyMismatch.
func TestValidateSnapshotForSendClearMarkers19349(t *testing.T) {
	m := New()

	// Valid full-build clears pass.
	validZoneClear := &ConfigSnapshot{
		Generation: 3,
		Summary:    SnapshotSummary{InterfaceCount: 1, ZoneCount: 0, PolicyCount: 0},
		Interfaces: []InterfaceSnapshot{{Name: "ge-0/0/0"}},
		ClearZones: true,
		fullBuild:  true,
	}
	if err := m.validateSnapshotForSend(validZoneClear); err != nil {
		t.Fatalf("valid full-build ClearZones refused: %v", err)
	}
	validIfaceClear := &ConfigSnapshot{
		Generation:      4,
		Summary:         SnapshotSummary{InterfaceCount: 0, ZoneCount: 0, PolicyCount: 0},
		ClearInterfaces: true,
		ClearZones:      true,
		ClearPolicies:   true,
		fullBuild:       true,
	}
	if err := m.validateSnapshotForSend(validIfaceClear); err != nil {
		t.Fatalf("valid full-build ClearInterfaces/Zones/Policies refused: %v", err)
	}

	cases := []struct {
		name string
		snap ConfigSnapshot
		want string
	}{
		{
			name: "partial ClearZones without fullBuild",
			snap: ConfigSnapshot{
				Generation: 5,
				ClearZones: true,
				fullBuild:  false,
			},
			want: "clear_zones",
		},
		{
			name: "contradictory ClearZones with non-empty zones",
			snap: ConfigSnapshot{
				Generation: 5,
				Summary:    SnapshotSummary{ZoneCount: 1},
				Zones:      []ZoneSnapshot{{Name: "trust"}},
				ClearZones: true,
				fullBuild:  true,
			},
			want: "clear_zones",
		},
		{
			name: "contradictory ClearZones with non-zero ZoneCount",
			snap: ConfigSnapshot{
				Generation: 5,
				Summary:    SnapshotSummary{ZoneCount: 1},
				ClearZones: true,
				fullBuild:  true,
			},
			want: "zone_count",
		},
		{
			name: "partial ClearInterfaces without fullBuild",
			snap: ConfigSnapshot{
				Generation:      5,
				ClearInterfaces: true,
				fullBuild:       false,
			},
			want: "clear_interfaces",
		},
		{
			name: "contradictory ClearInterfaces with non-empty interfaces",
			snap: ConfigSnapshot{
				Generation:      5,
				Summary:         SnapshotSummary{InterfaceCount: 1},
				Interfaces:      []InterfaceSnapshot{{Name: "ge-0/0/0"}},
				ClearInterfaces: true,
				fullBuild:       true,
			},
			want: "clear_interfaces",
		},
		{
			name: "contradictory ClearInterfaces with non-zero InterfaceCount",
			snap: ConfigSnapshot{
				Generation:      5,
				Summary:         SnapshotSummary{InterfaceCount: 1},
				ClearInterfaces: true,
				fullBuild:       true,
			},
			want: "interface_count",
		},
		{
			name: "partial ClearPolicies without fullBuild",
			snap: ConfigSnapshot{
				Generation:    5,
				ClearPolicies: true,
				fullBuild:     false,
			},
			want: "clear_policies",
		},
		{
			name: "contradictory ClearPolicies with non-empty policies",
			snap: ConfigSnapshot{
				Generation:    5,
				Summary:       SnapshotSummary{PolicyCount: 1},
				Policies:      []PolicyRuleSnapshot{{Name: "p1", Action: "permit"}},
				ClearPolicies: true,
				fullBuild:     true,
			},
			want: "clear_policies",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := tc.snap
			err := m.validateSnapshotForSend(&s)
			if !errors.Is(err, errSnapshotPolicyMismatch) {
				t.Fatalf("validateSnapshotForSend = %v, want errSnapshotPolicyMismatch", err)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error %q does not mention %q", err.Error(), tc.want)
			}
		})
	}
}

// TestSendSiteSpendsClearZonesAndInterfaces19349 verifies that
// requestApplySnapshotPrehashedLocked ships ClearZones and ClearInterfaces on
// the wire, spends both back to false after the send, stamps the pre-send
// digest covering them, and that postPublishHash produces the spent-markers
// digest so subsequent stripped partial clones match on dedup.
func TestSendSiteSpendsClearZonesAndInterfaces19349(t *testing.T) {
	var sent []ConfigSnapshot
	m := New()
	m.controlRequestHook = func(req ControlRequest, _ *ProcessStatus) error {
		if req.Type == "apply_snapshot" && req.Snapshot != nil {
			sent = append(sent, *req.Snapshot)
		}
		return nil
	}
	snap := ConfigSnapshot{
		Version:         ProtocolVersion,
		Generation:      7,
		FIBGeneration:   3,
		GeneratedAt:     time.Unix(100, 0).UTC(),
		DefaultPolicy:   "deny",
		ClearZones:      true,
		ClearInterfaces: true,
		fullBuild:       true,
	}
	preHash, ok := snapshotContentHash(&snap)
	if !ok {
		t.Fatal("pre-send hash failed")
	}
	m.mu.Lock()
	err := m.requestApplySnapshotPrehashedLocked(&snap, nil, preHash, true)
	m.mu.Unlock()
	if err != nil {
		t.Fatalf("requestApplySnapshotPrehashedLocked: %v", err)
	}
	if len(sent) != 1 || !sent[0].ClearZones || !sent[0].ClearInterfaces {
		t.Fatalf("wire snapshot must carry ClearZones & ClearInterfaces, got %+v", sent)
	}
	if snap.ClearZones || snap.ClearInterfaces {
		t.Fatalf("send site did not spend clear markers: ClearZones=%v ClearInterfaces=%v",
			snap.ClearZones, snap.ClearInterfaces)
	}
	if got, want := sent[0].ContentDigest, hex.EncodeToString(preHash[:]); got != want {
		t.Fatalf("wire ContentDigest = %q, want pre-send digest %q", got, want)
	}
	postHash, ok := postPublishHash(&snap, preHash, true, true)
	if !ok {
		t.Fatal("postPublishHash failed")
	}
	if postHash == preHash {
		t.Fatal("postPublishHash must differ from pre-send hash when ClearZones/ClearInterfaces were spent")
	}
	spentHash, ok := snapshotContentHash(&snap)
	if !ok || postHash != spentHash {
		t.Fatalf("postPublishHash (%x) must match spent snapshot hash (%x)", postHash, spentHash)
	}
}

// TestSyncSnapshotLockedRemarksClearZonesAndInterfaces19349 verifies that a
// retained full build in retry debt re-marks ClearZones and ClearInterfaces on
// retry after the first send spent them, while a partial (fullBuild=false) does
// not.
func TestSyncSnapshotLockedRemarksClearZonesAndInterfaces19349(t *testing.T) {
	cfg := hardeningPolicyCfg()
	good := mustBuildSnapshot(t, cfg, config.UserspaceConfig{}, 7, 0)
	rec := &applyRecorder9520{}
	m := newRepublishManager9520(good, rec)
	m.pendingFullSnapshotMetadata = true
	m.applySnapshotOutcomeUnknown = true
	m.restartBringupHook = func(config.UserspaceConfig) error { return nil }

	retained := *good
	retained.Config = nil
	retained.Policies = nil
	retained.Zones = nil
	retained.Interfaces = nil
	retained.Summary.PolicyCount = 0
	retained.Summary.ZoneCount = 0
	retained.Summary.InterfaceCount = 0
	retained.ClearPolicies = false
	retained.ClearZones = false
	retained.ClearInterfaces = false
	retained.clearPoliciesAuthorized = true
	retained.clearZonesAuthorized = true
	retained.clearInterfacesAuthorized = true
	retained.fullBuild = true
	retained.Generation = 8
	m.lastSnapshot = &retained
	m.publishedPlanKey = snapshotBindingPlanKey(&retained)
	m.publishedSnapshot = 7
	m.expectedPolicyCount = len(good.Policies)
	m.lastStatus.LastSnapshotGeneration = 7
	m.lastStatus.LastSnapshotPolicyCount = uint64(len(good.Policies))
	m.lastStatus.ConfigSnapshotProtocolVersion = ProtocolVersion

	m.mu.Lock()
	err := m.syncSnapshotLocked()
	m.mu.Unlock()
	if err != nil {
		t.Fatalf("syncSnapshotLocked retry of empty full build failed: %v", err)
	}
	if len(rec.sent) != 1 {
		t.Fatalf("retry sends = %d, want 1", len(rec.sent))
	}
	sent := rec.sent[0]
	if !sent.ClearPolicies || !sent.ClearZones || !sent.ClearInterfaces {
		t.Fatalf("retry did not re-mark all clear markers: ClearPolicies=%v ClearZones=%v ClearInterfaces=%v",
			sent.ClearPolicies, sent.ClearZones, sent.ClearInterfaces)
	}
	// Committed m.lastSnapshot must have wire Clear* spent, and m.lastSnapshotHash
	// must describe the spent struct (postPublishHash) rather than the pre-send
	// marker-in-force struct.
	m.mu.Lock()
	if m.lastSnapshot.ClearPolicies || m.lastSnapshot.ClearZones || m.lastSnapshot.ClearInterfaces {
		m.mu.Unlock()
		t.Fatalf("syncSnapshotLocked left unspent Clear* on m.lastSnapshot: (%v,%v,%v)",
			m.lastSnapshot.ClearPolicies, m.lastSnapshot.ClearZones, m.lastSnapshot.ClearInterfaces)
	}
	spentHash, spentOK := snapshotContentHashWithClears(&sent, false, false, false)
	preHash, preOK := snapshotContentHash(&sent)
	gotHash := m.lastSnapshotHash
	m.mu.Unlock()
	if !spentOK || !preOK || spentHash == preHash {
		t.Fatal("premise broken: spent and pre-send hashes must differ")
	}
	if gotHash != spentHash {
		t.Fatalf("syncSnapshotLocked recorded lastSnapshotHash=%x, want spent postPublishHash=%x (pre-send was %x)",
			gotHash, spentHash, preHash)
	}

	// A provenance-less retained snapshot (fullBuild=false) must NEVER re-mark
	// ClearZones or ClearInterfaces on retry.
	rec2 := &applyRecorder9520{}
	m2 := newRepublishManager9520(good, rec2)
	m2.applySnapshotOutcomeUnknown = true
	m2.restartBringupHook = func(config.UserspaceConfig) error { return nil }
	partialRetained := retained
	partialRetained.fullBuild = false
	partialRetained.ClearPolicies = false
	partialRetained.ClearZones = false
	partialRetained.ClearInterfaces = false
	m2.lastSnapshot = &partialRetained
	m2.publishedPlanKey = snapshotBindingPlanKey(&partialRetained)
	m2.publishedSnapshot = 7
	m2.expectedPolicyCount = 0
	m2.lastStatus.LastSnapshotGeneration = 7
	m2.lastStatus.LastSnapshotPolicyCount = 0
	m2.lastStatus.ConfigSnapshotProtocolVersion = ProtocolVersion
	m2.mu.Lock()
	err = m2.syncSnapshotLocked()
	m2.mu.Unlock()
	if err != nil {
		t.Fatalf("syncSnapshotLocked partial retry failed: %v", err)
	}
	if len(rec2.sent) != 1 {
		t.Fatalf("partial retry sends = %d, want 1", len(rec2.sent))
	}
	if rec2.sent[0].ClearPolicies || rec2.sent[0].ClearZones || rec2.sent[0].ClearInterfaces {
		t.Fatalf("partial (fullBuild=false) retry minted clear markers: %+v", rec2.sent[0])
	}
}

// TestSyncSnapshotLockedDoesNotMintClearInterfacesAfterTransientDrop19349
// reproduces the Fold Cycle 1 Seat 1 scenario: Manager.Compile builds a full
// snapshot with configured interfaces (ClearInterfaces=false,
// clearInterfacesAuthorized=false, fullBuild=true); during applyCompiledSnapshot
// a transient netlink vanish causes prepareSnapshotForApply to drop all
// interfaces (len(snap.Interfaces)==0); the send fails with a transport timeout
// and is adopted as retry debt into m.lastSnapshot. On the retry tick,
// syncSnapshotLocked MUST NOT mint ClearInterfaces=true and bypass #16056.
func TestSyncSnapshotLockedDoesNotMintClearInterfacesAfterTransientDrop19349(t *testing.T) {
	linkPresent := true
	oldLinkSnapshot := buildLinkSnapshot
	t.Cleanup(func() { buildLinkSnapshot = oldLinkSnapshot })
	buildLinkSnapshot = func(name string) (int, int, string, []InterfaceAddressSnapshot) {
		if linkPresent && name == "ge-0-0-0" {
			return 10, 1500, "02:00:00:00:00:10", nil
		}
		return 0, 0, "", nil
	}

	cfg := &config.Config{}
	cfg.System.HostName = "fw-transient-drop"
	cfg.System.DataplaneType = "userspace"
	cfg.Interfaces.Interfaces = map[string]*config.InterfaceConfig{
		"ge-0/0/0": {
			Name:  "ge-0/0/0",
			Units: map[int]*config.InterfaceUnit{0: {Number: 0, Addresses: []string{"192.0.2.1/24"}}},
		},
	}
	cfg.Security.DefaultPolicy = config.PolicyDeny

	seed := mustBuildSnapshot(t, cfg, config.UserspaceConfig{}, 7, 0)
	if len(seed.Interfaces) == 0 {
		t.Fatal("premise broken: seed must have built interface rows")
	}
	attempted := mustBuildSnapshot(t, cfg, config.UserspaceConfig{}, 8, 0)
	if len(attempted.Interfaces) == 0 {
		t.Fatal("premise broken: attempted full build must have non-empty interfaces")
	}
	// Exact Manager.Compile full-build marking for a config with interfaces,
	// zero zones, and zero policies: ClearInterfaces=false and
	// clearInterfacesAuthorized=false.
	attempted.ClearPolicies = len(attempted.Policies) == 0
	attempted.ClearZones = len(attempted.Zones) == 0
	attempted.ClearInterfaces = len(attempted.Interfaces) == 0
	attempted.clearPoliciesAuthorized = attempted.ClearPolicies
	attempted.clearZonesAuthorized = attempted.ClearZones
	attempted.clearInterfacesAuthorized = attempted.ClearInterfaces
	attempted.fullBuild = true

	var sent []ConfigSnapshot
	failNext := true
	m := New()
	m.proc = &exec.Cmd{Process: &os.Process{Pid: os.Getpid()}}
	m.syncCancel = func() {}
	m.helperStatusCtrlMapHook = &fakeCtrlMap{}
	m.helperStatusBindingsMapHook = &fakeBindingsMap{}
	m.failClosedCtrlMapHook = &fakeCtrlMap{stored: userspaceCtrlValue{Enabled: 1}, haveStored: true}
	m.disableCtrlMapHook = &fakeCtrlMap{stored: userspaceCtrlValue{Enabled: 1}, haveStored: true}
	m.syncClassifierMapsHook = func(*ConfigSnapshot) error { return nil }
	m.restartBringupHook = func(config.UserspaceConfig) error { return nil }
	m.controlRequestHook = func(req ControlRequest, status *ProcessStatus) error {
		if req.Type == "apply_snapshot" && req.Snapshot != nil {
			sent = append(sent, *req.Snapshot)
			if failNext {
				failNext = false
				return transportTimeout9642()
			}
			if status != nil {
				*status = ProcessStatus{
					ConfigSnapshotProtocolVersion: ProtocolVersion,
					LastSnapshotGeneration:        req.Snapshot.Generation,
					LastFIBGeneration:             req.Snapshot.FIBGeneration,
				}
			}
		}
		return nil
	}
	m.lastSnapshot = seed
	m.generation = 7
	m.publishedSnapshot = 7
	m.publishedPlanKey = snapshotBindingPlanKey(seed)
	m.xskLivenessProven = true
	m.helperStatusObserved = true
	m.lastStatus = ProcessStatus{
		ConfigSnapshotProtocolVersion: ProtocolVersion,
		LastSnapshotGeneration:        7,
	}

	// Transient netlink vanish before apply: prepareSnapshotForApply drops all
	// interfaces from attempted, then the transport timeout adopts attempted
	// (with len(Interfaces)==0, fullBuild==true, clearInterfacesAuthorized==false)
	// as retry debt into m.lastSnapshot.
	linkPresent = false
	m.mu.Lock()
	m.prepareSnapshotForApply(attempted)
	if len(attempted.Interfaces) != 0 {
		m.mu.Unlock()
		t.Fatalf("premise broken: prepareSnapshotForApply left %d interfaces, want 0", len(attempted.Interfaces))
	}
	var st ProcessStatus
	if err := m.publishPreparedSnapshotFailClosedLocked(attempted, &st, true); err == nil {
		m.mu.Unlock()
		t.Fatal("premise broken: transport timeout must fail initial publish")
	}
	// Retry tick while link is still absent: syncSnapshotLocked MUST NOT mint
	// ClearInterfaces=true because clearInterfacesAuthorized is false.
	err := m.syncSnapshotLocked()
	m.mu.Unlock()
	if err != nil {
		t.Fatalf("syncSnapshotLocked retry: %v", err)
	}
	if len(sent) != 2 {
		t.Fatalf("apply_snapshot sends = %d, want 2 (timed-out attempt + retry)", len(sent))
	}
	retrySnap := sent[1]
	if retrySnap.ClearInterfaces {
		t.Fatal("syncSnapshotLocked falsely minted ClearInterfaces=true after transient netlink drop (#19349)")
	}
	if !retrySnap.ClearZones || !retrySnap.ClearPolicies {
		t.Fatalf("retry lost genuinely authorized clear markers: ClearZones=%v ClearPolicies=%v",
			retrySnap.ClearZones, retrySnap.ClearPolicies)
	}
}

// TestRefreshInterfaceRowsForLinkClearsInheritedClearInterfaces19349 pins
// Fold Cycle 1 Finding 3: a deferred full build with ClearInterfaces=true
// (pendingFullSnapshotMetadata=true) whose configured link materializes in
// RefreshInterfaceRowsForLink must clear ClearInterfaces and
// clearInterfacesAuthorized so validateSnapshotForSend does not falsely refuse
// it as a contradictory clear marker.
func TestRefreshInterfaceRowsForLinkClearsInheritedClearInterfaces19349(t *testing.T) {
	linkPresent := false
	oldLinkSnapshot := buildLinkSnapshot
	t.Cleanup(func() { buildLinkSnapshot = oldLinkSnapshot })
	buildLinkSnapshot = func(name string) (int, int, string, []InterfaceAddressSnapshot) {
		if linkPresent && name == "ge-0-0-0" {
			return 10, 1500, "02:00:00:00:00:10", nil
		}
		return 0, 0, "", nil
	}

	cfg := &config.Config{}
	cfg.System.HostName = "fw-link-materialize"
	cfg.System.DataplaneType = "userspace"
	cfg.Interfaces.Interfaces = map[string]*config.InterfaceConfig{
		"ge-0/0/0": {
			Name:  "ge-0/0/0",
			Units: map[int]*config.InterfaceUnit{0: {Number: 0, Addresses: []string{"192.0.2.1/24"}}},
		},
	}
	cfg.Security.DefaultPolicy = config.PolicyDeny

	deferred := mustBuildSnapshot(t, cfg, config.UserspaceConfig{}, 5, 0)
	// Simulate an empty-interface deferred build (link absent at build time).
	deferred.Interfaces = nil
	deferred.Summary.InterfaceCount = 0
	deferred.Config = cfg
	deferred.ClearInterfaces = true
	deferred.clearInterfacesAuthorized = true
	deferred.ClearZones = true
	deferred.clearZonesAuthorized = true
	deferred.ClearPolicies = true
	deferred.clearPoliciesAuthorized = true
	deferred.fullBuild = true

	var sent []ConfigSnapshot
	m := New()
	m.proc = &exec.Cmd{Process: &os.Process{Pid: os.Getpid()}}
	m.syncCancel = func() {}
	m.lastSnapshot = deferred
	m.generation = 5
	m.publishedSnapshot = 4
	m.pendingFullSnapshotMetadata = true
	m.helperStatusObserved = true
	m.lastStatus = ProcessStatus{ConfigSnapshotProtocolVersion: ProtocolVersion}
	m.controlRequestHook = func(req ControlRequest, status *ProcessStatus) error {
		if req.Type == "apply_snapshot" && req.Snapshot != nil {
			sent = append(sent, *req.Snapshot)
			if status != nil {
				*status = ProcessStatus{
					ConfigSnapshotProtocolVersion: ProtocolVersion,
					LastSnapshotGeneration:        req.Snapshot.Generation,
					LastFIBGeneration:             req.Snapshot.FIBGeneration,
				}
			}
		}
		return nil
	}

	// Link materializes: RefreshInterfaceRowsForLink rebuilds Interfaces (>0)
	// while inheriting the latch; clearNonEmptySectionMarkers must clear
	// ClearInterfaces and clearInterfacesAuthorized so publish succeeds.
	linkPresent = true
	published, err := m.RefreshInterfaceRowsForLink(cfg, "ge-0-0-0")
	if err != nil {
		t.Fatalf("RefreshInterfaceRowsForLink after link materialization failed: %v", err)
	}
	if !published || len(sent) != 1 {
		t.Fatalf("published=%v sent=%d, want true and 1", published, len(sent))
	}
	if len(sent[0].Interfaces) == 0 {
		t.Fatal("rebuilt snapshot must carry the materialized interface rows")
	}
	if sent[0].ClearInterfaces {
		t.Fatal("rebuilt non-empty interface snapshot carried contradictory ClearInterfaces=true")
	}
	m.mu.Lock()
	if m.lastSnapshot.ClearInterfaces || m.lastSnapshot.clearInterfacesAuthorized {
		m.mu.Unlock()
		t.Fatalf("adopted lastSnapshot kept ClearInterfaces=%v / clearInterfacesAuthorized=%v after link materialization",
			m.lastSnapshot.ClearInterfaces, m.lastSnapshot.clearInterfacesAuthorized)
	}
	m.mu.Unlock()
}

// TestCompileGlobalPolicyZeroZonesPostPublishHash19349 pins Fold Cycle 1
// Finding 5: when ClearPolicies==false and ClearZones==true (global permit
// policy with zero security zones), both Manager.Compile and the partial
// publisher pipeline (preparePrehashedPublish / adoptPublishedSnapshotLocked)
// must recognize ClearZones via snapshotHasClearMarker so postPublishHash
// records the spent-markers hash into m.lastSnapshotHash.
//
// FAIL-ON-REVERT: reverting manager_compile.go or manager_partial_publish.go
// back to `preSendClear := publishSnap.ClearPolicies` or reverting
// postPublishHash to clear only ClearPolicies leaves m.lastSnapshotHash at the
// pre-send (ClearZones=true) hash and fails this test RED.
func TestCompileGlobalPolicyZeroZonesPostPublishHash19349(t *testing.T) {
	oldLinkSnapshot := buildLinkSnapshot
	t.Cleanup(func() { buildLinkSnapshot = oldLinkSnapshot })
	buildLinkSnapshot = func(name string) (int, int, string, []InterfaceAddressSnapshot) {
		switch name {
		case "ge-0-0-0":
			return 10, 1500, "02:00:00:00:00:10", nil
		case "ge-0-0-1":
			return 11, 1500, "02:00:00:00:00:11", nil
		default:
			return 0, 0, "", nil
		}
	}

	dir := t.TempDir()
	controlSock, reqCh := overlayControlServer(t, dir)
	cfg := overlayTestConfig()
	cfg.Interfaces.Interfaces = map[string]*config.InterfaceConfig{
		"ge-0/0/0": {
			Name:  "ge-0/0/0",
			Units: map[int]*config.InterfaceUnit{0: {Number: 0, Addresses: []string{"192.0.2.1/24"}}},
		},
		"ge-0/0/1": {
			Name:  "ge-0/0/1",
			Units: map[int]*config.InterfaceUnit{0: {Number: 0, Addresses: []string{"10.0.0.1/24"}}},
		},
	}
	seedPoliciesForOverlayFixture(cfg, 1)
	cfg.System.UserspaceDataplane = &config.UserspaceConfig{ControlSocket: controlSock}
	ucfg := deriveUserspaceConfig(cfg)

	m := New()
	proc, err := os.FindProcess(os.Getpid())
	if err != nil {
		t.Fatalf("FindProcess: %v", err)
	}
	m.proc = &exec.Cmd{Process: proc}
	m.cfg = ucfg
	m.syncCancel = func() {}
	m.syncClassifierMapsHook = func(*ConfigSnapshot) error { return nil }
	m.helperStatusCtrlMapHook = &fakeCtrlMap{}
	m.helperStatusBindingsMapHook = &fakeBindingsMap{}
	m.clearHelperHAStateHook = func() error { return nil }
	m.lastStatus = ProcessStatus{ConfigSnapshotProtocolVersion: ProtocolVersion}
	m.helperStatusObserved = true
	m.xskLivenessProven = true

	seed := mustBuildSnapshotWithSchedulerState(t, cfg, ucfg, 7, 0, nil, nil, nil)
	m.lastSnapshot = seed
	m.generation = 7
	m.publishedSnapshot = 7
	m.publishedPlanKey = snapshotBindingPlanKey(seed)
	if h, ok := snapshotContentHash(seed); ok {
		m.lastSnapshotHash = h
	}
	m.compileUserspaceShimHook = func(_ *config.Config, preflight func(*dataplane.CompileResult) error) (*dataplane.CompileResult, error) {
		result := &dataplane.CompileResult{}
		if err := preflight(result); err != nil {
			return nil, err
		}
		return result, nil
	}
	m.expectedPolicyCount = len(seed.Policies)

	// Global permit policy + zero zones + non-empty interfaces:
	// ClearPolicies=false, ClearZones=true, ClearInterfaces=false.
	globalOnly := overlayTestConfig()
	globalOnly.Interfaces.Interfaces = cfg.Interfaces.Interfaces
	globalOnly.Security.Zones = nil
	globalOnly.Security.Policies = nil
	globalOnly.Security.GlobalPolicies = []*config.Policy{
		{
			Name: "global-allow",
			Match: config.PolicyMatch{
				SourceAddresses:      []string{"any"},
				DestinationAddresses: []string{"any"},
				Applications:         []string{"any"},
			},
			Action: config.PolicyPermit,
		},
	}
	globalOnly.System.UserspaceDataplane = cfg.System.UserspaceDataplane
	if _, err := m.Compile(globalOnly); err != nil {
		t.Fatalf("global-policy zero-zone Compile failed: %v", err)
	}

	var wireSnap *ConfigSnapshot
	deadline := time.After(5 * time.Second)
	for wireSnap == nil {
		select {
		case req := <-reqCh:
			if req.Type == "apply_snapshot" && req.Snapshot != nil {
				wireSnap = req.Snapshot
			}
		case <-deadline:
			t.Fatal("global-policy zero-zone Compile never reached helper")
		}
	}
	if wireSnap.ClearPolicies || !wireSnap.ClearZones || wireSnap.ClearInterfaces {
		t.Fatalf("wire clear markers = (policies=%v zones=%v ifaces=%v), want (false, true, false)",
			wireSnap.ClearPolicies, wireSnap.ClearZones, wireSnap.ClearInterfaces)
	}
	preHash, ok1 := snapshotContentHash(wireSnap)
	spentHash, ok2 := snapshotContentHashWithClears(wireSnap, false, false, false)
	if !ok1 || !ok2 || preHash == spentHash {
		t.Fatal("premise broken: ClearZones=true and spent hashes must differ")
	}
	m.mu.Lock()
	gotCompileHash := m.lastSnapshotHash
	if m.lastSnapshot.ClearZones {
		m.mu.Unlock()
		t.Fatal("Compile left ClearZones=true unspent on committed m.lastSnapshot")
	}
	m.mu.Unlock()
	if gotCompileHash != spentHash {
		t.Fatalf("Compile lastSnapshotHash = %x, want spent hash %x (pre-send ClearZones=true hash was %x)",
			gotCompileHash, spentHash, preHash)
	}

	// Partial-publisher pipeline check (manager_partial_publish.go):
	// preparePrehashedPublish + adoptPublishedSnapshotLocked with
	// ClearPolicies=false and ClearZones=true must also record spentHash.
	m2 := New()
	m2.syncCancel = func() {}
	next := *wireSnap
	next.fullBuild = true
	pub := preparePrehashedPublish(&next)
	if !pub.preSendClear {
		t.Fatal("preparePrehashedPublish did not set preSendClear when ClearZones=true and ClearPolicies=false")
	}
	// Simulate send spending pub.snap's clear markers.
	spendClearMarkers(&pub.snap)
	m2.mu.Lock()
	m2.adoptPublishedSnapshotLocked(&next, pub, "test-partial", false, 0)
	gotPartialHash := m2.lastSnapshotHash
	unspent := m2.lastSnapshot.ClearZones
	m2.mu.Unlock()
	if unspent {
		t.Fatal("adoptPublishedSnapshotLocked left ClearZones=true unspent on m.lastSnapshot")
	}
	if gotPartialHash != spentHash {
		t.Fatalf("adoptPublishedSnapshotLocked lastSnapshotHash = %x, want spent hash %x (pre-send was %x)",
			gotPartialHash, spentHash, preHash)
	}
}
