package daemon

import (
	"context"
	"fmt"
	"github.com/psaab/xpf/internal/testguard"
	"os"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/cluster"
	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/ipmon"
	"github.com/psaab/xpf/pkg/routing"
	"github.com/psaab/xpf/pkg/rpm"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

func rpmTestConfig(target string) *config.Config {
	cfg := &config.Config{}
	cfg.Services.RPM = &config.RPMConfig{Probes: map[string]*config.RPMProbe{
		"WAN": {Name: "WAN", Tests: map[string]*config.RPMTest{
			"t": {Name: "t", Target: target, TestInterval: 3600},
		}},
	}}
	return cfg
}

// TestReconcileRPMConfigHashGating is the #1827 PR-1a gating test: the
// probe set is re-applied only when the rendered RPM stanza actually
// changed — unrelated re-applies of the same config are skipped so
// probe state is never wiped.
func TestReconcileRPMConfigHashGating(t *testing.T) {
	d := &Daemon{rpm: rpm.New(), daemonCtx: context.Background()}
	defer d.rpm.StopAll()

	cfg := rpmTestConfig("192.0.2.1")
	if !d.reconcileRPM(cfg) {
		t.Fatal("first reconcile must apply")
	}
	if d.reconcileRPM(cfg) {
		t.Fatal("identical config must be hash-gated (no re-apply)")
	}
	// A semantically identical but freshly-built config object must
	// also be gated (hash is content-based, not pointer-based).
	if d.reconcileRPM(rpmTestConfig("192.0.2.1")) {
		t.Fatal("equal-content config must be hash-gated")
	}
	// A real change re-applies.
	if !d.reconcileRPM(rpmTestConfig("192.0.2.2")) {
		t.Fatal("changed RPM stanza must re-apply")
	}
	// Removing the stanza re-applies (stops probes) once, then gates.
	empty := &config.Config{}
	if !d.reconcileRPM(empty) {
		t.Fatal("RPM removal must re-apply (stop probes)")
	}
	if d.reconcileRPM(empty) {
		t.Fatal("steady-state empty config must be gated")
	}
	if got := d.rpm.Results(); len(got) != 0 {
		t.Fatalf("probes still running after removal: %+v", got)
	}
}

func TestRPMConfigHashSensitivity(t *testing.T) {
	base := rpmTestConfig("192.0.2.1").Services.RPM
	h1 := rpmConfigHash(base, nil, nil)
	h2 := rpmConfigHash(base, nil, nil)
	if h1 != h2 {
		t.Fatal("hash not deterministic")
	}
	if h1 == rpmConfigHash(nil, nil, nil) {
		t.Fatal("nil config must hash differently from configured probes")
	}
	// RETH map participates (it changes destination-interface resolution).
	if h1 == rpmConfigHash(base, map[string]string{"reth0": "ge-0/0/2"}, nil) {
		t.Fatal("reth map must participate in the hash")
	}
	withPin := rpmTestConfig("192.0.2.1").Services.RPM
	withPin.Probes["WAN"].Tests["t"].NextHop = "10.0.0.1"
	if h1 == rpmConfigHash(withPin, nil, nil) {
		t.Fatal("next-hop change must change the hash")
	}
}

// TestRPMConfigHashRedactedTargetFields15702 pins #15702: RPMTest's
// secret-redacting MarshalJSON strips query, fragment, and userinfo
// from an http-get target, so rpmConfigHash must not rely on that
// JSON alone or those probe-effective edits hash-collide and
// reconcileRPMMode skips d.rpm.Apply.
func TestRPMConfigHashRedactedTargetFields15702(t *testing.T) {
	cases := []struct {
		name string
		a, b string
	}{
		{"query", "http://probe.example/health?a=1", "http://probe.example/health?a=2"},
		{"fragment", "http://probe.example/health#one", "http://probe.example/health#two"},
		{"userinfo", "http://user1:secret1@probe.example/health", "http://user2:secret2@probe.example/health"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ha := rpmConfigHash(rpmTestConfig(tc.a).Services.RPM, nil, nil)
			hb := rpmConfigHash(rpmTestConfig(tc.b).Services.RPM, nil, nil)
			if ha == hb {
				t.Fatalf("targets differing only in %s must hash differently: %q vs %q", tc.name, tc.a, tc.b)
			}
		})
	}
	// Identical raw targets must still hash equal (gate stays a no-op).
	a := "http://user:secret@probe.example/health?a=1#frag"
	if rpmConfigHash(rpmTestConfig(a).Services.RPM, nil, nil) != rpmConfigHash(rpmTestConfig(a).Services.RPM, nil, nil) {
		t.Fatal("identical http-get target must hash equal")
	}
}

// TestReconcileRPMUsesUnitVlanIDAndReappliesOnVlanEdit19339 pins #19339 at
// the daemon wiring boundary: reconcileRPM threads cfg into BuildProbePins,
// rpm.Manager, and rpmConfigHash so tagged units with unit != vlan-id pin
// their VLAN netdev and a unit vlan-id edit re-opens the hash gate without
// touching services rpm (while an unrelated interface vlan-id edit stays
// hash-gated).
func TestReconcileRPMUsesUnitVlanIDAndReappliesOnVlanEdit19339(t *testing.T) {
	makeCfg := func(unit5Vlan, unrelatedVlan int) *config.Config {
		return &config.Config{
			Interfaces: config.InterfacesConfig{
				Interfaces: map[string]*config.InterfaceConfig{
					"ge-0/0/1": {
						Name:        "ge-0/0/1",
						VlanTagging: true,
						Units: map[int]*config.InterfaceUnit{
							0:  {Number: 0, VlanID: 100},
							5:  {Number: 5, VlanID: unit5Vlan},
							80: {Number: 80, VlanID: 5},
						},
					},
					"ge-0/0/9": {
						Name:        "ge-0/0/9",
						VlanTagging: true,
						Units: map[int]*config.InterfaceUnit{
							1: {Number: 1, VlanID: unrelatedVlan},
						},
					},
				},
			},
			Services: config.ServicesConfig{
				RPM: &config.RPMConfig{Probes: map[string]*config.RPMProbe{
					"WAN": {Name: "WAN", Tests: map[string]*config.RPMTest{
						"u0":  {Name: "u0", Target: "192.0.2.1", NextHop: "10.0.0.1", DestinationInterface: "ge-0/0/1.0", TestInterval: 3600},
						"u5":  {Name: "u5", Target: "192.0.2.2", NextHop: "10.0.0.2", DestinationInterface: "ge-0/0/1.5", TestInterval: 3600},
						"u80": {Name: "u80", Target: "192.0.2.3", NextHop: "10.0.0.3", DestinationInterface: "ge-0/0/1.80", TestInterval: 3600},
					}},
				}},
			},
		}
	}

	ctx, cancel := context.WithCancel(context.Background())
	var applied [][]routing.ProbePin
	d := &Daemon{
		rpm:                rpm.New(),
		daemonCtx:          ctx,
		probePinRetryEvery: time.Hour,
		probePinApply: func(pins []routing.ProbePin) map[string]error {
			cp := make([]routing.ProbePin, len(pins))
			copy(cp, pins)
			applied = append(applied, cp)
			return nil
		},
	}
	defer func() {
		cancel()
		d.stopPinRetryLoop()
		d.rpm.StopAll()
	}()

	cfg1 := makeCfg(80, 11)
	if !d.reconcileRPM(cfg1) {
		t.Fatal("initial reconcile must apply")
	}
	if len(applied) != 1 {
		t.Fatalf("apply calls = %d, want 1", len(applied))
	}
	wantDevs := map[string]string{
		"WAN/u0":  "ge-0-0-1.100",
		"WAN/u5":  "ge-0-0-1.80",
		"WAN/u80": "ge-0-0-1.5",
	}
	if len(applied[0]) != len(wantDevs) {
		t.Fatalf("initial pin count = %d, want %d (%+v)", len(applied[0]), len(wantDevs), applied[0])
	}
	seen := make(map[string]bool, len(wantDevs))
	for _, pin := range applied[0] {
		want, ok := wantDevs[pin.TestKey]
		if !ok {
			t.Errorf("unexpected pin %s", pin.TestKey)
			continue
		}
		seen[pin.TestKey] = true
		if pin.Interface != want {
			t.Errorf("initial pin %s Interface = %q, want %q", pin.TestKey, pin.Interface, want)
		}
	}
	for k := range wantDevs {
		if !seen[k] {
			t.Errorf("missing expected pin %s", k)
		}
	}
	// Fail-on-revert: verify d.rpm itself received cfg via SetConfigAndRethMap
	// (reverting to SetRethMap drops cfg and resolves ge-0/0/1.5 -> ge-0-0-1.5
	// and ge-0/0/1.0 -> ge-0-0-1).
	for ref, want := range map[string]string{
		"ge-0/0/1.0":  "ge-0-0-1.100",
		"ge-0/0/1.5":  "ge-0-0-1.80",
		"ge-0/0/1.80": "ge-0-0-1.5",
		"ge-0/0/9.1":  "ge-0-0-9.11",
	} {
		if got := d.rpm.ResolveDestinationInterface(ref); got != want {
			t.Fatalf("initial d.rpm.ResolveDestinationInterface(%q) = %q, want %q (#19339)", ref, got, want)
		}
	}

	// Unrelated unit vlan-id edit must stay hash-gated (no probe restart),
	// while updating both d.rpmCfg and d.rpm's cfg snapshot.
	cfgUnrelated := makeCfg(80, 22)
	if d.reconcileRPM(cfgUnrelated) {
		t.Fatal("unrelated interface vlan-id edit must not re-apply RPM")
	}
	if d.rpmCfg != cfgUnrelated {
		t.Fatal("d.rpmCfg was not refreshed on unchanged-hash reconcile")
	}
	if got := d.rpm.ResolveDestinationInterface("ge-0/0/9.1"); got != "ge-0-0-9.22" {
		t.Fatalf("unchanged-hash d.rpm.ResolveDestinationInterface(ge-0/0/9.1) = %q, want ge-0-0-9.22", got)
	}

	// Editing unit 5 vlan-id (80 -> 90) without changing services rpm MUST
	// re-open the hash gate, reprogram the pin onto ge-0-0-1.90, and update
	// d.rpm's cfg snapshot.
	cfgUpdated := makeCfg(90, 22)
	if !d.reconcileRPM(cfgUpdated) {
		t.Fatal("editing probed unit's vlan-id must re-apply RPM (#19339)")
	}
	if d.rpmCfg != cfgUpdated {
		t.Fatal("d.rpmCfg was not updated after vlan-id edit")
	}
	if got := d.rpm.ResolveDestinationInterface("ge-0/0/1.5"); got != "ge-0-0-1.90" {
		t.Fatalf("updated d.rpm.ResolveDestinationInterface(ge-0/0/1.5) = %q, want ge-0-0-1.90", got)
	}
	if len(applied) != 2 {
		t.Fatalf("apply calls after vlan-id edit = %d, want 2", len(applied))
	}
	if len(applied[1]) != len(wantDevs) {
		t.Fatalf("updated pin count = %d, want %d", len(applied[1]), len(wantDevs))
	}
	foundU5 := false
	for _, pin := range applied[1] {
		if pin.TestKey == "WAN/u5" {
			foundU5 = true
			if pin.Interface != "ge-0-0-1.90" {
				t.Fatalf("updated pin WAN/u5 Interface = %q, want ge-0-0-1.90", pin.Interface)
			}
		}
	}
	if !foundU5 {
		t.Fatal("updated pin set missing WAN/u5")
	}

	// Explicit IPv6 link-local %zone targets (both raw and %25-escaped HTTP URL,
	// with empty DestinationInterface) must also change rpmConfigHash when their
	// unit's vlan-id changes, and stay equal on unrelated vlan-id edits.
	for _, tc := range []struct {
		name      string
		probeType string
		target    string
	}{
		{"bare link-local %zone", "icmp-ping", "fe80::1%ge-0/0/1.5"},
		{"http-get URL %25 zone", "http-get", "http://[fe80::1%25ge-0/0/1.5]/hb"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rpmCfg := &config.RPMConfig{Probes: map[string]*config.RPMProbe{
				"WAN": {Name: "WAN", Tests: map[string]*config.RPMTest{
					"ll": {Name: "ll", ProbeType: tc.probeType, Target: tc.target, TestInterval: 3600},
				}},
			}}
			hBefore := rpmConfigHash(rpmCfg, cfg1.RethToPhysical(), cfg1)
			hUnrelated := rpmConfigHash(rpmCfg, cfgUnrelated.RethToPhysical(), cfgUnrelated)
			hUpdated := rpmConfigHash(rpmCfg, cfgUpdated.RethToPhysical(), cfgUpdated)
			if hBefore != hUnrelated {
				t.Fatalf("unrelated unit vlan-id changed rpmConfigHash for %s", tc.name)
			}
			if hBefore == hUpdated {
				t.Fatalf("probed explicit %%zone unit vlan-id edit did not change rpmConfigHash for %s", tc.name)
			}
		})
	}
}

// TestReconcileRPMRethTaggedUnitFailoverAndRemoteOnly7173_19339 pins #19339
// across HA RETH tagged-unit lifecycle transitions:
//  1. RG1 primary -> RETH tagged units (unit 0 vlan-id 100, unit 5 vlan-id 80)
//     pin onto <member>.100 / <member>.80 and update d.rpm.
//  2. RG1 demotion -> RETH-bound probes are gated off (0 pins, 0 results).
//  3. RG1 re-promotion + member remap + vlan-id edit -> pins reprogram onto
//     the new local member's VLAN netdevs (<newMember>.100 / <newMember>.90).
//  4. Remote-only RETH (#7173 fail-closed) -> unresolved reth1.80 / reth1.100
//     never collapse to empty/wrong device and hold via PinInstallFailureCount.
func TestReconcileRPMRethTaggedUnitFailoverAndRemoteOnly7173_19339(t *testing.T) {
	makeClusterCfg := func(localMember string, unit5Vlan int) *config.Config {
		ifaces := map[string]*config.InterfaceConfig{
			"reth0": {
				Name:            "reth0",
				RedundancyGroup: 1,
				VlanTagging:     true,
				Units: map[int]*config.InterfaceUnit{
					0: {Number: 0, VlanID: 100},
					5: {Number: 5, VlanID: unit5Vlan},
				},
			},
			// Remote-only RETH: no local member stanza (rethMap miss, #7173).
			"reth1": {
				Name:        "reth1",
				VlanTagging: true,
				Units: map[int]*config.InterfaceUnit{
					0: {Number: 0, VlanID: 100},
					5: {Number: 5, VlanID: 80},
				},
			},
		}
		if localMember != "" {
			ifaces[localMember] = &config.InterfaceConfig{
				Name:            localMember,
				RedundantParent: "reth0",
			}
		}
		return &config.Config{
			Chassis: config.ChassisConfig{
				Cluster: &config.ClusterConfig{
					ClusterID: 1,
					RethCount: 2,
					RedundancyGroups: []*config.RedundancyGroup{
						{ID: 0, NodePriorities: map[int]int{0: 200, 1: 100}},
						{ID: 1, NodePriorities: map[int]int{0: 200, 1: 100}},
					},
				},
			},
			Interfaces: config.InterfacesConfig{Interfaces: ifaces},
			Services: config.ServicesConfig{
				RPM: &config.RPMConfig{Probes: map[string]*config.RPMProbe{
					"WAN": {Name: "WAN", Tests: map[string]*config.RPMTest{
						"r0": {Name: "r0", Target: "192.0.2.1", NextHop: "10.0.0.1", DestinationInterface: "reth0.0", TestInterval: 3600},
						"r5": {Name: "r5", Target: "192.0.2.2", NextHop: "10.0.0.2", DestinationInterface: "reth0.5", TestInterval: 3600},
					}},
				}},
			},
		}
	}

	cfg := makeClusterCfg("ge-0/0/2", 80)
	cm := cluster.NewManager(0, 1)
	cm.UpdateConfig(cfg.Chassis.Cluster)
	cm.SetRGReady(0, true, nil)
	cm.SetRGReady(1, true, nil)
	cm.SetGroupStateForTesting(0, cluster.StatePrimary)
	cm.SetGroupStateForTesting(1, cluster.StatePrimary)

	ctx, cancel := context.WithCancel(context.Background())
	var applied [][]routing.ProbePin
	d := &Daemon{
		cluster:            cm,
		rpm:                rpm.New(),
		daemonCtx:          ctx,
		probePinRetryEvery: time.Hour,
		probePinEgressStateFn: func(name string) probePinEgressState {
			if strings.HasPrefix(name, "reth") {
				return probePinEgressUnknown // #7173: missing link stays unknown/held
			}
			return probePinEgressUp
		},
		probePinApply: func(pins []routing.ProbePin) map[string]error {
			cp := make([]routing.ProbePin, len(pins))
			copy(cp, pins)
			applied = append(applied, cp)
			var failed map[string]error
			for _, pin := range pins {
				if strings.HasPrefix(pin.Interface, "reth") {
					if failed == nil {
						failed = make(map[string]error)
					}
					failed[pin.TestKey] = fmt.Errorf("link %q not found: %w", pin.Interface, unix.ENODEV)
				}
			}
			return failed
		},
	}
	defer func() {
		cancel()
		d.stopPinRetryLoop()
		d.rpm.StopAll()
	}()

	// 1. RG1 primary: pins resolve through local member ge-0/0/2 with unit.VlanID.
	if !d.reconcileRPM(cfg) {
		t.Fatal("initial primary reconcile must apply")
	}
	if len(applied) != 1 || len(applied[0]) != 2 {
		t.Fatalf("primary applied pins = %+v, want 1 apply with 2 pins", applied)
	}
	for _, pin := range applied[0] {
		want := map[string]string{"WAN/r0": "ge-0-0-2.100", "WAN/r5": "ge-0-0-2.80"}[pin.TestKey]
		if pin.Interface != want {
			t.Fatalf("primary pin %s Interface = %q, want %q", pin.TestKey, pin.Interface, want)
		}
	}
	if got := d.rpm.ResolveDestinationInterface("reth0.5"); got != "ge-0-0-2.80" {
		t.Fatalf("d.rpm.ResolveDestinationInterface(reth0.5) = %q, want ge-0-0-2.80", got)
	}

	// 2. RG1 demotion: RETH-bound tagged probes are gated off.
	cm.SetGroupStateForTesting(1, cluster.StateSecondary)
	if !d.reconcileRPMForHATransition(cfg) {
		t.Fatal("RG1 demotion must re-apply (gate off RETH probes)")
	}
	if len(applied[len(applied)-1]) != 0 {
		t.Fatalf("demoted pins = %+v, want 0", applied[len(applied)-1])
	}
	if res := d.rpm.Results(); len(res) != 0 {
		t.Fatalf("demoted RPM results = %+v, want 0", res)
	}

	// 3. RG1 re-promotion with remapped RETH member ge-0/0/6 and edited vlan-id 90.
	cm.SetGroupStateForTesting(1, cluster.StatePrimary)
	cfgRemapped := makeClusterCfg("ge-0/0/6", 90)
	if !d.reconcileRPMForHATransition(cfgRemapped) {
		t.Fatal("RG1 re-promotion must re-apply")
	}
	last := applied[len(applied)-1]
	if len(last) != 2 {
		t.Fatalf("re-promoted pin count = %d, want 2", len(last))
	}
	for _, pin := range last {
		want := map[string]string{"WAN/r0": "ge-0-0-6.100", "WAN/r5": "ge-0-0-6.90"}[pin.TestKey]
		if pin.Interface != want {
			t.Fatalf("re-promoted pin %s Interface = %q, want %q", pin.TestKey, pin.Interface, want)
		}
	}
	if got := d.rpm.ResolveDestinationInterface("reth0.5"); got != "ge-0-0-6.90" {
		t.Fatalf("re-promoted d.rpm.ResolveDestinationInterface(reth0.5) = %q, want ge-0-0-6.90", got)
	}

	// 4. Remote-only RETH (#7173 fail-closed): reth1 has no local physical
	// member, so pins stay on unresolved reth1.100 / reth1.80, fail with
	// ENODEV, and hold via PinInstallFailureCount == 2.
	cfgRemote := makeClusterCfg("ge-0/0/6", 90)
	cfgRemote.Services.RPM = &config.RPMConfig{Probes: map[string]*config.RPMProbe{
		"REMOTE": {Name: "REMOTE", Tests: map[string]*config.RPMTest{
			"r0": {Name: "r0", Target: "198.51.100.1", NextHop: "10.0.1.1", DestinationInterface: "reth1.0", TestInterval: 3600},
			"r5": {Name: "r5", Target: "198.51.100.2", NextHop: "10.0.1.2", DestinationInterface: "reth1.5", TestInterval: 3600},
		}},
	}}
	if !d.reconcileRPM(cfgRemote) {
		t.Fatal("remote-only RETH reconcile must apply")
	}
	remotePins := applied[len(applied)-1]
	if len(remotePins) != 2 {
		t.Fatalf("remote-only pin count = %d, want 2", len(remotePins))
	}
	for _, pin := range remotePins {
		want := map[string]string{"REMOTE/r0": "reth1.100", "REMOTE/r5": "reth1.80"}[pin.TestKey]
		if pin.Interface != want {
			t.Fatalf("remote-only pin %s Interface = %q, want %q (#7173)", pin.TestKey, pin.Interface, want)
		}
	}
	if got := d.rpm.PinInstallFailureCount(); got != 2 {
		t.Fatalf("remote-only RETH PinInstallFailureCount = %d, want 2 (#7173 fail-closed)", got)
	}
}

// rpmPinnedTestConfig returns a config whose single test carries a
// next-hop pin (so BuildProbePins yields one pin).
func rpmPinnedTestConfig() *config.Config {
	cfg := &config.Config{}
	cfg.Services.RPM = &config.RPMConfig{Probes: map[string]*config.RPMProbe{
		"WAN": {Name: "WAN", Tests: map[string]*config.RPMTest{
			"t": {Name: "t", Target: "192.0.2.1", NextHop: "10.0.0.1",
				DestinationInterface: "ge-0/0/2", TestInterval: 3600},
		}},
	}}
	return cfg
}

// TestReconcileRPMPinFailureRetry is the #1895 daemon-side contract:
// pin install failures are threaded into the RPM manager, hash-gated
// reconciles retry ONLY the pin install (no probe restart), and the
// retry stops once the install recovers.
func TestReconcileRPMPinFailureRetry(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var calls int
	retFailed := map[string]error{"WAN/t": fmt.Errorf("egress interface missing")}
	d := &Daemon{rpm: rpm.New(), daemonCtx: ctx, probePinEgressStateFn: func(string) probePinEgressState { return probePinEgressUp }}
	d.probePinApply = func(pins []routing.ProbePin) map[string]error {
		calls++
		if len(pins) != 1 || pins[0].TestKey != "WAN/t" {
			t.Fatalf("unexpected pins: %+v", pins)
		}
		// Codex PR #1899 r1 MAJOR-1: while the band is being
		// cleared-and-reprogrammed, every pin must already be held
		// (pre-marked) so a live probe cannot race the reprogram and
		// false-PASS through the main table.
		if got := d.rpm.PinInstallFailureCount(); got != len(pins) {
			t.Fatalf("pins not pre-held during reprogram: count = %d, want %d", got, len(pins))
		}
		return retFailed
	}
	defer d.rpm.StopAll()

	cfg := rpmPinnedTestConfig()
	if !d.reconcileRPM(cfg) {
		t.Fatal("first reconcile must apply")
	}
	if calls != 1 {
		t.Fatalf("pin apply calls = %d, want 1", calls)
	}
	if got := d.rpm.PinInstallFailureCount(); got != 1 {
		t.Fatalf("failure not threaded into rpm manager: count = %d, want 1", got)
	}

	// Hash-gated call: no probe re-apply, but the failed pin install
	// is retried.
	if d.reconcileRPM(cfg) {
		t.Fatal("identical config must stay hash-gated while pins retry")
	}
	if calls != 2 {
		t.Fatalf("pin apply calls = %d, want 2 (retry under unchanged hash)", calls)
	}
	if got := d.rpm.PinInstallFailureCount(); got != 1 {
		t.Fatalf("still-failed retry must keep the failure: count = %d", got)
	}

	// Recovery: the next gated call retries, succeeds, clears the
	// manager state, and stops retrying afterwards.
	retFailed = nil
	if d.reconcileRPM(cfg) {
		t.Fatal("recovery retry must not count as a probe re-apply")
	}
	if calls != 3 {
		t.Fatalf("pin apply calls = %d, want 3", calls)
	}
	if got := d.rpm.PinInstallFailureCount(); got != 0 {
		t.Fatalf("recovered pins must clear the failure: count = %d", got)
	}
	if d.reconcileRPM(cfg); calls != 3 {
		t.Fatalf("pin apply calls = %d, want 3 (no retry once recovered)", calls)
	}
}

// TestReconcileRPMNoInstallerHoldsPinnedTests: next-hop pins configured but
// no routing manager to install them; with the egress admin-down, every pin
// must still be marked failed and held. Marks alone would otherwise send
// marked-but-unbacked probes through the main table after a later link-up
// (Codex PR #1899 r1 MAJOR-2).
func TestReconcileRPMNoInstallerHoldsPinnedTests(t *testing.T) {
	d := &Daemon{rpm: rpm.New(), daemonCtx: context.Background(),
		probePinEgressStateFn: func(string) probePinEgressState { return probePinEgressDown }}
	defer d.rpm.StopAll()

	if !d.reconcileRPM(rpmPinnedTestConfig()) {
		t.Fatal("first reconcile must apply")
	}
	if got := d.rpm.PinInstallFailureCount(); got != 1 {
		t.Fatalf("pinned test without installer must be held: count = %d, want 1", got)
	}
	// Unpinned configs never report installer failures.
	if !d.reconcileRPM(rpmTestConfig("192.0.2.9")) {
		t.Fatal("config change must re-apply")
	}
	if got := d.rpm.PinInstallFailureCount(); got != 0 {
		t.Fatalf("unpinned config must clear held pins: count = %d", got)
	}
	// Removing RPM entirely releases everything (Codex r3: the
	// no-installer path shares the hold-then-publish-after-Apply
	// ordering, so removal cannot leave stale holds — or release an
	// old hold before the old goroutines are drained).
	if !d.reconcileRPM(rpmPinnedTestConfig()) {
		t.Fatal("pinned config must re-apply")
	}
	if !d.reconcileRPM(&config.Config{}) {
		t.Fatal("RPM removal must re-apply")
	}
	if got := d.rpm.PinInstallFailureCount(); got != 0 {
		t.Fatalf("RPM removal must clear held pins: count = %d", got)
	}
}

// rpmTwoPinConfig returns a config with two pinned tests.
func rpmTwoPinConfig() *config.Config {
	cfg := &config.Config{}
	cfg.Services.RPM = &config.RPMConfig{Probes: map[string]*config.RPMProbe{
		"WAN": {Name: "WAN", Tests: map[string]*config.RPMTest{
			"a": {Name: "a", Target: "192.0.2.1", NextHop: "10.0.0.1",
				DestinationInterface: "ge-0/0/1", TestInterval: 3600},
			"b": {Name: "b", Target: "192.0.2.2", NextHop: "10.0.1.1",
				DestinationInterface: "ge-0/0/2", TestInterval: 3600},
		}},
	}}
	return cfg
}

// TestReconcileRPMFullApplyHoldsUnionOfOldAndNewPins: on a config
// change, the band reprogram must run with BOTH the old (live) pinned
// tests and the new pin set held — a removed/reordered old pin's live
// goroutine must not send against the band in flux (Codex PR #1899
// r2) — and the real results must only be published after rpm.Apply.
func TestReconcileRPMFullApplyHoldsUnionOfOldAndNewPins(t *testing.T) {
	var heldAtInstall []int
	d := &Daemon{rpm: rpm.New(), daemonCtx: context.Background()}
	d.probePinApply = func(pins []routing.ProbePin) map[string]error {
		heldAtInstall = append(heldAtInstall, d.rpm.PinInstallFailureCount())
		return nil
	}
	defer d.rpm.StopAll()

	// First apply: no live marks yet — hold covers the 2 new pins.
	if !d.reconcileRPM(rpmTwoPinConfig()) {
		t.Fatal("first reconcile must apply")
	}
	// Config change drops WAN/a: the hold must cover the union of the
	// 2 live old pins and the 1 surviving new pin = 2 keys.
	one := rpmTwoPinConfig()
	delete(one.Services.RPM.Probes["WAN"].Tests, "a")
	if !d.reconcileRPM(one) {
		t.Fatal("changed config must re-apply")
	}
	want := []int{2, 2} // first apply: 2 new; second: union{a,b}∪{b} = 2
	if len(heldAtInstall) != 2 || heldAtInstall[0] != want[0] || heldAtInstall[1] != want[1] {
		t.Fatalf("held counts at install time = %v, want %v", heldAtInstall, want)
	}
	// All installs succeeded: published results clear every hold.
	if got := d.rpm.PinInstallFailureCount(); got != 0 {
		t.Fatalf("holds not released after publish: count = %d", got)
	}
}

// TestProbePinPeriodicRetryRecoversWithoutCommit is the #1895 AGY-fold
// contract: a pin that fails at apply time (boot ordering — egress
// link not yet up) recovers via the slow periodic retry loop with NO
// commit and NO RG transition, and the loop stops once every pin is
// installed.
func TestProbePinPeriodicRetryRecoversWithoutCommit(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var mu sync.Mutex
	linkUp := false
	calls := 0
	d := &Daemon{rpm: rpm.New(), daemonCtx: ctx, probePinRetryEvery: 5 * time.Millisecond,
		probePinEgressStateFn: func(string) probePinEgressState { return probePinEgressUp }}
	d.probePinApply = func(pins []routing.ProbePin) map[string]error {
		mu.Lock()
		defer mu.Unlock()
		calls++
		if !linkUp {
			return map[string]error{pins[0].TestKey: fmt.Errorf("egress interface missing")}
		}
		return nil
	}
	defer d.rpm.StopAll()

	if !d.reconcileRPM(rpmPinnedTestConfig()) {
		t.Fatal("first reconcile must apply")
	}
	if got := d.rpm.PinInstallFailureCount(); got != 1 {
		t.Fatalf("pin must be held after failed apply: count = %d", got)
	}

	// The "link appears" with no further reconcileRPM calls: the
	// periodic loop must recover the pin on its own.
	mu.Lock()
	linkUp = true
	mu.Unlock()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) && d.rpm.PinInstallFailureCount() != 0 {
		time.Sleep(2 * time.Millisecond)
	}
	if got := d.rpm.PinInstallFailureCount(); got != 0 {
		t.Fatalf("periodic retry did not recover the pin without a commit: count = %d", got)
	}

	// The loop stops once recovered: no further installer calls.
	mu.Lock()
	settled := calls
	mu.Unlock()
	time.Sleep(50 * time.Millisecond)
	mu.Lock()
	final := calls
	mu.Unlock()
	if final != settled {
		t.Fatalf("retry loop kept running after recovery: %d -> %d installer calls", settled, final)
	}
	d.rpmMu.Lock()
	active := d.rpmPinRetryActive
	d.rpmMu.Unlock()
	if active {
		t.Fatal("rpmPinRetryActive still set after recovery")
	}
}

// TestReconcileRPMDetectsMissingKernelPinWithoutHashChange12088 pins the
// reported kernel drift: a successful initial install followed by route loss
// must be held on an unchanged config hash, before the periodic reinstall.
func TestReconcileRPMDetectsMissingKernelPinWithoutHashChange12088(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	d := &Daemon{
		rpm:                   rpm.New(),
		daemonCtx:             ctx,
		probePinRetryEvery:    time.Hour,
		probePinEgressStateFn: func(string) probePinEgressState { return probePinEgressUp },
	}
	defer d.rpm.StopAll()
	defer d.stopPinRetryLoop()

	var mu sync.Mutex
	routePresent := false
	var applyCalls int
	d.probePinApply = func([]routing.ProbePin) map[string]error {
		mu.Lock()
		defer mu.Unlock()
		applyCalls++
		routePresent = true
		return nil
	}
	d.probePinVerify = func(pins []routing.ProbePin) map[string]error {
		if len(pins) != 1 || pins[0].TestKey != "WAN/t" {
			t.Fatalf("unexpected pins: %+v", pins)
		}
		mu.Lock()
		defer mu.Unlock()
		if routePresent {
			return nil
		}
		return map[string]error{"WAN/t": fmt.Errorf("pinned route missing")}
	}

	cfg := rpmPinnedTestConfig()
	if !d.reconcileRPM(cfg) {
		t.Fatal("first reconcile must apply")
	}
	if got := d.rpm.PinInstallFailureCount(); got != 0 {
		t.Fatalf("initially installed pin is held: failures=%d", got)
	}
	mu.Lock()
	routePresent = false // emulate the kernel deleting the table route
	mu.Unlock()
	if d.reconcileRPM(cfg) {
		t.Fatal("unchanged RPM hash must not restart probes")
	}
	if got := d.rpm.PinInstallFailureCount(); got != 1 {
		t.Fatalf("missing route was not held after unchanged-hash reconcile: failures=%d", got)
	}
	mu.Lock()
	gotApplyCalls := applyCalls
	mu.Unlock()
	if gotApplyCalls != 1 {
		t.Fatalf("drift detection reinstalled before retry interval: apply calls=%d, want 1", gotApplyCalls)
	}
}
func TestReadbackRecoveryRetiresInstallerFailureHistory12088(t *testing.T) {
	// Astra R5-confirmation M1: healthy readback must retire historical
	// installer failures, or a later independent drift triggers an
	// immediate full-band retry off stale history.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	d := &Daemon{
		rpm:                   rpm.New(),
		daemonCtx:             ctx,
		probePinRetryEvery:    time.Hour,
		probePinEgressStateFn: func(string) probePinEgressState { return probePinEgressUp },
	}
	defer d.rpm.StopAll()
	defer d.stopPinRetryLoop()

	var mu sync.Mutex
	routePresent := false
	installFails := true
	var applyCalls int
	d.probePinApply = func([]routing.ProbePin) map[string]error {
		mu.Lock()
		defer mu.Unlock()
		applyCalls++
		if installFails {
			return map[string]error{"WAN/t": fmt.Errorf("installer refused")}
		}
		routePresent = true
		return nil
	}
	d.probePinVerify = func(pins []routing.ProbePin) map[string]error {
		mu.Lock()
		defer mu.Unlock()
		if routePresent {
			return nil
		}
		return map[string]error{"WAN/t": fmt.Errorf("pinned route missing")}
	}

	cfg := rpmPinnedTestConfig()
	if !d.reconcileRPM(cfg) {
		t.Fatal("first reconcile must apply")
	}
	if got := len(d.rpmPinInstallFailures); got != 1 {
		t.Fatalf("failed install must record history: got %d", got)
	}
	// Repair externally: install now succeeds and the kernel pin is healthy.
	mu.Lock()
	installFails = false
	routePresent = true
	mu.Unlock()
	d.verifyProbePinsLocked(routing.BuildProbePins(cfg.Services.RPM, nil, cfg))
	if got := len(d.rpmPinInstallFailures); got != 0 {
		t.Fatalf("healthy readback must retire installer history: got %d", got)
	}
	// Later independent drift: kernel deletes the route; unchanged-hash
	// reconcile must publish the hold WITHOUT an immediate reinstall.
	mu.Lock()
	routePresent = false
	applyBefore := applyCalls
	mu.Unlock()
	if d.reconcileRPM(cfg) {
		t.Fatal("unchanged RPM hash must not restart probes")
	}
	if got := d.rpm.PinInstallFailureCount(); got != 1 {
		t.Fatalf("drift must hold: failures=%d", got)
	}
	mu.Lock()
	defer mu.Unlock()
	if applyCalls != applyBefore {
		t.Fatalf("drift reinstalled off stale history: apply calls %d -> %d", applyBefore, applyCalls)
	}
}

func TestProbePinFailuresReleaseOnlyOnAdminDownEgress12088(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	var stateMu sync.Mutex
	egressState := probePinEgressUp
	egressLookup := func(string) probePinEgressState {
		stateMu.Lock()
		defer stateMu.Unlock()
		return egressState
	}
	setEgressUp := func(up bool) {
		stateMu.Lock()
		if up {
			egressState = probePinEgressUp
		} else {
			egressState = probePinEgressDown
		}
		stateMu.Unlock()
	}
	d := &Daemon{
		rpm:                   rpm.New(),
		daemonCtx:             ctx,
		probePinRetryEvery:    time.Hour,
		probePinEgressStateFn: egressLookup,
	}
	d.probePinApply = func([]routing.ProbePin) map[string]error {
		return nil // Apply succeeds; this test isolates the verify-path filter.
	}
	d.probePinVerify = func(pins []routing.ProbePin) map[string]error {
		return map[string]error{pins[0].TestKey: fmt.Errorf("pinned route missing")}
	}
	defer func() {
		cancel()
		d.stopPinRetryLoop()
		d.rpm.StopAll()
	}()

	cfg := rpmPinnedTestConfig()
	if !d.reconcileRPM(cfg) {
		t.Fatal("initial reconcile must apply")
	}
	if got := d.rpm.PinInstallFailureCount(); got != 1 {
		t.Fatalf("missing pin on admin-up egress must hold: failures=%d", got)
	}
	setEgressUp(false)
	if d.reconcileRPM(cfg) {
		t.Fatal("unchanged RPM hash must not restart probes")
	}
	if got := d.rpm.PinInstallFailureCount(); got != 0 {
		t.Fatalf("admin-down egress must not hold the test: failures=%d", got)
	}
	setEgressUp(true)
	if d.reconcileRPM(cfg) {
		t.Fatal("unchanged RPM hash must not restart probes")
	}
	if got := d.rpm.PinInstallFailureCount(); got != 1 {
		t.Fatalf("missing pin after admin-up must hold again: failures=%d", got)
	}
}

func TestProbePinFailuresHoldMissingEgress12088(t *testing.T) {
	missingName := fmt.Sprintf("xpf%d", os.Getpid())
	if _, err := netlink.LinkByName(missingName); err == nil {
		t.Skipf("test egress %q unexpectedly exists", missingName)
	}
	manager := rpm.New()
	defer manager.StopAll()
	d := &Daemon{rpm: manager}
	if state := d.probePinEgressStateForName(missingName); state != probePinEgressUnknown {
		t.Fatalf("missing egress state = %v, want unknown", state)
	}
	pins := routing.BuildProbePins(rpmPinnedTestConfig().Services.RPM, nil, nil)
	if len(pins) != 1 {
		t.Fatalf("built pins = %d, want 1", len(pins))
	}
	pins[0].Interface = missingName
	failed := map[string]error{pins[0].TestKey: fmt.Errorf("pinned route missing")}
	held := d.probePinFailuresExceptAdminDownEgress(pins, failed)
	manager.SetPinInstallResults(held)
	if got := manager.PinInstallFailureCount(); got != 1 {
		t.Fatalf("missing-egress pin failure gauge count = %d, want 1", got)
	}

	// A transient LinkByName error is the same unknown state and also
	// must not release the pin hold.
	d.probePinEgressStateFn = func(string) probePinEgressState { return probePinEgressUnknown }
	held = d.probePinFailuresExceptAdminDownEgress(pins, failed)
	manager.SetPinInstallResults(held)
	if got := manager.PinInstallFailureCount(); got != 1 {
		t.Fatalf("unreadable-egress pin failure gauge count = %d, want 1", got)
	}

	// A confirmed existing-but-admin-down egress is the only state that
	// releases the hold, because its bound probes can report ENETUNREACH.
	d.probePinEgressStateFn = func(string) probePinEgressState { return probePinEgressDown }
	held = d.probePinFailuresExceptAdminDownEgress(pins, failed)
	manager.SetPinInstallResults(held)
	if got := manager.PinInstallFailureCount(); got != 0 {
		t.Fatalf("admin-down egress pin failure gauge count = %d, want 0", got)
	}
}

// TestProbePinRetryLoopResubscribesAndResyncsOnClosedSubscriptions12088
// protects the close-channel recovery path: the loop must not panic or spin,
// must establish fresh link and address subscriptions, and must verify all
// pins after the subscription gap. The first successful subscriptions must
// not verify pins; the restored link subscribe must. It distinguishes
// restore-time verify from lifetime-end verify: a verify that only fires
// when a lifetime ends (before the backoff window, against the dead socket,
// or on subscribe failure) does not catch pin drift while the socket is down.
// The gate holds the restored (second) link subscription inside Subscribe
// until the test asserts that no initial or pre-restore verify ran, then
// requires a verify while the restored subscription is live.
func TestProbePinRetryLoopResubscribesAndResyncsOnClosedSubscriptions12088(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cfg := rpmPinnedTestConfig()
	var linkSubscriptions, addrSubscriptions, verifyCalls atomic.Int32
	// restoredLinkEntered fires when the restored (2nd) link subscribe
	// starts; restoredLinkGate holds it inside Subscribe, so no live
	// restored socket exists yet and OnGap cannot have fired for it.
	restoredLinkEntered := make(chan struct{})
	restoredLinkGate := make(chan struct{})
	var restoredOnce sync.Once
	// The address fake never closes its channel, so its initial
	// successful subscribe must not trigger a pin verify.
	d := &Daemon{
		rpm:                   rpm.New(),
		daemonCtx:             ctx,
		rpmEffective:          cfg.Services.RPM,
		probePinRetryEvery:    time.Hour,
		probePinResubBackoff:  time.Millisecond,
		probePinEgressStateFn: func(string) probePinEgressState { return probePinEgressUp },
		probePinVerify: func([]routing.ProbePin) map[string]error {
			verifyCalls.Add(1)
			return nil
		},
		probePinLinkSubscribe: func(ch chan<- netlink.LinkUpdate, _ <-chan struct{}, _ func(error)) error {
			switch linkSubscriptions.Add(1) {
			case 1:
				close(ch)
			case 2:
				restoredOnce.Do(func() { close(restoredLinkEntered) })
				<-restoredLinkGate
			}
			return nil
		},
		probePinAddrSubscribe: func(ch chan<- netlink.AddrUpdate, _ <-chan struct{}, _ func(error)) error {
			addrSubscriptions.Add(1)
			return nil
		},
	}
	defer d.rpm.StopAll()

	loopDone := make(chan any, 1)
	go func() {
		defer func() { loopDone <- recover() }()
		d.probePinRetryLoop(ctx)
	}()

	// Wait for the initial subscribes to start. The link channel closes
	// immediately and the restored subscribe is gated below; neither
	// initial OnGap may enqueue a verify.
	if !waitUntil(t, 2*time.Second, func() bool {
		return linkSubscriptions.Load() >= 1 && addrSubscriptions.Load() >= 1
	}) {
		cancel()
		t.Fatalf("initial subscriptions did not settle: link=%d addr=%d verify=%d",
			linkSubscriptions.Load(), addrSubscriptions.Load(), verifyCalls.Load())
	}
	select {
	case <-restoredLinkEntered:
	case <-time.After(2 * time.Second):
		close(restoredLinkGate)
		cancel()
		t.Fatalf("closed link subscription did not resubscribe: link=%d", linkSubscriptions.Load())
	case panicValue := <-loopDone:
		t.Fatalf("probe pin retry loop exited before link resubscribe (panic=%v)", panicValue)
	}
	time.Sleep(100 * time.Millisecond)
	if got := verifyCalls.Load(); got != 0 {
		close(restoredLinkGate)
		cancel()
		t.Fatalf("initial/pre-restore subscription verify count = %d, want 0", got)
	}
	verifyBeforeRestore := verifyCalls.Load()
	time.Sleep(50 * time.Millisecond)
	if got := verifyCalls.Load(); got != verifyBeforeRestore {
		close(restoredLinkGate)
		cancel()
		t.Fatalf("verify ran before restored link subscription was live: before=%d after=%d", verifyBeforeRestore, got)
	}
	select {
	case panicValue := <-loopDone:
		t.Fatalf("probe pin retry loop exited before recovery (panic=%v)", panicValue)
	default:
	}

	// Releasing the restored subscribe makes it succeed; OnGap fires and
	// verify must advance while the restored subscription is still live
	// (its channel is never closed) and before any cancellation.
	close(restoredLinkGate)
	if !waitUntil(t, 2*time.Second, func() bool {
		return verifyCalls.Load() > verifyBeforeRestore
	}) {
		cancel()
		t.Fatalf("no verify while restored link subscription was live: verify=%d want > %d link=%d addr=%d",
			verifyCalls.Load(), verifyBeforeRestore, linkSubscriptions.Load(), addrSubscriptions.Load())
	}
	select {
	case panicValue := <-loopDone:
		t.Fatalf("probe pin retry loop exited while restored subscription was live (panic=%v)", panicValue)
	default:
	}

	cancel()
	select {
	case panicValue := <-loopDone:
		if panicValue != nil {
			t.Fatalf("probe pin retry loop panicked after subscription close: %v", panicValue)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("probe pin retry loop did not exit after cancellation")
	}
	if got := linkSubscriptions.Load(); got < 2 {
		t.Fatalf("link subscription count = %d, want resubscription", got)
	}
	if got := addrSubscriptions.Load(); got < 1 {
		t.Fatalf("address subscription count = %d, want initial subscription", got)
	}
	if got := verifyCalls.Load(); got <= verifyBeforeRestore {
		t.Fatalf("verify calls = %d, want a resync while the restored subscription is live (> %d)", got, verifyBeforeRestore)
	}
}

// TestProbePinRestorationVerifyAfterInitialSubscribeFailure17064 proves
// that a failed first subscribe does not suppress the restoration verify
// when the first successful subscribe eventually arrives.
func TestProbePinRestorationVerifyAfterInitialSubscribeFailure17064(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cfg := rpmPinnedTestConfig()
	var linkSubscriptions, addrSubscriptions, verifyCalls atomic.Int32
	restoredEntered := make(chan struct{})
	restoredGate := make(chan struct{})
	d := &Daemon{
		rpm:                   rpm.New(),
		daemonCtx:             ctx,
		rpmEffective:          cfg.Services.RPM,
		probePinRetryEvery:    time.Hour,
		probePinResubBackoff:  time.Millisecond,
		probePinEgressStateFn: func(string) probePinEgressState { return probePinEgressUp },
		probePinVerify: func([]routing.ProbePin) map[string]error {
			verifyCalls.Add(1)
			return nil
		},
		probePinLinkSubscribe: func(_ chan<- netlink.LinkUpdate, _ <-chan struct{}, _ func(error)) error {
			if linkSubscriptions.Add(1) == 1 {
				return fmt.Errorf("initial subscribe failed")
			}
			close(restoredEntered)
			<-restoredGate
			return nil
		},
		probePinAddrSubscribe: func(_ chan<- netlink.AddrUpdate, _ <-chan struct{}, _ func(error)) error {
			addrSubscriptions.Add(1)
			return nil
		},
	}
	defer d.rpm.StopAll()

	loopDone := make(chan any, 1)
	go func() {
		defer func() { loopDone <- recover() }()
		d.probePinRetryLoop(ctx)
	}()
	select {
	case <-restoredEntered:
	case <-time.After(2 * time.Second):
		close(restoredGate)
		cancel()
		t.Fatalf("successful subscribe after initial failure did not start: link=%d addr=%d",
			linkSubscriptions.Load(), addrSubscriptions.Load())
	case panicValue := <-loopDone:
		t.Fatalf("probe pin retry loop exited before restoration (panic=%v)", panicValue)
	}
	if !waitUntil(t, 2*time.Second, func() bool { return addrSubscriptions.Load() >= 1 }) {
		close(restoredGate)
		cancel()
		t.Fatal("initial address subscription did not start")
	}
	time.Sleep(100 * time.Millisecond)
	if got := verifyCalls.Load(); got != 0 {
		close(restoredGate)
		cancel()
		t.Fatalf("verify ran before first successful link restoration: got=%d want=0", got)
	}

	close(restoredGate)
	if !waitUntil(t, 2*time.Second, func() bool { return verifyCalls.Load() > 0 }) {
		cancel()
		t.Fatalf("successful subscribe after initial failure did not verify pins: link=%d verify=%d",
			linkSubscriptions.Load(), verifyCalls.Load())
	}
	cancel()
	select {
	case panicValue := <-loopDone:
		if panicValue != nil {
			t.Fatalf("probe pin retry loop panicked after restoration: %v", panicValue)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("probe pin retry loop did not exit after cancellation")
	}
}

// TestProbePinRetryLoopNaturalExitStopsLiveSubscriptions17064 is the
// #17064 B1 regression cell: when the pin-retry ticker exits naturally
// (pins removed, so the ticker arm returns without ctx cancellation),
// the live link AND address subscription helpers must exit and their
// netlink sockets must close. The contexts here are never cancelled
// before the assertions, so helper/socket teardown can only come from
// the owner's own exit. On the current head the runSocket helpers
// pass their private done channel as nlWatch OwnerDone, so the
// deferred stopLink/stopAddr calls interrupt live subscriptions, and
// this cell asserts that both fake sockets' done channels close.
func TestProbePinRetryLoopNaturalExitStopsLiveSubscriptions17064(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cfg := rpmPinnedTestConfig()
	var linkSubscriptions, addrSubscriptions atomic.Int32
	var mu sync.Mutex
	var linkDone, addrDone <-chan struct{}
	linkEntered := make(chan struct{})
	addrEntered := make(chan struct{})
	d := &Daemon{
		rpm:                   rpm.New(),
		daemonCtx:             ctx,
		rpmEffective:          cfg.Services.RPM,
		probePinRetryEvery:    5 * time.Millisecond,
		probePinResubBackoff:  time.Millisecond,
		probePinEgressStateFn: func(string) probePinEgressState { return probePinEgressUp },
		probePinVerify: func([]routing.ProbePin) map[string]error {
			return nil
		},
		probePinLinkSubscribe: func(_ chan<- netlink.LinkUpdate, done <-chan struct{}, _ func(error)) error {
			if linkSubscriptions.Add(1) == 1 {
				mu.Lock()
				linkDone = done
				mu.Unlock()
				close(linkEntered)
			}
			return nil
		},
		probePinAddrSubscribe: func(_ chan<- netlink.AddrUpdate, done <-chan struct{}, _ func(error)) error {
			if addrSubscriptions.Add(1) == 1 {
				mu.Lock()
				addrDone = done
				mu.Unlock()
				close(addrEntered)
			}
			return nil
		},
	}
	defer d.rpm.StopAll()

	loopDone := make(chan struct{})
	go func() {
		defer close(loopDone)
		d.probePinRetryLoop(ctx)
	}()

	// Both subscriptions must be LIVE (subscribed, socket open) before
	// the natural exit is triggered.
	for name, entered := range map[string]chan struct{}{"link": linkEntered, "addr": addrEntered} {
		select {
		case <-entered:
		case <-time.After(2 * time.Second):
			t.Fatalf("%s subscription never became live: link=%d addr=%d", name, linkSubscriptions.Load(), addrSubscriptions.Load())
		case <-loopDone:
			t.Fatalf("probe pin retry loop exited before %s subscription was live", name)
		}
	}

	// Trigger the natural ticker exit: pins disappear, so the ticker
	// arm clears the active flag and returns WITHOUT cancelling ctx.
	d.rpmMu.Lock()
	d.rpmEffective = &config.RPMConfig{}
	d.rpmMu.Unlock()

	select {
	case <-loopDone:
	case <-time.After(2 * time.Second):
		t.Fatal("probe pin retry loop did not exit after pins were removed")
	}
	if err := ctx.Err(); err != nil {
		t.Fatalf("ctx was cancelled (%v); this cell requires teardown without ctx cancel", err)
	}

	// The owner has exited: both helpers must have exited and both
	// sockets' done channels must be closed, still without ctx cancel.
	closed := func(done <-chan struct{}) bool {
		if done == nil {
			return false
		}
		select {
		case <-done:
			return true
		default:
			return false
		}
	}
	if !waitUntil(t, 2*time.Second, func() bool {
		mu.Lock()
		defer mu.Unlock()
		return closed(linkDone) && closed(addrDone)
	}) {
		mu.Lock()
		linkClosed, addrClosed := closed(linkDone), closed(addrDone)
		mu.Unlock()
		t.Fatalf("live subscriptions not torn down on natural ticker exit: linkDoneClosed=%v addrDoneClosed=%v link=%d addr=%d ctxErr=%v",
			linkClosed, addrClosed, linkSubscriptions.Load(), addrSubscriptions.Load(), ctx.Err())
	}
	if err := ctx.Err(); err != nil {
		t.Fatalf("ctx was cancelled (%v); teardown must not depend on ctx cancel", err)
	}
}

const probePin12088InnerEnv = "XPF_12088_PROBE_PIN_INNER"

// TestProbePinKernelDriftReconcilesInPrivateNetns12088 exercises the real
// netlink manager and the daemon's unchanged-hash path against kernel link and
// address cleanup. The outer invocation isolates the whole test process so no
// host routes, addresses, or links are touched.
func TestProbePinKernelDriftReconcilesInPrivateNetns12088(t *testing.T) {
	if os.Getenv(probePin12088InnerEnv) == "1" {
		runProbePinKernelDriftInPrivateNetns12088(t)
		return
	}
	unshare, err := exec.LookPath("unshare")
	if err != nil {
		testguard.NetnsUnavailable(t, "netns acceptance skipped: unshare is not available")
	}
	cmd := testguard.ReexecCommand(t, unshare, append(testguard.UnshareFlags("-rn"), os.Args[0], "-test.run",
		"^TestProbePinKernelDriftReconcilesInPrivateNetns12088$", "-test.v")...)
	cmd.Env = append(os.Environ(), probePin12088InnerEnv+"=1")
	out, err := cmd.CombinedOutput()
	t.Logf("private-netns acceptance output:\n%s", out)
	testguard.RequireChildPass(t, "TestProbePinKernelDriftReconcilesInPrivateNetns12088", out, err)
}

func runProbePinKernelDriftInPrivateNetns12088(t *testing.T) {
	const (
		iface = "xpf12088"
		next  = "198.51.100.1"
	)
	loopback, err := netlink.LinkByName("lo")
	if err != nil {
		t.Fatalf("loopback lookup: %v", err)
	}
	if err := netlink.LinkSetUp(loopback); err != nil {
		t.Fatalf("loopback up: %v", err)
	}
	dummy := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: iface}}
	if err := netlink.LinkAdd(dummy); err != nil {
		testguard.NetnsUnavailable(t, "netns acceptance skipped: cannot create dummy interface: %v", err)
	}
	link, err := netlink.LinkByName(iface)
	if err != nil {
		t.Fatalf("created probe interface lookup: %v", err)
	}
	addr, err := netlink.ParseAddr("198.51.100.2/24")
	if err != nil {
		t.Fatalf("parse probe interface address: %v", err)
	}
	if err := netlink.AddrAdd(link, addr); err != nil {
		t.Fatalf("probe interface address add: %v", err)
	}
	if err := netlink.LinkSetUp(link); err != nil {
		t.Fatalf("probe interface up: %v", err)
	}

	rt, err := routing.New()
	if err != nil {
		t.Fatalf("routing.New: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	d := &Daemon{
		rpm:                rpm.New(),
		daemonCtx:          ctx,
		routing:            rt,
		probePinRetryEvery: 1500 * time.Millisecond,
	}
	defer func() {
		cancel()
		d.stopPinRetryLoop()
		d.rpm.StopAll()
		_ = rt.Close()
	}()

	cfg := rpmPinnedTestConfig()
	test := cfg.Services.RPM.Probes["WAN"].Tests["t"]
	test.Target = "127.0.0.1"
	test.NextHop = next
	test.DestinationInterface = iface
	test.TestInterval = 3600
	if !d.reconcileRPM(cfg) {
		t.Fatal("initial pin reconcile did not apply")
	}
	pins := routing.BuildProbePins(cfg.Services.RPM, nil, cfg)
	if len(pins) != 1 {
		t.Fatalf("configured pins = %d, want 1", len(pins))
	}
	if failed := rt.VerifyProbePins(pins); len(failed) != 0 {
		t.Fatalf("initial kernel pin did not verify: %v", failed)
	}
	rulePresent := func() bool {
		rules, err := netlink.RuleList(unix.AF_INET)
		if err != nil {
			t.Fatalf("read kernel rules: %v", err)
		}
		for _, rule := range rules {
			if rule.Priority == pins[0].Priority && rule.Mark == pins[0].Mark &&
				rule.Table == pins[0].Table {
				return true
			}
		}
		return false
	}
	routePresent := func() bool {
		routes, err := netlink.RouteListFiltered(unix.AF_INET,
			&netlink.Route{Table: pins[0].Table}, netlink.RT_FILTER_TABLE)
		if err != nil {
			t.Fatalf("read pinned table: %v", err)
		}
		return len(routes) > 0
	}
	sent := func() int64 {
		for _, result := range d.rpm.Results() {
			if result.ProbeName == "WAN" && result.TestName == "t" {
				return result.TotalSent
			}
		}
		return 0
	}
	waitForProbe := func() {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) && sent() == 0 {
			time.Sleep(10 * time.Millisecond)
		}
		if sent() == 0 {
			t.Fatal("initial pinned loopback probe did not complete")
		}
	}

	waitForEventHold := func(what string) {
		t.Helper()
		deadline := time.Now().Add(500 * time.Millisecond)
		for time.Now().Before(deadline) && d.rpm.PinInstallFailureCount() == 0 {
			time.Sleep(5 * time.Millisecond)
		}
		if got := d.rpm.PinInstallFailureCount(); got != 1 {
			t.Fatalf("%s event did not hold the drifted pin: failures=%d", what, got)
		}
	}
	waitForProbe()
	// Let a healthy monitor tick pass so each following kernel event has a
	// full retry interval in which the held state can be observed.
	time.Sleep(1600 * time.Millisecond)

	assertHeldWithoutProbe := func(what string) int64 {
		t.Helper()
		before := sent()
		if got := d.rpm.PinInstallFailureCount(); got != 1 {
			t.Fatalf("%s: missing kernel route was not held: pin failures=%d", what, got)
		}
		// Restart one immediate RPM cycle while the route is absent. Apply
		// retains SetPinInstallResults; ErrProbeSetup must prevent a send.
		d.rpm.Apply(ctx, cfg.Services.RPM)
		time.Sleep(100 * time.Millisecond)
		if got := sent(); got != before {
			t.Fatalf("%s: probe sent while table-7000 route was absent: %d -> %d",
				what, before, got)
		}
		if routePresent() {
			t.Fatalf("%s: route reinstalled before the retry interval", what)
		}
		return before
	}
	waitForRepair := func(what string) {
		t.Helper()
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			if routePresent() && d.rpm.PinInstallFailureCount() == 0 {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		if !routePresent() {
			t.Fatalf("%s: table-%d route was not restored by one retry interval",
				what, pins[0].Table)
		}
		if got := d.rpm.PinInstallFailureCount(); got != 0 {
			t.Fatalf("%s: pin remained held after route restoration: failures=%d", what, got)
		}
		if failed := rt.VerifyProbePins(pins); len(failed) != 0 {
			t.Fatalf("%s: repaired pin failed readback: %v", what, failed)
		}
	}

	if err := netlink.LinkSetDown(link); err != nil {
		t.Fatalf("egress link down: %v", err)
	}
	if err := netlink.LinkSetUp(link); err != nil {
		t.Fatalf("egress link up: %v", err)
	}
	if !rulePresent() || routePresent() {
		t.Fatal("link bounce did not reproduce rule-survives / table-route-disappears")
	}
	waitForEventHold("link down/up")
	if d.reconcileRPM(cfg) {
		t.Fatal("unchanged-hash link-flap reconcile restarted the probe set")
	}
	assertHeldWithoutProbe("link down/up")
	waitForRepair("link down/up")

	if err := netlink.AddrDel(link, addr); err != nil {
		t.Fatalf("last address removal: %v", err)
	}
	if !rulePresent() || routePresent() {
		t.Fatal("last-address removal did not reproduce rule-survives / table-route-disappears")
	}
	waitForEventHold("address removal")
	if d.reconcileRPM(cfg) {
		t.Fatal("unchanged-hash address-loss reconcile restarted the probe set")
	}
	assertHeldWithoutProbe("last-address removal")
	if err := netlink.AddrAdd(link, addr); err != nil {
		t.Fatalf("last address re-add: %v", err)
	}
	waitForRepair("last-address removal and re-add")
	// An IPv6 pin must read back with the kernel's user-route default metric
	// (IP6_RT_PRIO_USER, 1024), not the IPv4 zero metric.
	const v6Iface = "xpf12088v6"
	v6Dummy := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: v6Iface}}
	if err := netlink.LinkAdd(v6Dummy); err != nil {
		t.Fatalf("create IPv6 probe interface: %v", err)
	}
	v6Link, err := netlink.LinkByName(v6Iface)
	if err != nil {
		t.Fatalf("lookup IPv6 probe interface: %v", err)
	}
	v6Addr, err := netlink.ParseAddr("2001:db8:1::2/64")
	if err != nil {
		t.Fatalf("parse IPv6 probe interface address: %v", err)
	}
	v6Addr.Flags |= unix.IFA_F_NODAD
	if err := netlink.AddrAdd(v6Link, v6Addr); err != nil {
		t.Fatalf("add IPv6 probe interface address: %v", err)
	}
	if err := netlink.LinkSetUp(v6Link); err != nil {
		t.Fatalf("raise IPv6 probe interface: %v", err)
	}
	v6Cfg := rpmPinnedTestConfig()
	v6Test := v6Cfg.Services.RPM.Probes["WAN"].Tests["t"]
	v6Test.Target = "2001:db8:ffff::1"
	v6Test.NextHop = "2001:db8:1::1"
	v6Test.DestinationInterface = v6Iface
	v6Pins := routing.BuildProbePins(v6Cfg.Services.RPM, nil, v6Cfg)
	if failed := rt.ApplyProbePins(v6Pins); len(failed) != 0 {
		t.Fatalf("IPv6 kernel probe pin install failed: %v", failed)
	}
	if failed := rt.VerifyProbePins(v6Pins); len(failed) != 0 {
		t.Fatalf("freshly installed IPv6 kernel probe pin did not verify: %v", failed)
	}
	v6Routes, err := netlink.RouteListFiltered(unix.AF_INET6,
		&netlink.Route{Table: v6Pins[0].Table}, netlink.RT_FILTER_TABLE)
	if err != nil {
		t.Fatalf("read IPv6 probe table: %v", err)
	}
	if len(v6Routes) != 1 || v6Routes[0].Priority != 1024 {
		t.Fatalf("IPv6 probe route = %+v, want one route with kernel metric 1024", v6Routes)
	}
}

const probePinCarrierLoss12088InnerEnv = "XPF_12088_PROBE_PIN_CARRIER_INNER"

// TestProbePinCarrierLossTriggersIPMonFailover12088 proves that an installed
// LINKDOWN pin remains probeable when ignore_routes_with_linkdown=1 adds DEAD:
// actual ICMP loss crosses RPM's successive-loss threshold and reaches the
// ip-monitoring route-overlay actuator instead of holding the test at ErrProbeSetup.
func TestProbePinCarrierLossTriggersIPMonFailover12088(t *testing.T) {
	if os.Getenv(probePinCarrierLoss12088InnerEnv) == "1" {
		runProbePinCarrierLossInPrivateNetns12088(t)
		return
	}
	unshare, err := exec.LookPath("unshare")
	if err != nil {
		testguard.NetnsUnavailable(t, "carrier-loss acceptance skipped: unshare is not available")
	}
	cmd := testguard.ReexecCommand(t, unshare, append(testguard.UnshareFlags("-rn"), os.Args[0], "-test.run",
		"^"+carrierLossTest12088+"$", "-test.v")...)
	cmd.Env = append(os.Environ(), probePinCarrierLoss12088InnerEnv+"=1")
	out, err := cmd.CombinedOutput()
	t.Logf("private-netns carrier-loss output:\n%s", out)
	testguard.RequireChildPass(t, carrierLossTest12088, out, err)
}

const carrierLossTest12088 = "TestProbePinCarrierLossTriggersIPMonFailover12088"

func runProbePinCarrierLossInPrivateNetns12088(t *testing.T) {
	const (
		localName = "xpf12088ca"
		peerName  = "xpf12088cb"
		target    = "198.51.100.3"
		peerAddr  = "198.51.100.2"
		nextHop   = "198.51.100.254"
	)
	for _, path := range []string{
		"/proc/sys/net/ipv4/conf/all/ignore_routes_with_linkdown",
		"/proc/sys/net/ipv4/conf/default/ignore_routes_with_linkdown",
	} {
		if err := os.WriteFile(path, []byte("1"), 0o644); err != nil {
			t.Fatalf("enable ignore_routes_with_linkdown: %v", err)
		}
	}
	veth := &netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: localName}, PeerName: peerName}
	if err := netlink.LinkAdd(veth); err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "operation not permitted") {
			testguard.NetnsUnavailable(t, "carrier-loss acceptance skipped: cannot create veth pair: %v", err)
		}
		t.Fatalf("create veth pair: %v", err)
	}
	local, err := netlink.LinkByName(localName)
	if err != nil {
		t.Fatalf("lookup local veth: %v", err)
	}
	peer, err := netlink.LinkByName(peerName)
	if err != nil {
		t.Fatalf("lookup peer veth: %v", err)
	}
	if err := netlink.AddrAdd(local, mustProbeAddr12088(t, "198.51.100.1/24")); err != nil {
		t.Fatalf("address local veth: %v", err)
	}
	if err := netlink.AddrAdd(peer, mustProbeAddr12088(t, peerAddr+"/24")); err != nil {
		t.Fatalf("address peer veth: %v", err)
	}
	if err := netlink.LinkSetUp(local); err != nil {
		t.Fatalf("raise local veth: %v", err)
	}
	if err := netlink.LinkSetUp(peer); err != nil {
		t.Fatalf("raise peer veth: %v", err)
	}

	rt, err := routing.New()
	if err != nil {
		t.Fatalf("routing.New: %v", err)
	}
	cfg := rpmPinnedTestConfig()
	test := cfg.Services.RPM.Probes["WAN"].Tests["t"]
	test.Target = target
	test.NextHop = nextHop
	test.DestinationInterface = localName
	test.ProbeType = "icmp-ping"
	test.ProbeCount = 1
	test.ProbeInterval = 1
	test.TestInterval = 1
	test.ThresholdSuccessive = 2
	pins := routing.BuildProbePins(cfg.Services.RPM, nil, cfg)
	if len(pins) != 1 {
		t.Fatalf("configured pins = %d, want one", len(pins))
	}
	if failed := rt.ApplyProbePins(pins); len(failed) != 0 {
		t.Fatalf("initial probe pin install failed: %v", failed)
	}
	if failed := rt.VerifyProbePins(pins); len(failed) != 0 {
		t.Fatalf("initial probe pin did not verify: %v", failed)
	}

	if err := netlink.LinkSetDown(peer); err != nil {
		t.Fatalf("drop peer carrier: %v", err)
	}
	linkdown := func() bool {
		routes, err := netlink.RouteListFiltered(unix.AF_INET,
			&netlink.Route{Table: pins[0].Table}, netlink.RT_FILTER_TABLE)
		if err != nil {
			t.Fatalf("read pinned route after carrier loss: %v", err)
		}
		for _, route := range routes {
			if route.Dst != nil && route.Dst.String() == target+"/32" &&
				route.Flags&int(unix.RTNH_F_LINKDOWN) != 0 &&
				route.Flags&int(unix.RTNH_F_DEAD) != 0 {
				return true
			}
		}
		return false
	}
	linkdownDeadline := time.Now().Add(time.Second)
	for time.Now().Before(linkdownDeadline) && !linkdown() {
		time.Sleep(10 * time.Millisecond)
	}
	if !linkdown() {
		t.Fatal("kernel did not retain the pinned host route with DEAD|LINKDOWN after carrier loss and ignore_routes_with_linkdown=1")
	}
	if failed := rt.VerifyProbePins(pins); len(failed) != 0 {
		t.Fatalf("carrier-down pin failed shape verification: %v", failed)
	}

	ctx, cancel := context.WithCancel(context.Background())
	d := &Daemon{
		rpm:                rpm.New(),
		daemonCtx:          ctx,
		routing:            rt,
		probePinRetryEvery: time.Hour,
		// Keep the already-installed route intact; the real kernel readback
		// below is the verification under test.
		probePinApply: func([]routing.ProbePin) map[string]error { return nil },
	}
	actuated := make(chan []config.RouteOverlayEntry, 1)
	var monitor *ipmon.Engine
	monitor = ipmon.New(func(context.Context) bool {
		overlay := monitor.ActiveOverlay()
		if len(overlay) != 0 {
			select {
			case actuated <- overlay:
			default:
			}
		}
		return true
	})
	monitor.Apply(&config.IPMonitoringConfig{Policies: map[string]*config.IPMonitoringPolicy{
		"wan-failover": {
			Name:          "wan-failover",
			MatchRPMProbe: "WAN",
			PreferredRoutes: []*config.PreferredRoute{
				{Destination: "0.0.0.0/0", NextHop: "203.0.113.1"},
			},
		},
	}}, []*rpm.ProbeResult{{ProbeName: "WAN", TestName: "t", LastStatus: "pass"}})
	monitor.Start()
	transitions := make(chan rpm.Transition, 1)
	d.rpm.SetTransitionCallback(func(tr rpm.Transition) {
		transitions <- tr
		monitor.HandleTransition(tr)
	})
	defer func() {
		cancel()
		d.stopPinRetryLoop()
		d.rpm.StopAll()
		monitor.Stop()
		_ = rt.Close()
		_ = netlink.LinkDel(local)
	}()

	if !d.reconcileRPM(cfg) {
		t.Fatal("initial RPM reconcile did not start the pinned probe")
	}
	if got := d.rpm.PinInstallFailureCount(); got != 0 {
		t.Fatalf("LINKDOWN pin entered ErrProbeSetup hold: pin failures=%d", got)
	}

	deadline := time.Now().Add(20 * time.Second)
	var result *rpm.ProbeResult
	for time.Now().Before(deadline) {
		for _, current := range d.rpm.Results() {
			if current.ProbeName == "WAN" && current.TestName == "t" {
				result = current
				break
			}
		}
		if result != nil && result.LastStatus == "fail" && result.SuccFail >= 2 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if result == nil || result.LastStatus != "fail" || result.SuccFail < 2 || result.TotalSent < 2 {
		t.Fatalf("carrier loss did not become thresholded probe failure: result=%+v", result)
	}
	if got := d.rpm.PinInstallFailureCount(); got != 0 {
		t.Fatalf("genuine probe loss was held as setup failure: pin failures=%d", got)
	}
	select {
	case tr := <-transitions:
		if tr.Status != "fail" || tr.ProbeName != "WAN" || tr.TestName != "t" {
			t.Fatalf("unexpected failover sensor transition: %+v", tr)
		}
	case <-time.After(time.Second):
		t.Fatal("thresholded carrier loss did not publish an RPM fail transition")
	}
	select {
	case overlay := <-actuated:
		if len(overlay) != 1 || overlay[0].Destination != "0.0.0.0/0" ||
			overlay[0].NextHop != "203.0.113.1" {
			t.Fatalf("ip-monitoring actuator received overlay %+v, want failover default route via 203.0.113.1", overlay)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("ip-monitoring failover overlay was not actuated after thresholded probe loss")
	}
}

func mustProbeAddr12088(t *testing.T, value string) *netlink.Addr {
	t.Helper()
	addr, err := netlink.ParseAddr(value)
	if err != nil {
		t.Fatalf("parse address %q: %v", value, err)
	}
	return addr
}
