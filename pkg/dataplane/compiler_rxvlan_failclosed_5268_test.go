package dataplane

// #5268 (High, security) / #19474: a non-fatal ensureRxVlanOff failure let
// HW-stripped 802.1Q traffic bypass both VLAN subinterface zone classification
// (#5268) and the #10656 unknown-VID drop on plain unit-less ports (#19474).
// The XDP dataplane derives VLAN (security-domain) identity SOLELY from the
// in-frame tag; if a NIC's RX-VLAN offload strips the tag into skb->vlan_tci
// (unreadable by XDP) and xpf cannot disable it, tagged frames parse as
// vlan_id=0 and fall back to the parent ifindex → the parent's untagged zone.
// RX-VLAN-offload-disable is therefore an activation precondition on EVERY
// XDP-adjudicated Ethernet parent (plain or VLAN-bearing), while NICs that
// legitimately lack the knob (absent/off/off-[fixed], e.g. virtio) and
// non-XDP surfaces (disabled, control-plane fxp*/em*, tunnels, loopback) are
// unaffected.

import (
	"errors"
	"net"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/config"
	"github.com/vishvananda/netlink"
)

// mockEthtool substitutes the package `runEthtool` for the duration of the test.
func mockEthtool(t *testing.T, fn func(args ...string) ([]byte, error)) {
	t.Helper()
	orig := runEthtool
	runEthtool = fn
	t.Cleanup(func() { runEthtool = orig })
}

func newRxVlanResult() *CompileResult {
	return &CompileResult{rxTagStripOffCache: make(map[string]bool)}
}

// ensureRxVlanForTest extracts the 802.1Q result from the production combined
// check; these #5268 cases pin its existing error contract.
func ensureRxVlanForTest(r *CompileResult, iface string) error {
	rxvlanErr, _ := r.ensureRxVlanParsePreconditions(iface)
	return rxvlanErr
}

func cfgPlainParent() *config.Config {
	return &config.Config{
		Interfaces: config.InterfacesConfig{
			Interfaces: map[string]*config.InterfaceConfig{
				"ge-0-0-0": {
					Name:  "ge-0-0-0",
					Units: map[int]*config.InterfaceUnit{0: {Number: 0, VlanID: 0}},
				},
			},
		},
	}
}

// ---- ensureRxVlanOff error contract (#5268) -------------------------------

// Offload reported ON and `-K rxvlan off` fails → error (the dangerous case:
// the NIC WILL strip tags and we could not stop it).
func TestEnsureRxVlanOffErrorWhenOnAndDisableFails_5268(t *testing.T) {
	calls := 0
	mockEthtool(t, func(args ...string) ([]byte, error) {
		calls++
		switch args[0] {
		case "-k":
			return []byte("Features for ge-0-0-0:\nrx-vlan-offload: on\n"), nil
		case "-K":
			return []byte("Cannot set device feature settings: not supported"),
				errors.New("exit status 1")
		}
		return nil, errors.New("unexpected ethtool " + args[0])
	})
	err := ensureRxVlanForTest(newRxVlanResult(), "ge-0-0-0")
	if err == nil {
		t.Fatal("combined precondition check must return a C-tag error when the 802.1Q offload is ON and cannot be disabled")
	}
	if calls != 2 {
		t.Fatalf("expected -k then -K (2 calls), got %d", calls)
	}
}

// Already `off [fixed]` (e.g. virtio) → nil, and `-K` is NEVER attempted (a
// toggle would drive a needless driver reset).
func TestEnsureRxVlanOffNilWhenAlreadyOffFixed_5268(t *testing.T) {
	mockEthtool(t, func(args ...string) ([]byte, error) {
		if args[0] == "-k" {
			return []byte("Features for ge-0-0-0:\nrx-vlan-offload: off [fixed]\n"), nil
		}
		t.Fatalf("must NOT call ethtool %v when already off", args)
		return nil, nil
	})
	if err := ensureRxVlanForTest(newRxVlanResult(), "ge-0-0-0"); err != nil {
		t.Fatalf("already-off must return nil, got %v", err)
	}
}

// Feature ABSENT from a successful query (NIC has no rx-vlan-offload knob) →
// nil, `-K` NEVER attempted. This is the virtio-safe path that must NOT falsely
// trip the fail-closed gate.
func TestEnsureRxVlanOffNilWhenFeatureAbsent_5268(t *testing.T) {
	mockEthtool(t, func(args ...string) ([]byte, error) {
		if args[0] == "-k" {
			return []byte("Features for ge-0-0-0:\ntx-checksumming: on\nscatter-gather: on\n"), nil
		}
		t.Fatalf("must NOT call ethtool %v when the feature is absent", args)
		return nil, nil
	})
	if err := ensureRxVlanForTest(newRxVlanResult(), "ge-0-0-0"); err != nil {
		t.Fatalf("feature-absent must return nil, got %v", err)
	}
}

// Query fails but the disable SUCCEEDS → nil (we achieved "off").
func TestEnsureRxVlanOffNilWhenQueryFailsButDisableOk_5268(t *testing.T) {
	mockEthtool(t, func(args ...string) ([]byte, error) {
		switch args[0] {
		case "-k":
			return nil, errors.New("ethtool -k failed")
		case "-K":
			return []byte(""), nil
		}
		return nil, errors.New("unexpected")
	})
	if err := ensureRxVlanForTest(newRxVlanResult(), "ge-0-0-0"); err != nil {
		t.Fatalf("query-fail + disable-ok must return nil, got %v", err)
	}
}

// Query fails AND the disable fails → error (state unknown, could not confirm).
func TestEnsureRxVlanOffErrorWhenQueryAndDisableFail_5268(t *testing.T) {
	mockEthtool(t, func(args ...string) ([]byte, error) {
		return nil, errors.New("ethtool unavailable")
	})
	if err := ensureRxVlanForTest(newRxVlanResult(), "ge-0-0-0"); err == nil {
		t.Fatal("query-fail + disable-fail must return an error")
	}
}

// Cached-off short-circuits with no ethtool call.
func TestEnsureRxVlanOffCachedShortCircuits_5268(t *testing.T) {
	mockEthtool(t, func(args ...string) ([]byte, error) {
		t.Fatalf("cached off must not call ethtool %v", args)
		return nil, nil
	})
	r := newRxVlanResult()
	r.rxTagStripOffCache["ge-0-0-0"] = true
	if err := ensureRxVlanForTest(r, "ge-0-0-0"); err != nil {
		t.Fatalf("cached-off must return nil, got %v", err)
	}
}

// ---- #19474: activation gate covers every XDP-adjudicated Ethernet parent --

func TestRxVlanActivationErrorAppliesToEveryParent_19474(t *testing.T) {
	if err := rxVlanOffloadActivationError("ge-0-0-0", nil); err != nil {
		t.Fatalf("nil ensure error must not fail activation, got %v", err)
	}
	cause := errors.New("ethtool failed")
	err := rxVlanOffloadActivationError("ge-0-0-0", cause)
	if err == nil {
		t.Fatal("#19474: undisableable rx-vlan-offload MUST fail activation closed regardless of VLAN subinterfaces")
	}
	if !errors.Is(err, cause) {
		t.Fatalf("activation error %v must wrap cause %v", err, cause)
	}
	if !strings.Contains(err.Error(), "RX-VLAN hardware offload could not be disabled") {
		t.Fatalf("activation error missing expected diagnostic substring: %v", err)
	}
}

// ---- THE FAIL-ON-REVERT: activation gate (#5268 / #19474) -----------------

// FAIL-ON-REVERT: a parent whose RX-VLAN offload could NOT be disabled MUST
// fail activation closed (rxVlanOffloadActivationError returns a non-nil error,
// which the compile path at compiler_iface.go returns). The `ensureErr` is
// produced by the REAL ensureRxVlanParsePreconditions over a mocked ethtool
// that reports the offload ON and fails the disable. Reverting the fix (gate
// returns nil / warn-and-continue) makes the assertion RED.
func TestRxVlanFailClosedOnVlanParent_5268(t *testing.T) {
	mockEthtool(t, func(args ...string) ([]byte, error) {
		switch args[0] {
		case "-k":
			return []byte("rx-vlan-offload: on\n"), nil
		case "-K":
			return []byte("not supported"), errors.New("exit status 1")
		}
		return nil, errors.New("unexpected")
	})
	ensureErr := ensureRxVlanForTest(newRxVlanResult(), "ge-0-0-0")
	if ensureErr == nil {
		t.Fatal("precondition: combined check must return a C-tag error for an ON-and-undisable-able offload")
	}
	if err := rxVlanOffloadActivationError("ge-0-0-0", ensureErr); err == nil {
		t.Fatal("#5268: a parent whose rxvlan offload cannot be disabled MUST fail activation closed")
	}
}

// #19474 FAIL-ON-REVERT: a PLAIN parent (no configured VLAN subinterfaces)
// whose rxvlan disable fails MUST ALSO fail activation closed — otherwise HW
// tag stripping defeats the #10656 unknown-VID drop on unit-less ports.
func TestRxVlanFailClosedWiredIntoCompileOnPlainParent_19474(t *testing.T) {
	mockEthtool(t, func(args ...string) ([]byte, error) {
		switch args[0] {
		case "-k":
			return []byte("rx-vlan-offload: on\nrx-vlan-stag-hw-parse: off\n"), nil
		case "-K":
			if len(args) == 4 && args[2] == "rxvlan" {
				return []byte("not supported"), errors.New("ethtool refused C-tag disable")
			}
		}
		return nil, errors.New("unexpected ethtool " + args[0])
	})

	cfg := cfgPlainParent()
	cfg.Interfaces.Interfaces["ge-0-0-1"] = &config.InterfaceConfig{
		Name:  "ge-0-0-1",
		Units: map[int]*config.InterfaceUnit{0: {Number: 0, VlanID: 0}},
	}
	cfg.Security.Zones = map[string]*config.ZoneConfig{
		"trust": {Interfaces: []string{"ge-0-0-0.0", "ge-0-0-1.0"}},
	}

	result := &CompileResult{
		ZoneIDs:             map[string]uint32{"trust": 1},
		screenIDs:           make(map[string]uint16),
		rxTagStripOffCache:  make(map[string]bool),
		ifCache:             make(map[string]*net.Interface),
		ethtoolApplied:      make(map[string]bool),
		genericXDPIfindexes: make(map[int]bool),
	}
	result.ifCache["ge-0-0-0"] = &net.Interface{Index: 4242, Name: "ge-0-0-0"}
	result.ifCache["ge-0-0-1"] = &net.Interface{Index: 4243, Name: "ge-0-0-1"}

	err := compileZones(compileRxVlanTestDP{stopIfindex: 4243}, cfg, result)
	if err == nil || !strings.Contains(err.Error(), "RX-VLAN hardware offload could not be disabled") {
		t.Fatalf("#19474: compileZones MUST fail closed on C-tag disable failure for a plain parent; got %v", err)
	}
}

// #19474 POSITIVE CONTROLS:
//   - a plain parent on a virtio/absent, plain off, or off-[fixed] NIC does
//     NOT trigger -K and does NOT fail activation;
//   - non-XDP surfaces (administratively disabled, control-plane fxp*/em*,
//     tunnel, loopback, IPsec-bound st0, and affirmatively non-Ethernet
//     netdevs) skip ethtool entirely (0 invocations) and do NOT fail
//     activation.
func TestRxVlanPlainParentPositiveControlsAndExemptions_19474(t *testing.T) {
	t.Run("virtio absent, plain off, and off-fixed plain parent pass without -K", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			out  string
		}{
			{name: "absent", out: "Features for ge-0-0-0:\ntx-checksumming: on\n"},
			{name: "plain off", out: "Features for ge-0-0-0:\nrx-vlan-offload: off\n"},
			{name: "off fixed", out: "Features for ge-0-0-0:\nrx-vlan-offload: off [fixed]\n"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				mockEthtool(t, func(args ...string) ([]byte, error) {
					if args[0] == "-k" {
						return []byte(tc.out), nil
					}
					t.Fatalf("must not call ethtool %v for %s", args, tc.name)
					return nil, nil
				})
				cfg := cfgPlainParent()
				cfg.Interfaces.Interfaces["ge-0-0-1"] = &config.InterfaceConfig{
					Name:  "ge-0-0-1",
					Units: map[int]*config.InterfaceUnit{0: {Number: 0, VlanID: 0}},
				}
				cfg.Security.Zones = map[string]*config.ZoneConfig{
					"trust": {Interfaces: []string{"ge-0-0-0.0", "ge-0-0-1.0"}},
				}
				result := &CompileResult{
					ZoneIDs:             map[string]uint32{"trust": 1},
					screenIDs:           make(map[string]uint16),
					rxTagStripOffCache:  make(map[string]bool),
					ifCache:             make(map[string]*net.Interface),
					ethtoolApplied:      make(map[string]bool),
					genericXDPIfindexes: make(map[int]bool),
				}
				result.ifCache["ge-0-0-0"] = &net.Interface{Index: 4242, Name: "ge-0-0-0"}
				result.ifCache["ge-0-0-1"] = &net.Interface{Index: 4243, Name: "ge-0-0-1"}
				err := compileZones(compileRxVlanTestDP{stopIfindex: 4243}, cfg, result)
				if !errors.Is(err, errCompileStopBeforeReconcile) {
					t.Fatalf("virtio/%s plain parent must pass the C-tag gate and reach guard; got %v", tc.name, err)
				}
			})
		}
	})

	t.Run("disabled, control-plane, tunnel, loopback, bound st0, and non-Ethernet surfaces skip ethtool", func(t *testing.T) {
		for _, tc := range []struct {
			name    string
			cfgName string
			phys    string
			encap   string
			bindVPN string
			iface   *config.InterfaceConfig
		}{
			{
				name:    "admin disabled",
				cfgName: "ge-0-0-0",
				phys:    "ge-0-0-0",
				encap:   "ether",
				iface:   &config.InterfaceConfig{Name: "ge-0-0-0", Disable: true, Units: map[int]*config.InterfaceUnit{0: {Number: 0}}},
			},
			{
				name:    "control-plane em0",
				cfgName: "em0",
				phys:    "em0",
				encap:   "ether",
				iface:   &config.InterfaceConfig{Name: "em0", Units: map[int]*config.InterfaceUnit{0: {Number: 0}}},
			},
			{
				name:    "control-plane fxp0",
				cfgName: "fxp0",
				phys:    "fxp0",
				encap:   "ether",
				iface:   &config.InterfaceConfig{Name: "fxp0", Units: map[int]*config.InterfaceUnit{0: {Number: 0}}},
			},
			{
				name:    "tunnel",
				cfgName: "gr-0-0-0",
				phys:    "gr-0-0-0",
				encap:   "gre",
				iface:   &config.InterfaceConfig{Name: "gr-0-0-0", Tunnel: &config.TunnelConfig{Mode: "gre"}, Units: map[int]*config.InterfaceUnit{0: {Number: 0}}},
			},
			{
				name:    "loopback",
				cfgName: "lo0",
				phys:    "lo",
				encap:   "loopback",
				iface:   &config.InterfaceConfig{Name: "lo0", Units: map[int]*config.InterfaceUnit{0: {Number: 0}}},
			},
			{
				name:    "bound IPsec st0",
				cfgName: "st0",
				phys:    "st0",
				encap:   "ether",
				bindVPN: "st0.0",
				iface:   &config.InterfaceConfig{Name: "st0", Units: map[int]*config.InterfaceUnit{0: {Number: 0}}},
			},
			{
				name:    "non-Ethernet netdev",
				cfgName: "ge-0-0-0",
				phys:    "ge-0-0-0",
				encap:   "none",
				iface:   &config.InterfaceConfig{Name: "ge-0-0-0", Units: map[int]*config.InterfaceUnit{0: {Number: 0}}},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				ethtoolCalls := 0
				mockEthtool(t, func(args ...string) ([]byte, error) {
					ethtoolCalls++
					t.Fatalf("exempt surface %s must not invoke ethtool %v", tc.name, args)
					return nil, nil
				})
				origUp, origDown := zoneLinkSetUpSeam, zoneLinkSetDownSeam
				zoneLinkSetUpSeam = func(netlink.Link) error { return nil }
				zoneLinkSetDownSeam = func(netlink.Link) error { return nil }
				t.Cleanup(func() {
					zoneLinkSetUpSeam = origUp
					zoneLinkSetDownSeam = origDown
				})
				cfg := &config.Config{
					Interfaces: config.InterfacesConfig{Interfaces: map[string]*config.InterfaceConfig{
						tc.cfgName: tc.iface,
						"ge-0-0-1": {Name: "ge-0-0-1", Units: map[int]*config.InterfaceUnit{0: {Number: 0}}},
					}},
					Security: config.SecurityConfig{Zones: map[string]*config.ZoneConfig{
						"trust": {Interfaces: []string{tc.cfgName + ".0", "ge-0-0-1.0"}},
					}},
				}
				if tc.bindVPN != "" {
					cfg.Security.IPsec.VPNs = map[string]*config.IPsecVPN{
						"vpn1": {Name: "vpn1", BindInterface: tc.bindVPN},
					}
				}
				result := &CompileResult{
					ZoneIDs:             map[string]uint32{"trust": 1},
					screenIDs:           make(map[string]uint16),
					rxTagStripOffCache:  make(map[string]bool),
					ifCache:             make(map[string]*net.Interface),
					linkCache:           make(map[string]netlink.Link),
					linkIdxMap:          make(map[int]netlink.Link),
					ethtoolApplied:      map[string]bool{"buffers:" + tc.phys: true},
					genericXDPIfindexes: make(map[int]bool),
				}
				link := &netlink.Device{LinkAttrs: netlink.LinkAttrs{Index: 4242, Name: tc.phys, EncapType: tc.encap}}
				result.ifCache[tc.phys] = &net.Interface{Index: 4242, Name: tc.phys}
				result.linkCache[tc.phys] = link
				result.linkIdxMap[4242] = link
				result.ifCache["ge-0-0-1"] = &net.Interface{Index: 4243, Name: "ge-0-0-1"}
				err := compileZones(compileRxVlanTestDP{stopIfindex: 4243}, cfg, result)
				if !errors.Is(err, errCompileStopBeforeReconcile) {
					t.Fatalf("exempt surface %s must not abort at rxvlan gate; got %v", tc.name, err)
				}
				if ethtoolCalls != 0 {
					t.Fatalf("exempt surface %s invoked ethtool %d times, want 0", tc.name, ethtoolCalls)
				}
			})
		}
	})
}

// ---- COMPILE-LEVEL FAIL-ON-REVERT: call-site wiring (#5268 / #6124) --------
//
// TestRxVlanFailClosedOnVlanParent_5268 above binds only the C-tag DECISION
// FUNCTION (rxVlanOffloadActivationError called directly). NOTHING there binds
// the CALL-SITE WIRING in compiler_iface.go that turns the decision into a
// fail-closed compile abort:
//
//	rxvlanErr, stagErr := result.ensureRxVlanParsePreconditions(physName)
//	if err := rxVlanOffloadActivationError(physName, rxvlanErr); err != nil {
//		return err
//	}
//	if err := rxVlanStagHwParseActivationError(physName, stagErr); err != nil {
//		return err
//	}
//
// A revert that drops the C-tag `if err != nil { return err }` would reopen
// the cross-zone bypass with every decision-function test still green. The
// test below drives the REAL compileZones() path.

// errCompileStopBeforeReconcile is a sentinel returned by the stub's AddTxPort
// for the SECOND (guard) interface. compileZones cannot be driven to completion
// in a unit test: its tail enumerates real host interfaces via net.Interfaces()
// and brings the unmanaged ones DOWN with netlink (compiler_iface.go documents
// this as "not unit-testable"). On the CORRECT code the #5268 gate returns at
// line 489 while processing the FIRST interface, so the tail is never reached.
// On a REVERTED call site the gate no longer returns, execution would fall
// through toward that dangerous host reconcile — so a second interface whose
// AddTxPort trips this sentinel halts the compile EARLY and SAFELY, turning the
// revert into a clean assertion failure instead of a host-mutating run.
var errCompileStopBeforeReconcile = errors.New(
	"compile-test guard: AddTxPort tripwire (execution passed the #5268 gate)")

// compileRxVlanTestDP is a netlink-free DataPlane stub. It embeds the DataPlane
// interface (nil) and overrides only the methods compileZones reaches on the
// one-time physical-interface setup path (SetZoneConfig, SetZone, AddTxPort).
// AddTxPort returns errCompileStopBeforeReconcile for stopIfindex so the revert
// path halts before the host-interface reconcile; any other embedded method is
// never called on this path and would nil-panic — an intended tripwire.
type compileRxVlanTestDP struct {
	DataPlane
	stopIfindex int
}

func (compileRxVlanTestDP) SetZoneConfig(uint32, ZoneConfig) error { return nil }
func (compileRxVlanTestDP) SetZone(int, uint16, uint32, uint32, uint8, uint8, uint32) error {
	return nil
}
func (d compileRxVlanTestDP) AddTxPort(ifindex int) error {
	if d.stopIfindex != 0 && ifindex == d.stopIfindex {
		return errCompileStopBeforeReconcile
	}
	return nil
}

// cfgVlanParentInZone builds a two-interface config:
//   - ge-0-0-0 (ifindex 4242): a physical parent placed directly in a zone via
//     its unit-0 ref AND carrying a configured 802.1Q subinterface (unit 50),
//     so compileZones reaches the #5268/#19474 gate while processing the unit-0
//     (vlanID==0) ref. Referencing the VLAN subinterface (ge-0-0-0.50) instead
//     would divert into ensureVLANSubInterface (a real netlink create) before
//     reaching the gate, so the parent's unit-0 ref exercises the call site.
//   - ge-0-0-1 (ifindex 4243): a plain guard interface listed SECOND in the same
//     zone's ordered Interfaces slice. It is only reached on the revert path
//     (the gate no longer short-circuits the first interface); its AddTxPort
//     trips the sentinel, halting the compile before the host reconcile.
func cfgVlanParentInZone() *config.Config {
	cfg := &config.Config{
		Interfaces: config.InterfacesConfig{
			Interfaces: map[string]*config.InterfaceConfig{
				"ge-0-0-0": {
					Name:        "ge-0-0-0",
					VlanTagging: true,
					Units: map[int]*config.InterfaceUnit{
						0:  {Number: 0, VlanID: 0},
						50: {Number: 50, VlanID: 50},
					},
				},
				"ge-0-0-1": {
					Name:  "ge-0-0-1",
					Units: map[int]*config.InterfaceUnit{0: {Number: 0, VlanID: 0}},
				},
			},
		},
	}
	// One zone, ordered slice → ge-0-0-0.0 is ALWAYS processed before the
	// ge-0-0-1.0 guard (map iteration randomness does not apply within a slice).
	cfg.Security.Zones = map[string]*config.ZoneConfig{
		"trust": {Interfaces: []string{"ge-0-0-0.0", "ge-0-0-1.0"}},
	}
	return cfg
}

// TestRxVlanFailClosedWiredIntoCompile_5268 is the COMPILE-LEVEL fail-on-revert
// that binds the C-tag CALL-SITE wiring in compiler_iface.go, not merely its
// decision function. It drives the real compileZones() over a VLAN-parent
// config with a mocked ethtool that reports rx-vlan-offload ON and fails
// `-K rxvlan off`, then asserts compileZones ABORTS with the specific #5268
// fail-closed error while processing the VLAN parent.
//
// RED-on-revert: if the C-tag gate is reverted back to ignoring `rxvlanErr`,
// execution falls through to the ge-0-0-1 guard whose AddTxPort trips
// errCompileStopBeforeReconcile, so compileZones returns THAT error instead of
// the fail-closed one — the signature assertion fails and this test goes RED,
// while TestRxVlanFailClosedOnVlanParent_5268 (decision function only) stays
// GREEN. Target-count 1: only this test binds the propagation.
func TestRxVlanFailClosedWiredIntoCompile_5268(t *testing.T) {
	mockEthtool(t, func(args ...string) ([]byte, error) {
		switch args[0] {
		case "-k":
			return []byte("rx-vlan-offload: on\n"), nil
		case "-K":
			return []byte("not supported"), errors.New("exit status 1")
		}
		return nil, errors.New("unexpected ethtool " + args[0])
	})

	result := &CompileResult{
		ZoneIDs:             map[string]uint32{"trust": 1},
		screenIDs:           make(map[string]uint16),
		rxTagStripOffCache:  make(map[string]bool),
		ifCache:             make(map[string]*net.Interface),
		ethtoolApplied:      make(map[string]bool),
		genericXDPIfindexes: make(map[int]bool),
	}
	// Pre-seed the interface cache so cachedInterfaceByName resolves both parents
	// WITHOUT a syscall (the test host has no ge-0-0-*). The high, otherwise-unused
	// ifindexes make the one netlink fallback on the revert path
	// (cachedLinkByIndex → LinkByIndex) miss cleanly (guarded by `nlErr == nil`).
	result.ifCache["ge-0-0-0"] = &net.Interface{Index: 4242, Name: "ge-0-0-0"}
	result.ifCache["ge-0-0-1"] = &net.Interface{Index: 4243, Name: "ge-0-0-1"}

	err := compileZones(compileRxVlanTestDP{stopIfindex: 4243}, cfgVlanParentInZone(), result)
	if err == nil {
		t.Fatal("#5268/#6124: compileZones MUST abort (fail closed) when a VLAN-parent's " +
			"rx-vlan offload cannot be disabled — the call-site error propagation at " +
			"compiler_iface.go:489 was dropped, reopening the cross-zone bypass")
	}
	if !strings.Contains(err.Error(), "RX-VLAN hardware offload could not be disabled") {
		t.Fatalf("compileZones did not abort at the #5268 fail-closed gate — the "+
			"call-site error propagation at compiler_iface.go:489 was dropped; got: %v", err)
	}
}

// A successful disable on a VLAN parent must NOT fail activation (happy path).
func TestRxVlanNoErrorOnVlanParentWhenDisableOk_5268(t *testing.T) {
	mockEthtool(t, func(args ...string) ([]byte, error) {
		switch args[0] {
		case "-k":
			return []byte("rx-vlan-offload: on\n"), nil
		case "-K":
			return []byte(""), nil
		}
		return nil, errors.New("unexpected")
	})
	ensureErr := ensureRxVlanForTest(newRxVlanResult(), "ge-0-0-0")
	if ensureErr != nil {
		t.Fatalf("disable succeeded, the C-tag precondition must return nil, got %v", ensureErr)
	}
	if err := rxVlanOffloadActivationError("ge-0-0-0", ensureErr); err != nil {
		t.Fatalf("a successful disable must not fail activation, got %v", err)
	}
}
