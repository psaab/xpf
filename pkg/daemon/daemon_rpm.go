// daemon_rpm.go — RPM probe lifecycle wiring (#1827 PR-1a).
//
// Before #1827 the RPM manager was applied once at daemon start and
// never re-applied on commit: probe config changes required a restart.
// reconcileRPM runs on every config apply but is CONFIG-HASH-GATED — it
// re-applies probes (and the probe next-hop pin rules) only when the
// rendered RPM stanza actually changed, so probe state (and the
// ip-monitoring engine's sensor input) is never wiped by unrelated
// commits or by route-overlay actuations.
package daemon

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"sort"
	"strings"
	"time"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/routing"
	"github.com/vishvananda/netlink"
)

// rpmConfigHash computes a stable hash of the effective RPM stanza plus
// the RETH→physical map and each test's resolved egress device (which
// depends on unit.VlanID and declared dotted interface names in cfg,
// #19339). Go's json.Marshal emits map keys in sorted order, so the
// encoding is deterministic.
//
// The JSON payload alone is NOT sufficient (#15702): RPMTest.MarshalJSON
// redacts Target via config.RedactURL, stripping query, fragment, and
// userinfo, so an http-get target edit touching only those parts would
// hash-collide and reconcileRPMMode would skip rpm.Apply. The raw
// (unredacted) Target strings and resolved kernel egress/zone names are
// therefore mixed into the digest in sorted probe/test order with length
// prefixes, matching the raw-field rationale of snmpConfigHash. The hash
// is in-memory only and is never logged or persisted, so hashing the
// unredacted target leaks nothing.
func rpmConfigHash(rpmCfg *config.RPMConfig, rethMap map[string]string, cfg *config.Config) [32]byte {
	payload := struct {
		RPM     *config.RPMConfig
		RethMap map[string]string
	}{RPM: rpmCfg, RethMap: rethMap}
	data, err := json.Marshal(&payload)
	if err != nil {
		// Marshal of plain config structs cannot realistically fail;
		// fall back to a zero hash (forces re-apply) rather than
		// silently skipping one.
		return [32]byte{}
	}
	h := sha256.New()
	h.Write(data)
	if rpmCfg != nil {
		var tunMap map[string]string
		if cfg != nil && len(rpmCfg.Probes) > 0 {
			tunMap = cfg.TunnelNameMap()
		}
		probeNames := make([]string, 0, len(rpmCfg.Probes))
		for name := range rpmCfg.Probes {
			probeNames = append(probeNames, name)
		}
		sort.Strings(probeNames)
		writeRaw := func(s string) {
			var l [8]byte
			binary.LittleEndian.PutUint64(l[:], uint64(len(s)))
			h.Write(l[:])
			h.Write([]byte(s))
		}
		for _, probeName := range probeNames {
			probe := rpmCfg.Probes[probeName]
			if probe == nil {
				continue
			}
			testNames := make([]string, 0, len(probe.Tests))
			for name := range probe.Tests {
				testNames = append(testNames, name)
			}
			sort.Strings(testNames)
			for _, testName := range testNames {
				test := probe.Tests[testName]
				if test == nil {
					continue
				}
				writeRaw(probeName)
				writeRaw(testName)
				writeRaw(test.Target)
				writeRaw(routing.ResolveProbeInterfaceWith(test.DestinationInterface, rethMap, cfg, tunMap))
				if ip, zone, _, _ := config.FindTargetIPLiteral(test.Target); ip != nil && ip.To4() == nil && ip.IsLinkLocalUnicast() && zone != "" {
					writeRaw(routing.ResolveProbeInterfaceWith(zone, rethMap, cfg, tunMap))
				} else {
					writeRaw("")
				}
			}
		}
	}
	var sum [32]byte
	copy(sum[:], h.Sum(nil))
	return sum
}

// effectiveRPMConfig returns the RPM config that should actually run
// on this node: in cluster mode the §4.4 ip-monitoring gating scope
// removes gated tests while the node is not primary for their data
// RG; everything else (and all standalone tests) keeps today's
// run-everywhere behavior.
func (d *Daemon) effectiveRPMConfig(cfg *config.Config) *config.RPMConfig {
	if cfg == nil {
		return nil
	}
	return d.filterRPMForHAGating(cfg)
}

// filterRPMForHAGating implements the §4.4 primary-only gating scope
// (#1827 PR-1b). Gating applies ONLY to tests that are (a) in a probe
// referenced by a `services ip-monitoring` policy, or (b) bound via
// destination-interface / source-address to a VIP-owned (RETH)
// interface — uplink addresses are VRRP-owned VIPs, so a standby probe
// would fail structurally, not informatively (#15074).
//
// Gating is PER TEST, not per probe: a probe whose tests resolve to
// different RGs keeps exactly the tests this node is primary for and
// stops the rest. Junos keys a probe to a single routing instance and
// has no multi-RG probe spelling, so the mixed shape is an xpf
// artefact; running the locally-owned tests and stopping the foreign
// ones is preferred to dropping the whole probe (which loses the owned
// RG's monitoring) or picking one gate RG by map iteration order
// (the pre-#15074 last-writer-wins behaviour — the probe then ran on
// both nodes, on neither, or flipped across reconciles). Tests are
// only removed, never added, so the filtered probe's runs stay a
// subset of the authored probe.
func (d *Daemon) filterRPMForHAGating(cfg *config.Config) *config.RPMConfig {
	rpmCfg := cfg.Services.RPM
	if rpmCfg == nil || d.cluster == nil || cfg.Chassis.Cluster == nil {
		return rpmCfg
	}

	gating := rpmProbeTestGating(cfg)
	if len(gating) == 0 {
		return rpmCfg
	}
	return filterRPMForHAGatingWithPrimary(cfg, gating, d.snapshotRPMRGPrimary(cfg, gating))
}

// snapshotRPMRGPrimary captures one point-in-time IsLocalPrimary view for
// every RG in cfg.Chassis.Cluster.RedundancyGroups and gating (#19514).
// Taking one snapshot per reconcileRPMMode call guarantees that effective
// probe filtering and RG promotion detection observe the exact same
// primaryship state without a TOCTOU race between two IsLocalPrimary reads.
func (d *Daemon) snapshotRPMRGPrimary(cfg *config.Config, gating map[probeTestKey]int) map[int]bool {
	if d.cluster == nil || cfg == nil || cfg.Chassis.Cluster == nil {
		return nil
	}
	primary := make(map[int]bool, len(cfg.Chassis.Cluster.RedundancyGroups))
	for _, rg := range cfg.Chassis.Cluster.RedundancyGroups {
		if rg != nil {
			primary[rg.ID] = d.cluster.IsLocalPrimary(rg.ID)
		}
	}
	for _, rgID := range gating {
		if _, seen := primary[rgID]; !seen {
			primary[rgID] = d.cluster.IsLocalPrimary(rgID)
		}
	}
	return primary
}

func filterRPMForHAGatingWithPrimary(cfg *config.Config, gating map[probeTestKey]int, rgPrimary map[int]bool) *config.RPMConfig {
	rpmCfg := cfg.Services.RPM
	if rpmCfg == nil || rgPrimary == nil || len(gating) == 0 {
		return rpmCfg
	}

	filtered := &config.RPMConfig{Probes: make(map[string]*config.RPMProbe, len(rpmCfg.Probes))}
	droppedTests, droppedProbes := 0, 0
	for name, probe := range rpmCfg.Probes {
		if probe == nil {
			filtered.Probes[name] = probe
			continue
		}
		kept := make(map[string]*config.RPMTest, len(probe.Tests))
		for testName, test := range probe.Tests {
			if rgID, gated := gating[probeTestKey{name, testName}]; gated && !rgPrimary[rgID] {
				droppedTests++
				continue
			}
			kept[testName] = test
		}
		if len(kept) == 0 {
			droppedProbes++
			continue
		}
		if len(kept) == len(probe.Tests) {
			filtered.Probes[name] = probe
			continue
		}
		filtered.Probes[name] = &config.RPMProbe{Name: probe.Name, Tests: kept}
	}
	if droppedTests > 0 {
		slog.Info("RPM probe tests gated off while secondary",
			"tests", droppedTests, "probes", droppedProbes)
	}
	return filtered
}

// probeTestKey identifies one RPM test inside its probe; used as the
// key of the per-test gating map (#15074).
type probeTestKey struct {
	// probe is the authored probe name, test the test name inside it.
	probe, test string
}

// rpmProbeTestGating returns the gated tests, keyed per test and mapped
// to the redundancy group whose primaryship gates them: the test's own
// bound RETH RG when it has one, otherwise the lowest configured data
// RG for a test that is in the gating scope only through its probe's
// ip-monitoring reference.
//
// Every test resolves independently, so the result cannot depend on
// the iteration order of probe.Tests (a Go map): a test bound to
// reth0.50 in RG1 is gated by RG1 regardless of what another test binds
// (#15074). Iteration order of the input maps is irrelevant because
// each key is written exactly once from that key's own test.
func rpmProbeTestGating(cfg *config.Config) map[probeTestKey]int {
	rpmCfg := cfg.Services.RPM
	if rpmCfg == nil {
		return nil
	}

	// Probes referenced by ip-monitoring policies.
	referenced := make(map[string]bool)
	if cfg.Services.IPMonitoring != nil {
		for _, pol := range cfg.Services.IPMonitoring.Policies {
			if pol != nil && pol.MatchRPMProbe != "" {
				referenced[pol.MatchRPMProbe] = true
			}
		}
	}

	// RETH interface → RG, plus RETH unit VIP addresses for
	// source-address matching. The VIP map is keyed by canonical
	// address (#16639): the interface stanza and the test's
	// source-address are authored independently, so the same IPv6
	// address can be spelled with different case or zero runs on
	// either side — an exact string match then misses and the
	// referenced test falls back to the lowest data RG, running
	// only on a node that does not hold the VIP. Virtual addresses
	// of an explicit vrrp-group on the unit are VIPs of the same
	// RETH RG, so they key the same map.
	//
	// RETH ownership comes from the #6781 SSOT (cfg.RethRGOwners),
	// NOT a `reth*` name test: a structurally valid pair not spelled
	// reth* (bond0 in RG2) owns its group, and a stray redundancy-group
	// on a plain interface owns nothing (#17086). The old name test
	// gated bond0's ip-monitoring test on the lowest data RG instead.
	// rethRG keeps only positive groups (gating has no RG0 test), and
	// doubles as the owners substrate for RefRGFromOwners below, whose
	// chain walk only ever returns positive groups from it.
	rethRG := make(map[string]int)
	rethVIPs := make(map[netip.Addr]int)
	for name, rg := range cfg.RethRGOwners() {
		if rg <= 0 {
			continue
		}
		ifc := cfg.Interfaces.Interfaces[name]
		if ifc == nil {
			continue
		}
		rethRG[name] = rg
		for _, unit := range ifc.Units {
			if unit == nil {
				continue
			}
			for _, addr := range unit.Addresses {
				if vip, ok := canonicalRPMVIPAddr(addr); ok {
					rethVIPs[vip] = rg
				}
			}
			for _, group := range unit.VRRPGroups {
				if group == nil {
					continue
				}
				for _, addr := range group.VirtualAddresses {
					if vip, ok := canonicalRPMVIPAddr(addr); ok {
						rethVIPs[vip] = rg
					}
				}
			}
		}
	}

	defaultRG := lowestDataRG(cfg)

	gated := make(map[probeTestKey]int)
	for probeName, probe := range rpmCfg.Probes {
		if probe == nil {
			continue
		}
		probeReferenced := referenced[probeName]
		for testName, test := range probe.Tests {
			key := probeTestKey{probeName, testName}
			if test == nil {
				if probeReferenced {
					gated[key] = defaultRG
				}
				continue
			}
			// A test's own binding wins over its probe-sibling's: the
			// destination-interface pin is the test's egress contract,
			// then the source-address VIP contract. The pin resolves
			// through the shared chain (RefRGFromOwners over the owners
			// map above), so a member pin (ge-0/0/1.0) gates on its
			// RETH's RG exactly as a RETH pin does (#17086).
			if test.DestinationInterface != "" {
				if rg, owned := cfg.RefRGFromOwners(test.DestinationInterface, rethRG); owned && rg > 0 {
					gated[key] = rg
					continue
				}
			}
			if src, ok := canonicalRPMVIPAddr(test.SourceAddress); ok {
				if rg, ok := rethVIPs[src]; ok {
					gated[key] = rg
					continue
				}
			}
			if probeReferenced {
				gated[key] = defaultRG
			}
		}
	}
	return gated
}

// canonicalRPMVIPAddr parses an interface-address / virtual-address
// token (bare or CIDR) or an RPM source-address into the canonical
// key of the #16639 VIP map: the host address with any prefix, zone
// (%zone suffix), or IPv4-in-IPv6 spelling folded away. The two
// spellings denote the same on-host address — the kernel compares
// the bytes, not the text — so they must gate alike. An empty or
// unparseable token reports ok=false; it keys nothing and matches
// nothing, exactly as an unknown source-address did pre-fix.
func canonicalRPMVIPAddr(s string) (netip.Addr, bool) {
	if s == "" {
		return netip.Addr{}, false
	}
	if i := strings.IndexByte(s, '/'); i >= 0 {
		s = s[:i]
	}
	if i := strings.IndexByte(s, '%'); i >= 0 {
		s = s[:i]
	}
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Addr{}, false
	}
	return addr.Unmap(), true
}

// rpmProbeGatingRGs returns the probes inside the §4.4 gating scope,
// mapped to a representative gating RG: the lowest RG among the
// probe's gated tests. Probes whose tests span several RGs have no
// single gating RG — gating itself is per test (see
// rpmProbeTestGating) — so this probe-level view is retained only for
// call sites that ask "is this probe in scope, and on which RG does it
// (at least partly) run": the HA takeover burst and the issue #3764
// publish comment. The minimum is deterministic (the pre-#15074
// last-writer-wins-over-map-order pick was not).
func rpmProbeGatingRGs(cfg *config.Config) map[string]int {
	gated := make(map[string]int)
	for key, rg := range rpmProbeTestGating(cfg) {
		if cur, ok := gated[key.probe]; !ok || rg < cur {
			gated[key.probe] = rg
		}
	}
	return gated
}

// lowestDataRG returns the lowest configured redundancy group ID >= 1
// (the data RG), falling back to 0 when only RG 0 exists.
func lowestDataRG(cfg *config.Config) int {
	rg := -1
	if cfg.Chassis.Cluster != nil {
		for _, g := range cfg.Chassis.Cluster.RedundancyGroups {
			if g == nil || g.ID < 1 {
				continue
			}
			if rg == -1 || g.ID < rg {
				rg = g.ID
			}
		}
	}
	if rg == -1 {
		return 0
	}
	return rg
}

// probePinApplyFn returns the probe-pin programmer: the test seam
// when set, otherwise routing.Manager.ApplyProbePins, otherwise nil
// (no routing manager — unit-test daemons, or a daemon whose netlink
// routing manager failed to construct).
func (d *Daemon) probePinApplyFn() func([]routing.ProbePin) map[string]error {
	if d.probePinApply != nil {
		return d.probePinApply
	}
	if d.routing != nil {
		return d.routing.ApplyProbePins
	}
	return nil
}

// probePinVerifyFn returns the probe-pin kernel readback function: the test
// seam when set, otherwise routing.Manager.VerifyProbePins, otherwise nil.
func (d *Daemon) probePinVerifyFn() func([]routing.ProbePin) map[string]error {
	if d.probePinVerify != nil {
		return d.probePinVerify
	}
	if d.routing != nil {
		return d.routing.VerifyProbePins
	}
	return nil
}

// errProbePinReprogram pre-marks every pin while the kernel band is
// being cleared-and-reprogrammed: a pinned probe that ticks inside the
// reprogram window holds state (ErrProbeSetup) instead of sending an
// SO_MARK probe against a band whose rule may be momentarily absent —
// which would fall through to the main table and measure the wrong
// path (Codex PR #1899 r1 MAJOR-1). The window that remains is the
// gate-check→sendto microseconds of a probe already past the gate.
var errProbePinReprogram = errors.New("probe pin reprogram in progress")

// errNoProbePinInstaller marks every pin failed when next-hop pins are
// configured but no routing manager exists to install them: marks are
// still derived from config in rpm.Apply, so without this the probes
// would send marked-but-unbacked packets through the main table
// (Codex PR #1899 r1 MAJOR-2).
var errNoProbePinInstaller = errors.New("no routing manager; probe pins cannot be installed")

// probePinsAllFailed maps every pin's TestKey to err (nil for no pins).
func probePinsAllFailed(pins []routing.ProbePin, err error) map[string]error {
	if len(pins) == 0 {
		return nil
	}
	m := make(map[string]error, len(pins))
	for _, p := range pins {
		m[p.TestKey] = err
	}
	return m
}

// probePinKeys extracts the TestKeys of a pin set.
func probePinKeys(pins []routing.ProbePin) []string {
	keys := make([]string, 0, len(pins))
	for _, p := range pins {
		keys = append(keys, p.TestKey)
	}
	return keys
}

// applyProbePinsHeld programs the pin band with the pinned probes
// held: it pre-holds the UNION of every currently-marked (live)
// pinned test and the new pin set — live goroutines whose keys were
// removed or whose marks are about to be reassigned must not send
// during the band reprogram either (Codex PR #1899 r2) — then runs
// the installer (clear-then-program over the whole band). The caller
// publishes the real per-pin results via SetPinInstallResults: the
// retry path immediately (probe set unchanged), the full-apply path
// only AFTER rpm.Apply has drained the old goroutines and rebuilt the
// marks. Callers hold rpmMu.
func (d *Daemon) applyProbePinsHeld(applyPins func([]routing.ProbePin) map[string]error, pins []routing.ProbePin) map[string]error {
	d.rpm.HoldPinsForReprogram(probePinKeys(pins), errProbePinReprogram)
	return applyPins(pins)
}

// probePinRetryInterval is the slow periodic probe-pin health-check and retry
// cadence (#12088). The check uses a handful of netlink dumps only while probe
// pins are configured; link/address notifications make drift detection prompt.
const probePinRetryInterval = 30 * time.Second

// retainProbePinInstallFailures preserves only installer errors that the
// authoritative readback still confirms. These alone keep the legacy
// unchanged-hash immediate retry behavior; readback-only drift waits for the
// periodic monitor retry.
func retainProbePinInstallFailures(installed, verified map[string]error) map[string]error {
	if len(installed) == 0 || len(verified) == 0 {
		return nil
	}
	retained := make(map[string]error)
	for key, err := range installed {
		if _, stillFailed := verified[key]; stillFailed {
			retained[key] = err
		}
	}
	if len(retained) == 0 {
		return nil
	}
	return retained
}

// probePinEgressState distinguishes definite administrative state from a
// missing or unreadable link. Unknown is deliberately fail-closed: it cannot
// release a pin hold.
type probePinEgressState uint8

const (
	probePinEgressUnknown probePinEgressState = iota
	probePinEgressUp
	probePinEgressDown
)

// probePinEgressStateForName reports the administrative IFF_UP state for an
// egress, using the test seam when configured. Failed or incomplete lookups
// return Unknown so they cannot release a pin hold.
func (d *Daemon) probePinEgressStateForName(name string) probePinEgressState {
	if d.probePinEgressStateFn != nil {
		return d.probePinEgressStateFn(name)
	}
	link, err := netlink.LinkByName(name)
	if err != nil || link == nil || link.Attrs() == nil {
		return probePinEgressUnknown
	}
	if link.Attrs().Flags&net.FlagUp != 0 {
		return probePinEgressUp
	}
	return probePinEgressDown
}

// probePinFailuresExceptAdminDownEgress holds missing/mismatched pins unless
// LinkByName confirms the egress exists with IFF_UP clear. Bound sends on an
// admin-down link report ENETUNREACH, so those probes must remain able to drive
// loss thresholds instead of being hidden by ErrProbeSetup. Missing or
// unreadable links remain held because their state is unknown.
func (d *Daemon) probePinFailuresExceptAdminDownEgress(pins []routing.ProbePin, failed map[string]error) map[string]error {
	if len(failed) == 0 {
		return nil
	}
	filtered := make(map[string]error, len(failed))
	for key, err := range failed {
		found := false
		for _, pin := range pins {
			if pin.TestKey != key {
				continue
			}
			found = true
			if d.probePinEgressStateForName(pin.Interface) != probePinEgressDown {
				filtered[key] = err
			}
			break
		}
		if !found {
			filtered[key] = err
		}
	}
	if len(filtered) == len(failed) {
		return failed
	}
	if len(filtered) == 0 {
		return nil
	}
	return filtered
}

// verifyProbePinsLocked publishes readback failures except for a confirmed
// admin-down egress. A missing route on an up egress can false-pass through
// the main table; a missing or unreadable egress remains held because its
// state is unknown. A confirmed down link instead fails bound sends with
// ENETUNREACH and must feed RPM's loss threshold. Callers hold rpmMu. nil
// means this daemon has no readback implementation.
func (d *Daemon) verifyProbePinsLocked(pins []routing.ProbePin) {
	verify := d.probePinVerifyFn()
	if verify == nil || len(pins) == 0 {
		return
	}
	failed := d.probePinFailuresExceptAdminDownEgress(pins, verify(pins))
	// Retire installer-failure history that authoritative readback disproves:
	// without this, a later independent readback-only drift re-triggers an
	// immediate full-band retry off stale history (Astra R5-confirmation M1).
	d.rpmPinInstallFailures = retainProbePinInstallFailures(d.rpmPinInstallFailures, failed)
	if len(failed) > 0 && !d.rpmPinsFailed {
		slog.Warn("kernel probe pin drift detected — affected tests held until retry",
			"failed", len(failed))
	}
	d.rpm.SetPinInstallResults(failed)
	d.rpmPinsFailed = len(failed) > 0
}

// retryFailedProbePinsLocked re-runs the pin install against the last-applied
// effective probe set while any pin is failed, publishing installer and
// readback results without restarting probes. A first readback-detected drift
// is held by the caller and left for the next retry interval. Caller holds
// rpmMu.
func (d *Daemon) retryFailedProbePinsLocked() {
	pins := routing.BuildProbePins(d.rpmEffective, d.rpmRethMap, d.rpmCfg)
	if len(pins) == 0 {
		d.rpmPinsFailed = false
		d.rpmPinInstallFailures = nil
		d.rpm.SetPinInstallResults(nil)
		return
	}
	if !d.rpmPinsFailed {
		d.verifyProbePinsLocked(pins)
		return
	}
	applyPins := d.probePinApplyFn()
	if applyPins == nil {
		return
	}
	installFailed := d.probePinFailuresExceptAdminDownEgress(pins,
		d.applyProbePinsHeld(applyPins, pins))
	d.rpmPinInstallFailures = installFailed
	failed := installFailed
	if verify := d.probePinVerifyFn(); verify != nil {
		verified := d.probePinFailuresExceptAdminDownEgress(pins, verify(pins))
		d.rpmPinInstallFailures = retainProbePinInstallFailures(installFailed, verified)
		failed = verified
	}
	d.rpm.SetPinInstallResults(failed)
	d.rpmPinsFailed = len(failed) > 0
	if !d.rpmPinsFailed {
		slog.Info("probe pin install recovered on retry")
	}
}

// maybeStartPinRetryLoopLocked starts the pin health monitor when pins are
// configured and a readback path exists, or when failed installs need retry.
// Caller holds rpmMu.
func (d *Daemon) maybeStartPinRetryLoopLocked() {
	if d.pinRetryStopped || d.rpmPinRetryActive || d.daemonCtx == nil {
		return
	}
	pins := routing.BuildProbePins(d.rpmEffective, d.rpmRethMap, d.rpmCfg)
	if len(pins) == 0 || (!d.rpmPinsFailed && d.probePinVerifyFn() == nil) {
		return
	}
	d.rpmPinRetryActive = true
	// Bind the loop to a CANCELLABLE child of d.daemonCtx (not d.daemonCtx
	// itself, which is never cancelled in production) so shutdown can stop it
	// before FRR/routing teardown, and track it on pinRetryWg so shutdown can
	// join it (#5308). Callers hold rpmMu.
	ctx, cancel := context.WithCancel(d.daemonCtx)
	d.pinRetryCancel = cancel
	d.pinRetryWg.Add(1)
	go func() {
		defer d.pinRetryWg.Done()
		d.probePinRetryLoop(ctx)
	}()
}

// stopPinRetryLoop cancels the probePinRetryLoop goroutine and joins it. It is
// called from the shutdown sequence BEFORE FRR/routing teardown so a late
// retry tick can never run a routing-pin syscall against a torn-down routing
// manager (#5308). rpmMu is held only to read+cancel pinRetryCancel and latch
// pinRetryStopped, then RELEASED before the join: probePinRetryLoop takes rpmMu
// on both its ctx.Done() and ticker branches, so holding it across the join
// would deadlock. Idempotent / nil-safe: a loop that was never started (no pin
// failures) joins cleanly.
func (d *Daemon) stopPinRetryLoop() {
	d.rpmMu.Lock()
	if d.pinRetryStopped {
		d.rpmMu.Unlock()
		return
	}
	d.pinRetryStopped = true
	cancel := d.pinRetryCancel
	d.pinRetryCancel = nil
	d.rpmMu.Unlock()
	if cancel != nil {
		cancel()
	}
	d.pinRetryWg.Wait()
}

// stopPinRetryLoopWithBudget cancels and latches the probe-pin retry loop,
// bounding the WaitGroup join to budget (#19108). Setting pinRetryStopped
// ensures Run's defensive defer stopPinRetryLoop is an immediate no-op even if
// the join timed out.
func (d *Daemon) stopPinRetryLoopWithBudget(budget time.Duration) bool {
	d.rpmMu.Lock()
	if d.pinRetryStopped {
		d.rpmMu.Unlock()
		return true
	}
	d.pinRetryStopped = true
	cancel := d.pinRetryCancel
	d.pinRetryCancel = nil
	d.rpmMu.Unlock()
	if cancel != nil {
		cancel()
	}
	return waitGroupWithBudget(&d.pinRetryWg, "pin-retry-loop", budget)
}

// probePinRetryLoop verifies pins on link/address notifications and on
// the periodic fallback. A missing pin is held on notification/reconcile and
// restored on the next retry tick; once healthy, the loop remains active as
// long as pins are configured so later kernel deletions are detected.
// #17064: both subscriptions run as nlWatch lifetimes via
// probePinWatchPair; (re)subscribe gaps and receive errors fan into
// verifyProbePinsForAll and link/address events fan into the per-pin
// verifies, all through probePinWatchPair's single select.
func (d *Daemon) probePinRetryLoop(ctx context.Context) {
	d.probePinWatchPair(ctx)
	// Every clean ctx exit clears the active flag (ticker-done exit
	// clears it itself before returning).
	d.rpmMu.Lock()
	d.rpmPinRetryActive = false
	d.rpmMu.Unlock()
}

// probePinWatchPair owns the RPM pair lifecycle. It preserves the
// original loop exactly: conditional subscribe (only when a verify fn
// exists), independent per-socket close->retry->resubscribe+verifyAll,
// receive errors fanned into verifyAll without tearing down, the
// periodic ticker (which may end the loop), and ctx exit.
func (d *Daemon) probePinWatchPair(ctx context.Context) {
	interval := d.probePinRetryEvery
	if interval <= 0 {
		interval = probePinRetryInterval
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	resubBackoff := d.probePinResubBackoff
	if resubBackoff <= 0 {
		resubBackoff = nlWatchBackoffDefault
	}
	linkSubscribe := d.probePinLinkSubscribe
	if linkSubscribe == nil {
		linkSubscribe = defaultProbePinLinkSubscribe
	}
	addrSubscribe := d.probePinAddrSubscribe
	if addrSubscribe == nil {
		addrSubscribe = defaultProbePinAddrSubscribe
	}

	// Per-socket nlWatch lifetimes run in goroutines; their events and
	// retry timers are funnelled back into this single select so the
	// original ordering (ticker / retry / error fan-in in one goroutine,
	// rpmMu only on the ticker arm) is preserved.
	type rpmEvent struct {
		isAddr bool
		link   netlink.LinkUpdate
		addr   netlink.AddrUpdate
	}
	events := make(chan rpmEvent, 64)
	subErrors := make(chan struct{}, 1)
	signalVerify := func() {
		// nlWatch logs under the watcher name; RPM additionally fans
		// restored subscriptions (OnGap) and receive errors
		// (OnReceiveError) into a full pin verification, preserving the
		// baseline restored-success verify. Non-blocking: a pending
		// signal already guarantees a verify, so coalesced gaps need no
		// queue.
		select {
		case subErrors <- struct{}{}:
		default:
		}
	}
	onError := func(err error) { signalVerify() }
	// runSocket owns one socket's lifetimes: its nlWatch is reused across
	// runOne calls, preserving restoration state while forwarding events.
	// OnGap (signalVerify) fires on successful resubscriptions, not the
	// clean first subscribe; a first failed subscribe followed by success
	// also counts as restoration. The owner stop channel interrupts
	// runOne (closing the subscription's done channel) and joins the
	// helper before the pair owner returns.
	runSocket := func(isAddr bool) (stop func()) {
		done := make(chan struct{})
		var runOne func(context.Context) bool
		if isAddr {
			watch := &nlWatch[netlink.AddrUpdate]{
				Name:           "rpm-probe-addr",
				Subscribe:      addrSubscribe,
				Buf:            32,
				Backoff:        resubBackoff,
				OwnerDone:      done,
				OnReceiveError: onError,
				Enabled: func() bool {
					return d.probePinVerifyFn() != nil
				},
				OnGapOnlyOnRestore: true,
				OnGap:              signalVerify,
				OnEvent: func(u netlink.AddrUpdate) {
					select {
					case events <- rpmEvent{isAddr: true, addr: u}:
					case <-ctx.Done():
					case <-done:
					}
				},
			}
			runOne = watch.runOne
		} else {
			watch := &nlWatch[netlink.LinkUpdate]{
				Name:           "rpm-probe-link",
				Subscribe:      linkSubscribe,
				Buf:            32,
				Backoff:        resubBackoff,
				OwnerDone:      done,
				OnReceiveError: onError,
				Enabled: func() bool {
					return d.probePinVerifyFn() != nil
				},
				OnGapOnlyOnRestore: true,
				OnGap:              signalVerify,
				OnEvent: func(u netlink.LinkUpdate) {
					select {
					case events <- rpmEvent{link: u}:
					case <-ctx.Done():
					case <-done:
					}
				},
			}
			runOne = watch.runOne
		}
		exited := make(chan struct{})
		go func() {
			defer close(exited)
			backoff := resubBackoff
			for {
				select {
				case <-done:
					return
				case <-ctx.Done():
					return
				default:
				}
				retry := runOne(ctx)
				if !retry {
					return
				}
				// No verify here: the restoration-only OnGap signals
				// after the next successful subscribe, so pin drift
				// during the backoff window is caught on restore and
				// failed subscribes do not spam verifyAll.
				timer := time.NewTimer(backoff)
				select {
				case <-ctx.Done():
					timer.Stop()
					return
				case <-done:
					timer.Stop()
					return
				case <-timer.C:
				}
			}
		}()
		return func() {
			close(done)
			<-exited
		}
	}
	stopLink := runSocket(false)
	stopAddr := runSocket(true)
	defer stopLink()
	defer stopAddr()

	for {
		select {
		case <-ctx.Done():
			return
		case ev := <-events:
			if ev.isAddr {
				d.verifyProbePinsForAddress(ev.addr.LinkIndex)
			} else if ev.link.Attrs() != nil {
				d.verifyProbePinsForLink(ev.link.Attrs().Name)
			}
		case <-subErrors:
			d.verifyProbePinsForAll()
		case <-ticker.C:
			d.rpmMu.Lock()
			pins := routing.BuildProbePins(d.rpmEffective, d.rpmRethMap, d.rpmCfg)
			if len(pins) == 0 {
				d.rpmPinRetryActive = false
				d.rpmMu.Unlock()
				return
			}
			d.verifyProbePinsLocked(pins)
			if d.rpmPinsFailed {
				d.retryFailedProbePinsLocked()
			}
			done := !d.rpmPinsFailed && d.probePinVerifyFn() == nil
			if done {
				d.rpmPinRetryActive = false
			}
			d.rpmMu.Unlock()
			if done {
				return
			}
		}
	}
}

func (d *Daemon) verifyProbePinsForLink(name string) {
	d.rpmMu.Lock()
	defer d.rpmMu.Unlock()
	pins := routing.BuildProbePins(d.rpmEffective, d.rpmRethMap, d.rpmCfg)
	for _, pin := range pins {
		if pin.Interface == name {
			d.verifyProbePinsLocked(pins)
			return
		}
	}
}

func (d *Daemon) verifyProbePinsForAddress(linkIndex int) {
	link, err := netlink.LinkByIndex(linkIndex)
	if err != nil || link.Attrs() == nil {
		return
	}
	d.verifyProbePinsForLink(link.Attrs().Name)
}

func (d *Daemon) verifyProbePinsForAll() {
	d.rpmMu.Lock()
	defer d.rpmMu.Unlock()
	d.verifyProbePinsLocked(routing.BuildProbePins(d.rpmEffective, d.rpmRethMap, d.rpmCfg))
}

// reconcileRPM applies the RPM probe set when (and only when) the rendered
// stanza changed, returning whether a re-apply happened. Pin rules are
// reprogrammed on that same gate; unchanged-hash reconciles instead read back
// the live rule and route so kernel link/address cleanup cannot leave an
// unbacked SO_MARK. A detected drift holds the affected probe until the
// periodic retry restores the pin. The periodic loop also subscribes to
// link/address events, with a slow ticker as a gap-recovery fallback.
// Safe to call from applyConfigLocked and other reconcile paths; rpmMu
// serializes callers.
func (d *Daemon) reconcileRPM(cfg *config.Config) bool {
	return d.reconcileRPMMode(cfg, false)
}

// reconcileRPMForHATransition re-evaluates probes after an RG state change;
// newly enabled ip-monitoring probes get an immediate initial burst.
func (d *Daemon) reconcileRPMForHATransition(cfg *config.Config) bool {
	return d.reconcileRPMMode(cfg, true)
}

func (d *Daemon) reconcileRPMMode(cfg *config.Config, haTransition bool) bool {
	if d.rpm == nil || d.daemonCtx == nil || cfg == nil {
		return false
	}
	d.rpmMu.Lock()
	defer d.rpmMu.Unlock()

	var gating map[probeTestKey]int
	var rgPrimary map[int]bool
	effective := cfg.Services.RPM
	if d.cluster != nil && cfg.Chassis.Cluster != nil {
		gating = rpmProbeTestGating(cfg)
		rgPrimary = d.snapshotRPMRGPrimary(cfg, gating)
		effective = filterRPMForHAGatingWithPrimary(cfg, gating, rgPrimary)
	}
	promotedRGs := newlyPromotedRGs(d.rpmObservedRGPrimary, rgPrimary)

	var burstProbeNames map[string]struct{}
	if haTransition {
		burstProbeNames = newlyEnabledIPMonProbeNames(cfg, d.rpmEffective, effective)
	}
	// #19514: an ordinary reconcileRPM arriving on applySem ahead of the
	// debounced scheduleIPMonGating callback observes live IsLocalPrimary==true
	// and brings newly un-gated probes into effective. Detecting the RG
	// false->true edge from the same primaryship snapshot ensures whichever
	// reconcile observes the promotion first fires ApplyWithProbeBurst,
	// without spuriously bursting probes on non-promotion commits.
	if len(promotedRGs) > 0 {
		for name := range newlyEnabledPromotedIPMonProbeNames(cfg, d.rpmEffective, effective, gating, promotedRGs) {
			if burstProbeNames == nil {
				burstProbeNames = make(map[string]struct{})
			}
			burstProbeNames[name] = struct{}{}
		}
	}
	// #16636: a freshly started process is in the same position as a
	// newly promoted primary — it has no probe verdict at all, and
	// its first apply renders FRR / the helper snapshot from an empty
	// ip-monitoring overlay, withdrawing any distance-1 preferred
	// route the previous process had injected for a dead uplink.
	// Burst every ip-monitoring-referenced probe that is runnable in
	// the effective set on the first apply of this process so the
	// first verdict arrives within the burst bound instead of after
	// (successive-loss-1) x test-interval. Only the first hash-gated
	// apply bursts; later config changes keep normal cadence (or the
	// HA-takeover burst above when applicable).
	firstReconcile := !d.rpmFirstReconcileDone
	if firstReconcile {
		for name := range ipMonReferencedProbeNames(cfg, effective) {
			if burstProbeNames == nil {
				burstProbeNames = make(map[string]struct{})
			}
			burstProbeNames[name] = struct{}{}
		}
	}
	rethMap := cfg.RethToPhysical()
	h := rpmConfigHash(effective, rethMap, cfg)
	applyPins := d.probePinApplyFn()
	pins := routing.BuildProbePins(effective, rethMap, cfg)
	d.rpmEffective, d.rpmRethMap, d.rpmCfg = effective, rethMap, cfg
	d.rpmObservedRGPrimary = rgPrimary
	if h == d.activeRPMHash {
		d.rpm.SetConfigAndRethMap(cfg, rethMap)
		d.verifyProbePinsLocked(pins)
		// Retain immediate hash-gated retries only for installer failures that
		// readback still confirms. Readback-only drift is held until the monitor
		// retry tick.
		if len(d.rpmPinInstallFailures) > 0 && d.rpmPinsFailed {
			d.retryFailedProbePinsLocked()
		}
		d.maybeStartPinRetryLoopLocked()
		return false
	}

	// Pin state follows the prober lifecycle: clear-and-program the
	// reserved band alongside every probe re-apply. Hold the union of
	// old (live) and new pinned tests FIRST, then mutate the kernel band.
	// A regular Apply publishes results afterwards: old goroutines stay
	// held until StopAll drains them, and new goroutines see the real
	// results on their next gate check. The HA burst apply publishes
	// results after StopAll but before starting new goroutines, so the
	// burst cannot be consumed by the temporary reprogram hold. With no
	// installer, every configured pin is failed by definition
	// (errNoProbePinInstaller) — never let a next-hop test probe with a
	// marked-but-unbacked socket. Unlike installer/readback failures, this
	// hold is unconditional: nothing re-evaluates it if the egress comes
	// up later, so filtering it now could false-pass through the main table
	// after an egress bounce (#12088).
	d.rpm.HoldPinsForReprogram(probePinKeys(pins), errProbePinReprogram)
	var failed map[string]error
	if applyPins != nil {
		installFailed := d.probePinFailuresExceptAdminDownEgress(pins, applyPins(pins))
		d.rpmPinInstallFailures = installFailed
		failed = installFailed
		if verify := d.probePinVerifyFn(); verify != nil {
			verified := d.probePinFailuresExceptAdminDownEgress(pins, verify(pins))
			d.rpmPinInstallFailures = retainProbePinInstallFailures(installFailed, verified)
			failed = verified
		}
	} else {
		d.rpmPinInstallFailures = nil
		failed = probePinsAllFailed(pins, errNoProbePinInstaller)
	}
	if len(failed) > 0 {
		if applyPins == nil {
			slog.Warn("next-hop probe pins configured but no routing manager — pinned tests hold state",
				"pins", len(failed))
		} else {
			slog.Warn("probe pin install or readback failures — affected tests hold state until a retry succeeds",
				"failed", len(failed))
		}
	}
	d.rpmPinsFailed = applyPins != nil && len(failed) > 0
	d.maybeStartPinRetryLoopLocked()

	d.rpm.SetConfigAndRethMap(cfg, rethMap)
	if len(burstProbeNames) > 0 {
		d.rpm.ApplyWithProbeBurst(d.daemonCtx, effective, burstProbeNames, failed)
	} else {
		d.rpm.Apply(d.daemonCtx, effective)
		d.rpm.SetPinInstallResults(failed)
	}
	d.activeRPMHash = h
	d.rpmFirstReconcileDone = true
	probes := 0
	if effective != nil {
		probes = len(effective.Probes)
	}
	slog.Info("RPM probe set applied", "probes", probes)
	return true
}

// newlyEnabledIPMonProbeNames reports ip-monitoring probes that gained at
// least one runnable test in effective versus previous, for the HA takeover
// burst. The gate is probe-membership (rpmProbeGatingRGs is only an
// in-scope marker here): with per-test gating (#15074) a probe that was
// already partly running on this node is not re-burst — its newly enabled
// tests join on the normal hash-gated apply — while a probe that becomes
// runnable at all still bursts as before.
func newlyEnabledIPMonProbeNames(cfg *config.Config, previous, effective *config.RPMConfig) map[string]struct{} {
	if cfg == nil || previous == nil || effective == nil || cfg.Services.IPMonitoring == nil {
		return nil
	}
	gated := rpmProbeGatingRGs(cfg)
	var burst map[string]struct{}
	for _, policy := range cfg.Services.IPMonitoring.Policies {
		if policy == nil || policy.MatchRPMProbe == "" {
			continue
		}
		name := policy.MatchRPMProbe
		if _, isHAGated := gated[name]; !isHAGated {
			continue
		}
		if _, wasActive := previous.Probes[name]; wasActive {
			continue
		}
		if probe, nowActive := effective.Probes[name]; !nowActive || probe == nil {
			continue
		}
		if burst == nil {
			burst = make(map[string]struct{})
		}
		burst[name] = struct{}{}
	}
	return burst
}

// newlyPromotedRGs reports redundancy groups that transitioned from an
// explicitly observed non-primary state (false) to primary (true) between
// consecutive reconcileRPMMode snapshots (#19514). RGs unseen in prev or
// already primary in prev are excluded so new-RG or steady-primary commits
// do not trigger spurious takeover bursts.
func newlyPromotedRGs(prev, cur map[int]bool) map[int]struct{} {
	if len(prev) == 0 || len(cur) == 0 {
		return nil
	}
	var promoted map[int]struct{}
	for rgID, nowPrimary := range cur {
		if !nowPrimary {
			continue
		}
		if wasPrimary, known := prev[rgID]; known && !wasPrimary {
			if promoted == nil {
				promoted = make(map[int]struct{})
			}
			promoted[rgID] = struct{}{}
		}
	}
	return promoted
}

// newlyEnabledPromotedIPMonProbeNames reports ip-monitoring-referenced probes
// that transitioned from absent in previous to active in effective AND have at
// least one runnable test in effective gated on an RG in promotedRGs (#19514).
// Keeping the check scoped to promotedRGs prevents a concurrent config commit
// adding a probe on an already-primary RG from spuriously bursting.
func newlyEnabledPromotedIPMonProbeNames(cfg *config.Config, previous, effective *config.RPMConfig, gating map[probeTestKey]int, promotedRGs map[int]struct{}) map[string]struct{} {
	if cfg == nil || effective == nil || cfg.Services.IPMonitoring == nil || len(gating) == 0 || len(promotedRGs) == 0 {
		return nil
	}
	var burst map[string]struct{}
	for _, policy := range cfg.Services.IPMonitoring.Policies {
		if policy == nil || policy.MatchRPMProbe == "" {
			continue
		}
		name := policy.MatchRPMProbe
		if previous != nil {
			if _, wasActive := previous.Probes[name]; wasActive {
				continue
			}
		}
		probe, nowActive := effective.Probes[name]
		if !nowActive || probe == nil {
			continue
		}
		promoted := false
		for testName := range probe.Tests {
			if rgID, gated := gating[probeTestKey{name, testName}]; gated {
				if _, ok := promotedRGs[rgID]; ok {
					promoted = true
					break
				}
			}
		}
		if !promoted {
			continue
		}
		if burst == nil {
			burst = make(map[string]struct{})
		}
		burst[name] = struct{}{}
	}
	return burst
}

// ipMonReferencedProbeNames reports every ip-monitoring-referenced
// probe that is runnable in effective (#16636 process-start burst).
// Unlike newlyEnabledIPMonProbeNames it has no HA-gating or
// previously-active filter: on a fresh process every referenced
// probe lacks a verdict, standalone deployments included.
func ipMonReferencedProbeNames(cfg *config.Config, effective *config.RPMConfig) map[string]struct{} {
	if cfg == nil || effective == nil || cfg.Services.IPMonitoring == nil {
		return nil
	}
	var burst map[string]struct{}
	for _, policy := range cfg.Services.IPMonitoring.Policies {
		if policy == nil || policy.MatchRPMProbe == "" {
			continue
		}
		name := policy.MatchRPMProbe
		if probe, active := effective.Probes[name]; !active || probe == nil {
			continue
		}
		if burst == nil {
			burst = make(map[string]struct{})
		}
		burst[name] = struct{}{}
	}
	return burst
}
