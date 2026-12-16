package frr

import (
	"context"
	"log/slog"
	"net/netip"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/psaab/xpf/pkg/config"
)

// #19109 + #19122: graceful HA shutdown withdrawal for FRR state that neither
// VIP removal nor the #19083 static-NHT blackhole filter withdraws on its own:
//
//   - #19109: RG0-following global IGP interfaces (OSPFv2, OSPFv3, IS-IS, RIP),
//     BGP neighbors, and non-RETH peerings inside RETH-bearing virtual-router
//     VRFs whose addresses are not data-RG VIPs and therefore keep advertising
//     after direct-VIP / VRRP teardown (plus RETH-member link-local/L2 IGPs).
//   - #19122: interface-qualified IPv4 gateways (`ip route P GW IFACE`),
//     interface-only IPv4/IPv6 statics (`ip|ipv6 route P IFACE`), and IPv6
//     link-local next hops (`ipv6 route P fe80::... [IFACE]`). FRR staticd
//     bypasses NHT for IFNAME classes and keeps them active as long as the
//     interface exists.
//
// Candidates are single-sourced from rendered config (`buildManagedSection` on
// a read-only throwaway Manager) so every fail-closed auth/NET/conflict belt
// (#14388/#14397/#14398/#14977/#15013/#16625/#16628/#16865/#17735/#19255/#19296)
// applies identically. StopWithGracefulWithdraw executes per-section isolated
// `vtysh` batches (BGP, interface-mode IGPs, RIP, IFNAME statics) under
// reloadMu inside shutdownFRRStopCap (2.5s), without writing frr.conf or
// running frr-reload.py, so an already-absent line in one section can never
// fail-stop `vtysh -c` and abort withdrawal of live peerings in other sections.
// BGP neighbors use `no neighbor <addr>` (never `neighbor shutdown`) so the
// next startup restores cleanly under both `frr-reload.py` and additive
// `vtysh -f`.

// GracefulShutdownWithdrawInput supplies the rendered-ownership views needed
// during a planned peered HA stop:
//   - AllOwned: all RGs and RG0 owned (superset used when degraded or frr.conf
//     is unreadable, and to define the HA-managed candidate universe).
//   - PreResignOwned: the node's actual pre-resign primary RG + RG0 ownership
//     snapshot (so multi-RG splits only withdraw the RGs this node actually
//     owned, and clean standbys match AllDemoted and emit zero batches).
//   - AllDemoted: all RGs and RG0 demoted (node-local baseline that must not be
//     withdrawn).
type GracefulShutdownWithdrawInput struct {
	AllOwned       *FullConfig
	PreResignOwned *FullConfig
	AllDemoted     *FullConfig
}

// staticRouteModifierKeywords19122 are FRR static-route modifier keywords that
// can appear after a prefix/next-hop and are never interface names.
var staticRouteModifierKeywords19122 = map[string]bool{
	"vrf":         true,
	"table":       true,
	"tag":         true,
	"nexthop-vrf": true,
	"onlink":      true,
	"bfd":         true,
	"label":       true,
	"color":       true,
	"segments":    true,
}

// IsStaticIFNAMEClass19122 reports whether a rendered FRR static route line
// belongs to the #19122 IFNAME-class residual that #19083 NHT and zebra's
// global-v6 connected check do not withdraw after a graceful HA stop:
//
//  1. IPv4 gateway + interface (`ip route P GW IFACE ...`)
//  2. Interface-only IPv4/IPv6 (`ip|ipv6 route P IFACE ...`)
//  3. IPv6 link-local gateway with or without interface (`ipv6 route P fe80::... [IFACE] ...`)
//
// Plain IPv4/IPv6 gateways (#19083 NHT-covered, with any trailing modifiers
// such as distance/vrf/table/tag/nexthop-vrf/onlink/bfd/label/color/segments),
// global IPv6 gateway+interface (zebra connected-covered), negative routes
// (`Null0`, `reject`, `blackhole`), invalid prefixes, and family mismatches
// return false.
func IsStaticIFNAMEClass19122(line string) bool {
	f := strings.Fields(line)
	if len(f) < 4 || (f[0] != "ip" && f[0] != "ipv6") || f[1] != "route" {
		return false
	}
	if !validFRRRoutePrefix(f[2]) {
		return false
	}
	isV6 := f[0] == "ipv6"
	if (config.FRRAddrFamily(f[2]) == "v6") != isV6 {
		return false
	}
	tok3 := f[3]
	if isNegativeStaticTarget19122(tok3) {
		return false
	}
	gw, err := netip.ParseAddr(tok3)
	if err != nil {
		// Non-IP first hop operand: interface-only static iff it is neither a
		// numeric distance nor a static-route modifier keyword.
		if allDigits19050(tok3) || staticRouteModifierKeywords19122[strings.ToLower(tok3)] {
			return false
		}
		return true
	}
	if isV6 {
		if !gw.Is6() || gw.Is4In6() {
			return false
		}
		// IPv6 link-local gateway (with or without interface) is #19122;
		// global IPv6 gateway (plain -> #19083 NHT, gw+ifname -> zebra
		// connected check) is not.
		return gw.IsLinkLocalUnicast()
	}
	if !gw.Is4() {
		return false
	}
	// IPv4 gateway: #19122 iff f[4] exists and is an interface token (not
	// numeric distance, not negative target, not an IP, and not an FRR
	// static-route modifier keyword).
	if len(f) < 5 {
		return false
	}
	tok4 := f[4]
	if allDigits19050(tok4) || isNegativeStaticTarget19122(tok4) || staticRouteModifierKeywords19122[strings.ToLower(tok4)] {
		return false
	}
	if _, err := netip.ParseAddr(tok4); err == nil {
		return false
	}
	return true
}

func isNegativeStaticTarget19122(tok string) bool {
	switch strings.ToLower(tok) {
	case "null0", "reject", "blackhole":
		return true
	default:
		return false
	}
}

type ifaceAreaKey19109 struct {
	iface   string
	areaKey string
}

type headerItemKey19109 struct {
	header string
	item   string
}

type managedSectionPresence19109 struct {
	statics   map[string]string             // normalized -> exact rendered static line
	ospfArea  map[ifaceAreaKey19109]string  // (iface, areaKey) -> exact rendered areaID
	ospf6Area map[ifaceAreaKey19109]string  // (iface, areaKey) -> exact rendered areaID
	isisIface map[string]bool               // iface -> true
	ripNet    map[headerItemKey19109]bool   // (router rip[ vrf X], iface) -> true
	bgpNeigh  map[headerItemKey19109]string // (router bgp AS[ vrf X], canonAddr) -> exact rendered addr
}

func parseManagedSectionPresence19109(managedSection string) managedSectionPresence19109 {
	p := managedSectionPresence19109{
		statics:   make(map[string]string),
		ospfArea:  make(map[ifaceAreaKey19109]string),
		ospf6Area: make(map[ifaceAreaKey19109]string),
		isisIface: make(map[string]bool),
		ripNet:    make(map[headerItemKey19109]bool),
		bgpNeigh:  make(map[headerItemKey19109]string),
	}
	if managedSection == "" {
		return p
	}
	mode := ""
	curIface := ""
	curHeader := ""
	for _, raw := range strings.Split(managedSection, "\n") {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" || strings.HasPrefix(trimmed, "!") {
			if trimmed == "!" {
				mode, curIface, curHeader = "", "", ""
			}
			continue
		}
		indented := len(raw) > 0 && (raw[0] == ' ' || raw[0] == '\t')
		if !indented {
			if trimmed == "exit" {
				mode, curIface, curHeader = "", "", ""
				continue
			}
			mode, curIface, curHeader = "", "", ""
			switch {
			case isStaticRouteLine19050(trimmed):
				norm := normalizeRouteLine19050(trimmed)
				if _, seen := p.statics[norm]; !seen {
					p.statics[norm] = trimmed
				}
			case strings.HasPrefix(trimmed, "interface "):
				mode = "iface"
				curIface = strings.TrimSpace(strings.TrimPrefix(trimmed, "interface "))
			case trimmed == "router rip" || strings.HasPrefix(trimmed, "router rip vrf "):
				mode = "rip"
				curHeader = trimmed
			case strings.HasPrefix(trimmed, "router bgp "):
				mode = "bgp"
				curHeader = trimmed
			}
			continue
		}
		if trimmed == "exit" {
			mode, curIface, curHeader = "", "", ""
			continue
		}
		switch mode {
		case "iface":
			switch {
			case strings.HasPrefix(trimmed, "ip ospf area "):
				areaID := strings.TrimSpace(strings.TrimPrefix(trimmed, "ip ospf area "))
				key := ifaceAreaKey19109{iface: curIface, areaKey: ospfAreaIdentity11400(areaID)}
				if _, seen := p.ospfArea[key]; !seen {
					p.ospfArea[key] = areaID
				}
			case strings.HasPrefix(trimmed, "ipv6 ospf6 area "):
				areaID := strings.TrimSpace(strings.TrimPrefix(trimmed, "ipv6 ospf6 area "))
				key := ifaceAreaKey19109{iface: curIface, areaKey: ospfAreaIdentity11400(areaID)}
				if _, seen := p.ospf6Area[key]; !seen {
					p.ospf6Area[key] = areaID
				}
			case trimmed == "ip router isis xpf" || trimmed == "ipv6 router isis xpf":
				p.isisIface[curIface] = true
			}
		case "rip":
			if strings.HasPrefix(trimmed, "network ") {
				iface := strings.TrimSpace(strings.TrimPrefix(trimmed, "network "))
				p.ripNet[headerItemKey19109{header: curHeader, item: iface}] = true
			}
		case "bgp":
			f := strings.Fields(trimmed)
			if len(f) >= 4 && f[0] == "neighbor" && f[2] == "remote-as" {
				key := headerItemKey19109{
					header: curHeader,
					item:   config.CanonicalBGPNeighborIdentity(f[1]),
				}
				if _, seen := p.bgpNeigh[key]; !seen {
					p.bgpNeigh[key] = f[1]
				}
			}
		}
	}
	return p
}

// renderManagedSectionReadOnly19109 renders fc through the canonical
// buildManagedSection pipeline on a throwaway Manager and shallow copy of fc,
// guaranteeing 100% parity with all protocol/static fail-closed belts without
// mutating the live Manager's render state (quarantined, narrowed, ripGroupIdx)
// or the caller's FullConfig.
func renderManagedSectionReadOnly19109(fc *FullConfig) string {
	if fc == nil {
		return ""
	}
	cp := *fc
	return (&Manager{}).buildManagedSection(&cp)
}

func sortRouterHeaders19109(headers []string) {
	sort.Slice(headers, func(i, j int) bool {
		vi := strings.Contains(headers[i], " vrf ")
		vj := strings.Contains(headers[j], " vrf ")
		if vi != vj {
			return !vi // default VRF before named VRFs
		}
		return headers[i] < headers[j]
	})
}

// buildGracefulShutdownWithdrawBatchesLocked computes the ordered, per-section
// isolated vtysh withdrawal batches for #19109 (BGP neighbors, interface-mode
// IGPs, RIP) and #19122 (IFNAME-class owned statics). Caller holds reloadMu.
//
// Section isolation prevents FRR `vtysh -c` fail-stop behavior
// (`CMD_WARNING_CONFIG_FAILED`) on an already-absent line in one section from
// aborting withdrawal of live peerings in subsequent sections. Order puts
// highest-impact dynamic routing peerings first: BGP -> IGP -> RIP -> statics.
//
// Candidate gating:
//   - Every candidate is drawn from rendered AllOwned \ rendered AllDemoted
//     (and for statics, filtered by IsStaticIFNAMEClass19122).
//   - When clean (!m.degraded.Load() && !forceAll), a candidate is included iff
//     it is present in live managedSection OR in rendered PreResignOwned (the
//     node's actual pre-resign primary RG set). Clean peered standbys therefore
//     produce 0 batches, and multi-RG splits never emit unowned RG items.
//   - When degraded or frr.conf was unreadable (forceAll), the full
//     AllOwned \ AllDemoted candidate set is emitted across isolated sections.
func (m *Manager) buildGracefulShutdownWithdrawBatchesLocked(in GracefulShutdownWithdrawInput, managedSection string, forceAll bool) [][]string {
	if in.AllOwned == nil || in.AllDemoted == nil {
		return nil
	}
	includeAll := forceAll || m.degraded.Load()

	allSnap := parseManagedSectionPresence19109(renderManagedSectionReadOnly19109(in.AllOwned))
	demotedSnap := parseManagedSectionPresence19109(renderManagedSectionReadOnly19109(in.AllDemoted))
	var preResignSnap, liveSnap managedSectionPresence19109
	if !includeAll {
		preResignSnap = parseManagedSectionPresence19109(renderManagedSectionReadOnly19109(in.PreResignOwned))
		liveSnap = parseManagedSectionPresence19109(managedSection)
	}

	var batches [][]string

	// Section 1: #19109 BGP neighbors (default + non-forwarding VRF instances).
	// Emits `no neighbor <addr>`, NEVER `neighbor <addr> shutdown`.
	bgpByHeader := make(map[string][]string)
	for key, addr := range allSnap.bgpNeigh {
		if _, kept := demotedSnap.bgpNeigh[key]; kept {
			continue
		}
		if !includeAll {
			_, inLive := liveSnap.bgpNeigh[key]
			_, inPre := preResignSnap.bgpNeigh[key]
			if !inLive && !inPre {
				continue
			}
		}
		bgpByHeader[key.header] = append(bgpByHeader[key.header], addr)
	}
	if len(bgpByHeader) > 0 {
		headers := make([]string, 0, len(bgpByHeader))
		for h := range bgpByHeader {
			headers = append(headers, h)
		}
		sortRouterHeaders19109(headers)
		var bgpLines []string
		for _, h := range headers {
			addrs := bgpByHeader[h]
			sort.Strings(addrs)
			bgpLines = append(bgpLines, h)
			for _, addr := range addrs {
				bgpLines = append(bgpLines, "no neighbor "+addr)
			}
			bgpLines = append(bgpLines, "exit")
		}
		batches = append(batches, bgpLines)
	}

	// Section 2: #19109 interface-mode IGPs (OSPFv2, OSPFv3, IS-IS).
	type ifaceIGPWithdraw struct {
		ospf   []string
		ospfv3 []string
		isis   bool
	}
	byIface := make(map[string]*ifaceIGPWithdraw)
	ensureIface := func(name string) *ifaceIGPWithdraw {
		entry := byIface[name]
		if entry == nil {
			entry = &ifaceIGPWithdraw{}
			byIface[name] = entry
		}
		return entry
	}
	for key, areaID := range allSnap.ospfArea {
		if _, kept := demotedSnap.ospfArea[key]; kept {
			continue
		}
		if !includeAll {
			_, inLive := liveSnap.ospfArea[key]
			_, inPre := preResignSnap.ospfArea[key]
			if !inLive && !inPre {
				continue
			}
		}
		ensureIface(key.iface).ospf = append(ensureIface(key.iface).ospf, "no ip ospf area "+areaID)
	}
	for key, areaID := range allSnap.ospf6Area {
		if _, kept := demotedSnap.ospf6Area[key]; kept {
			continue
		}
		if !includeAll {
			_, inLive := liveSnap.ospf6Area[key]
			_, inPre := preResignSnap.ospf6Area[key]
			if !inLive && !inPre {
				continue
			}
		}
		ensureIface(key.iface).ospfv3 = append(ensureIface(key.iface).ospfv3, "no ipv6 ospf6 area "+areaID)
	}
	for iface := range allSnap.isisIface {
		if demotedSnap.isisIface[iface] {
			continue
		}
		if !includeAll && !liveSnap.isisIface[iface] && !preResignSnap.isisIface[iface] {
			continue
		}
		ensureIface(iface).isis = true
	}
	if len(byIface) > 0 {
		ifaceNames := make([]string, 0, len(byIface))
		for name := range byIface {
			ifaceNames = append(ifaceNames, name)
		}
		sort.Strings(ifaceNames)
		if includeAll {
			// #20115: in degraded/forceAll mode, AllOwned \ AllDemoted can
			// include peer-owned interfaces that FRR never configured. Because
			// `vtysh -c` fails-stop on CMD_WARNING_CONFIG_FAILED, isolate each
			// interface/protocol withdrawal into its own batch so an absent
			// early line never aborts withdrawal of later live IGP adjacencies.
			for _, name := range ifaceNames {
				entry := byIface[name]
				sort.Strings(entry.ospf)
				sort.Strings(entry.ospfv3)
				for _, cmd := range entry.ospf {
					batches = append(batches, []string{"interface " + name, cmd, "exit"})
				}
				for _, cmd := range entry.ospfv3 {
					batches = append(batches, []string{"interface " + name, cmd, "exit"})
				}
				if entry.isis {
					batches = append(batches, []string{"interface " + name, "no ip router isis xpf", "no ipv6 router isis xpf", "exit"})
				}
			}
		} else {
			var igpLines []string
			for _, name := range ifaceNames {
				entry := byIface[name]
				sort.Strings(entry.ospf)
				sort.Strings(entry.ospfv3)
				igpLines = append(igpLines, "interface "+name)
				igpLines = append(igpLines, entry.ospf...)
				igpLines = append(igpLines, entry.ospfv3...)
				if entry.isis {
					igpLines = append(igpLines, "no ip router isis xpf", "no ipv6 router isis xpf")
				}
				igpLines = append(igpLines, "exit")
			}
			batches = append(batches, igpLines)
		}
	}

	// Section 3: #19109 RIP (`router rip[ vrf <vrf>]`).
	ripByHeader := make(map[string][]string)
	for key := range allSnap.ripNet {
		if demotedSnap.ripNet[key] {
			continue
		}
		if !includeAll && !liveSnap.ripNet[key] && !preResignSnap.ripNet[key] {
			continue
		}
		ripByHeader[key.header] = append(ripByHeader[key.header], key.item)
	}
	if len(ripByHeader) > 0 {
		headers := make([]string, 0, len(ripByHeader))
		for h := range ripByHeader {
			headers = append(headers, h)
		}
		sortRouterHeaders19109(headers)
		var ripLines []string
		for _, h := range headers {
			ifaces := ripByHeader[h]
			sort.Strings(ifaces)
			ripLines = append(ripLines, h)
			for _, iface := range ifaces {
				ripLines = append(ripLines, "no network "+iface)
			}
			ripLines = append(ripLines, "exit")
		}
		batches = append(batches, ripLines)
	}

	// Section 4: #19122 IFNAME-class owned statics (AllOwned \ AllDemoted).
	var staticLines []string
	for norm, exact := range allSnap.statics {
		if _, kept := demotedSnap.statics[norm]; kept {
			continue
		}
		if !IsStaticIFNAMEClass19122(exact) {
			continue
		}
		if !includeAll {
			_, inLive := liveSnap.statics[norm]
			_, inPre := preResignSnap.statics[norm]
			if !inLive && !inPre {
				continue
			}
		}
		staticLines = append(staticLines, "no "+exact)
	}
	if len(staticLines) > 0 {
		sort.Strings(staticLines)
		batches = append(batches, staticLines)
	}

	return batches
}

// buildGracefulShutdownWithdrawLinesLocked returns the flattened withdrawal
// lines across all sections. Caller holds reloadMu.
func (m *Manager) buildGracefulShutdownWithdrawLinesLocked(in GracefulShutdownWithdrawInput, managedSection string) []string {
	batches := m.buildGracefulShutdownWithdrawBatchesLocked(in, managedSection, false)
	var out []string
	for _, b := range batches {
		out = append(out, b...)
	}
	return out
}

// readManagedSectionLocked19109 returns the xpf-managed section from frr.conf.
// Caller holds reloadMu. Missing file or missing markers return "", nil.
func (m *Manager) readManagedSectionLocked19109() (string, error) {
	if m.frrConf == "" {
		return "", nil
	}
	data, err := readFRRConfNoFollow19532(m.frrConf)
	if err != nil {
		if os.IsNotExist(err) {
			return "", nil
		}
		return "", err
	}
	section, ok := extractManagedSection(string(data))
	if !ok {
		return "", nil
	}
	return section, nil
}

func waitWGWithContext19109(ctx context.Context, wg *sync.WaitGroup) bool {
	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()
	select {
	case <-done:
		return true
	case <-ctx.Done():
		return false
	}
}

func (m *Manager) logOwedStaticNHTAbandoned19109(reason string) {
	m.nhtRebindMu.Lock()
	owed := m.nhtRebindOwed || m.nhtRebindRunning
	m.nhtRebindMu.Unlock()
	if owed {
		slog.Error("frr: stopping with a static NHT re-evaluation owed (" + reason + "); a static registered since the last NHT event may stay an active, exportable route (#19083)")
	}
}

// StopWithGracefulWithdraw stops background FRR workers and, when in is
// non-nil, executes bounded per-section vtysh withdrawal batches for #19109
// (HA-managed IGP/BGP peerings) and #19122 (IFNAME-class owned statics) without
// modifying frr.conf or running frr-reload.py. Any owed #19083 static-NHT
// rebind cooperates inside ctx's budget in a separate batch.
func (m *Manager) StopWithGracefulWithdraw(ctx context.Context, in *GracefulShutdownWithdrawInput) {
	if ctx == nil {
		ctx = context.Background()
	}
	m.stopInternal(ctx, in, false)
}

func (m *Manager) stopInternal(ctx context.Context, in *GracefulShutdownWithdrawInput, useLegacyNHTBudget bool) {
	if ctx == nil {
		ctx = context.Background()
	}
	// Disable BEFORE waiting (Codex code-r1 M1): an in-flight commit
	// reaching its degraded handling after Stop() starts must not
	// retryWG.Add a new episode behind the Wait (WaitGroup Add/Wait
	// misuse + a leaked goroutine). retryEnabled is read and Add(1)
	// happens under the same retryMu, so any ensure either completed
	// its Add before this disable or observes it and spawns nothing.
	m.retryMu.Lock()
	m.retryEnabled = false
	m.fastStopped = true // #19050: no fast install starts behind the Wait below
	m.retryMu.Unlock()
	if m.mgrCancel != nil {
		m.mgrCancel()
	}
	if useLegacyNHTBudget || ctx.Done() == nil {
		m.retryWG.Wait()
		// The cancel above kills an in-flight fast vtysh at once, so this join is
		// bounded by process teardown, not by reloadTimeout.
		m.fastWG.Wait()
	} else {
		if !waitWGWithContext19109(ctx, &m.retryWG) {
			slog.Warn("frr: timed out waiting for degraded-retry worker during graceful shutdown (#19109, #19122)", "err", ctx.Err())
			m.logOwedStaticNHTAbandoned19109("degraded-retry worker wait timed out")
			return
		}
		if !waitWGWithContext19109(ctx, &m.fastWG) {
			slog.Warn("frr: timed out waiting for fast-install worker during graceful shutdown (#19109, #19122)", "err", ctx.Err())
			m.logOwedStaticNHTAbandoned19109("fast-install worker wait timed out")
			return
		}
	}

	if in == nil && useLegacyNHTBudget {
		// #19083: a requested static-NHT rebind no drain completed is settled
		// here, after the workers above exited, with its own bounded context. It
		// runs AFTER the fast-install join, so a line a just-finished batch
		// registered is covered.
		m.settleOwedStaticNHTRebind19083()
		return
	}

	m.nhtRebindMu.Lock()
	nhtBusy := m.nhtRebindOwed || m.nhtRebindRunning
	m.nhtRebindMu.Unlock()
	if !nhtBusy && in == nil {
		return
	}
	ex, ok := m.executor().(vtyshConfigExecutor19083)
	if !ok {
		return
	}

	lockCtx := ctx
	var lockCancel context.CancelFunc
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		lockCtx, lockCancel = context.WithTimeout(ctx, staticNHTStopBudget19083)
		defer lockCancel()
	}
	for !m.reloadMu.TryLock() {
		if lockCtx.Err() != nil {
			if nhtBusy {
				slog.Error("frr: stopping with a static NHT re-evaluation owed while the FRR writer lock is busy; a static registered since the last NHT event may stay an active, exportable route (#19083)")
			}
			if in != nil {
				slog.Warn("frr: graceful HA shutdown withdrawal skipped because FRR writer lock remained busy (#19109, #19122)", "err", lockCtx.Err())
			}
			return
		}
		timer := time.NewTimer(5 * time.Millisecond)
		select {
		case <-lockCtx.Done():
			timer.Stop()
		case <-timer.C:
		}
	}
	defer m.reloadMu.Unlock()

	m.nhtRebindMu.Lock()
	nhtOwed := m.nhtRebindOwed
	m.nhtRebindOwed = false
	m.nhtRebindMu.Unlock()

	// Single read of frr.conf under reloadMu feeds both withdrawal gating and
	// the #19083 static-NHT bound check (zero redundant disk I/O).
	managedSection, confReadErr := m.readManagedSectionLocked19109()
	if confReadErr != nil {
		slog.Warn("frr: unable to read frr.conf managed section during graceful HA shutdown; proceeding conservatively (#19109, #19122)", "err", confReadErr)
	}

	var withdrawBatches [][]string
	if in != nil {
		withdrawBatches = m.buildGracefulShutdownWithdrawBatchesLocked(*in, managedSection, confReadErr != nil)
	}

	needWithdraw := len(withdrawBatches) > 0
	needNHT := false
	if nhtOwed {
		if confReadErr != nil {
			slog.Error("frr: the static NHT re-evaluation owed at stop failed; a static registered since the last NHT event may stay an active, exportable route (#19083)", "err", confReadErr)
		} else {
			_, _, needNHT = findMarkerLine(managedSection, 0, staticNHTBindLines19083(clusterStaticNHTRouteMap19083)[0])
		}
	}
	if !needWithdraw && !needNHT {
		return
	}

	// Cooperate between graceful withdrawal and any owed #19083 NHT rebind in
	// separate VtyshConfigLines batches. When both are needed, split remaining
	// budget 50/50 (rem/2, never starving owed NHT even when rem < 100ms).
	if needWithdraw {
		if ctx.Err() != nil {
			slog.Warn("frr: graceful HA shutdown withdrawal skipped because shutdown budget expired (#19109, #19122)", "err", ctx.Err())
		} else {
			wctx := ctx
			var wcancel context.CancelFunc
			if dl, hasDeadline := ctx.Deadline(); !hasDeadline {
				wctx, wcancel = context.WithTimeout(ctx, staticNHTStopBudget19083)
			} else if needNHT {
				rem := time.Until(dl)
				if rem > 0 {
					split := rem / 2
					if split <= 0 {
						split = rem
					}
					wctx, wcancel = context.WithTimeout(ctx, split)
				}
			}
			totalLines := 0
			succeededBatches := 0
			for i, batch := range withdrawBatches {
				if wctx.Err() != nil {
					slog.Warn("frr: graceful HA shutdown withdrawal budget expired before remaining section batches (#19109, #19122)",
						"completed_batches", i, "total_batches", len(withdrawBatches), "err", wctx.Err())
					break
				}
				out, err := ex.VtyshConfigLines(wctx, batch)
				if err != nil {
					slog.Warn("frr: graceful HA shutdown withdrawal section batch failed; continuing remaining sections (#19109, #19122)",
						"batch", i+1, "total_batches", len(withdrawBatches), "lines", len(batch),
						"err", m.scrubErrorLocked(err),
						"output", strings.TrimSpace(m.scrubOutputLocked(string(out))))
					if wctx.Err() != nil {
						break
					}
					continue
				}
				succeededBatches++
				totalLines += len(batch)
			}
			if wcancel != nil {
				wcancel()
			}
			if succeededBatches > 0 {
				slog.Info("frr: withdrew HA-managed peerings and IFNAME-class statics on graceful HA shutdown (#19109, #19122)",
					"batches", succeededBatches, "total_batches", len(withdrawBatches), "lines", totalLines)
			}
		}
	}

	if needNHT {
		if ctx.Err() != nil {
			slog.Error("frr: the static NHT re-evaluation owed at stop failed; a static registered since the last NHT event may stay an active, exportable route (#19083)", "err", ctx.Err())
			return
		}
		nctx := ctx
		var ncancel context.CancelFunc
		if _, hasDeadline := ctx.Deadline(); !hasDeadline {
			nctx, ncancel = context.WithTimeout(ctx, staticNHTStopBudget19083)
			defer ncancel()
		}
		if err := m.rebindStaticNHTAlreadyBoundLocked19083(nctx, ex); err != nil {
			slog.Error("frr: the static NHT re-evaluation owed at stop failed; a static registered since the last NHT event may stay an active, exportable route (#19083)", "err", err)
			return
		}
		slog.Info("frr: settled the static NHT re-evaluation owed at stop (#19083)")
	}
}
