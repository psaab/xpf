package frr

import (
	"context"
	"fmt"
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
//   - #19122: interface-qualified IPv4 gateways (`ip route P GW IFACE`),
//     interface-only IPv4/IPv6 statics (`ip|ipv6 route P IFACE`), and IPv6
//     link-local next hops (`ipv6 route P fe80::... [IFACE]`). FRR staticd
//     bypasses NHT for IFNAME classes and keeps them active as long as the
//     interface exists.
//   - #19109: RG0-following global IGP interfaces (OSPFv2, OSPFv3, IS-IS, RIP)
//     and BGP neighbors whose addresses are not data-RG VIPs and therefore keep
//     advertising after direct-VIP / VRRP teardown.
//
// StopWithGracefulWithdraw runs a single bounded `vtysh` configuration batch
// under reloadMu inside shutdownFRRStopCap (2.5s), without writing frr.conf or
// running frr-reload.py, and cooperates with any owed #19083 static-NHT rebind.
// BGP neighbors are removed via `no neighbor <addr>` (never `neighbor shutdown`)
// so the next startup restores cleanly under both `frr-reload.py` and the
// additive `vtysh -f` fallback.

// GracefulShutdownWithdrawInput supplies the synthetic ownership views and
// pre-resign ownership snapshot needed to build the #19109/#19122 withdrawal
// batch during a planned HA shutdown.
type GracefulShutdownWithdrawInput struct {
	AllOwned             *FullConfig
	WithoutGlobal        *FullConfig
	AllDemoted           *FullConfig
	PreResignGlobalOwned bool
	PreResignAnyRGOwned  bool
}

// IsStaticIFNAMEClass19122 reports whether a rendered FRR static route line
// belongs to the #19122 IFNAME-class residual that #19083 NHT and zebra's
// global-v6 connected check do not withdraw after a graceful HA stop:
//
//  1. IPv4 gateway + interface (`ip route P GW IFACE ...`)
//  2. Interface-only IPv4/IPv6 (`ip|ipv6 route P IFACE ...`)
//  3. IPv6 link-local gateway with or without interface (`ipv6 route P fe80::... [IFACE] ...`)
//
// Plain IPv4/IPv6 gateways (#19083 NHT-covered), global IPv6 gateway+interface
// (zebra connected-covered), and negative routes (`Null0`, `reject`,
// `blackhole`) return false. Trailing `vrf <name>`, `table <id>`, and numeric
// admin distance modifiers are stripped before classification.
func IsStaticIFNAMEClass19122(line string) bool {
	f := strings.Fields(line)
	if len(f) < 4 || (f[0] != "ip" && f[0] != "ipv6") || f[1] != "route" {
		return false
	}
	hop := f[3:]
	for {
		n := len(hop)
		switch {
		case n >= 2 && hop[n-2] == "vrf":
			hop = hop[:n-2]
			continue
		case n >= 2 && hop[n-2] == "table":
			hop = hop[:n-2]
			continue
		case n >= 1 && allDigits19050(hop[n-1]):
			hop = hop[:n-1]
			continue
		}
		break
	}
	if len(hop) == 0 {
		return false
	}
	if isNegativeStaticTarget19122(hop[0]) {
		return false
	}
	switch len(hop) {
	case 1:
		gw, err := netip.ParseAddr(hop[0])
		if err != nil {
			// Interface-only IPv4 or IPv6 static route.
			return true
		}
		// Bare IPv6 link-local gateway (without interface).
		return f[0] == "ipv6" && gw.Is6() && !gw.Is4In6() && gw.IsLinkLocalUnicast()
	case 2:
		if isNegativeStaticTarget19122(hop[1]) {
			return false
		}
		gw, err := netip.ParseAddr(hop[0])
		if err != nil {
			return false
		}
		if f[0] == "ip" && gw.Is4() {
			// Operator-qualified IPv4 gateway + interface.
			return true
		}
		if f[0] == "ipv6" && gw.Is6() && !gw.Is4In6() {
			// IPv6 link-local gateway + interface; global IPv6 gateway +
			// interface is covered by zebra's connected-route check.
			return gw.IsLinkLocalUnicast()
		}
		return false
	default:
		return false
	}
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
	statics   map[string]bool
	ospfArea  map[ifaceAreaKey19109]bool
	ospf6Area map[ifaceAreaKey19109]bool
	isisIface map[string]bool
	ripNet    map[headerItemKey19109]bool
	bgpNeigh  map[headerItemKey19109]bool
}

func parseManagedSectionPresence19109(managedSection string) managedSectionPresence19109 {
	p := managedSectionPresence19109{
		statics:   make(map[string]bool),
		ospfArea:  make(map[ifaceAreaKey19109]bool),
		ospf6Area: make(map[ifaceAreaKey19109]bool),
		isisIface: make(map[string]bool),
		ripNet:    make(map[headerItemKey19109]bool),
		bgpNeigh:  make(map[headerItemKey19109]bool),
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
				p.statics[normalizeRouteLine19050(trimmed)] = true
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
				p.ospfArea[ifaceAreaKey19109{iface: curIface, areaKey: ospfAreaIdentity11400(areaID)}] = true
			case strings.HasPrefix(trimmed, "ipv6 ospf6 area "):
				areaID := strings.TrimSpace(strings.TrimPrefix(trimmed, "ipv6 ospf6 area "))
				p.ospf6Area[ifaceAreaKey19109{iface: curIface, areaKey: ospfAreaIdentity11400(areaID)}] = true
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
				p.bgpNeigh[headerItemKey19109{
					header: curHeader,
					item:   config.CanonicalBGPNeighborIdentity(f[1]),
				}] = true
			}
		}
	}
	return p
}

type bgpScopeKey19109 struct {
	vrfSuffix string
	localAS   uint32
}

type bgpNeighborKey19109 struct {
	scope bgpScopeKey19109
	canon string
}

type protocolWithdrawSnapshot19109 struct {
	ospf     map[ifaceAreaKey19109]string // (iface, areaKey) -> areaID spelling
	ospfv3   map[ifaceAreaKey19109]string // (iface, areaKey) -> areaID spelling
	isis     map[string]bool              // iface -> true
	rip      map[headerItemKey19109]bool  // (router rip[ vrf X], iface) -> true
	bgpNeigh map[bgpNeighborKey19109]string
}

func collectProtocolWithdrawSnapshot19109(fc *FullConfig) protocolWithdrawSnapshot19109 {
	snap := protocolWithdrawSnapshot19109{
		ospf:     make(map[ifaceAreaKey19109]string),
		ospfv3:   make(map[ifaceAreaKey19109]string),
		isis:     make(map[string]bool),
		rip:      make(map[headerItemKey19109]bool),
		bgpNeigh: make(map[bgpNeighborKey19109]string),
	}
	if fc == nil {
		return snap
	}
	resolveIfName := memoizeIfNameResolver19366(fc.ifNameResolver())
	collectScope := func(vrfName string, ospf *config.OSPFConfig, ospfv3 *config.OSPFv3Config, isis *config.ISISConfig, rip *config.RIPConfig, bgp *config.BGPConfig) {
		vrfSuffix := ""
		if vrfName != "" {
			vrfSuffix = " vrf " + sanitizeFRRValue(vrfName)
		}
		if ospf != nil && !ospf.Disable {
			rOSPF := resolveOSPFIfNames(resolveIfName, ospf)
			rendered, order, _ := collectOSPFv2Interfaces19255(rOSPF, false)
			for _, name := range order {
				state, ok := rendered[name]
				if !ok || state.settings.Disable || !validFRRInterfaceOperand(state.settings.Name) || !validFRROSPFArea(state.area.id) {
					continue
				}
				key := ifaceAreaKey19109{iface: state.settings.Name, areaKey: state.area.key}
				if _, seen := snap.ospf[key]; !seen {
					snap.ospf[key] = state.area.id
				}
			}
		}
		if ospfv3 != nil && !ospfv3.Disable {
			rOSPFv3 := resolveOSPFv3IfNames(resolveIfName, ospfv3)
			rendered, order := collectOSPFv3Interfaces19255(rOSPFv3)
			for _, name := range order {
				state, ok := rendered[name]
				if !ok || state.settings.Disable || !validFRRInterfaceOperand(state.settings.Name) || !validFRROSPFArea(state.area.id) {
					continue
				}
				key := ifaceAreaKey19109{iface: state.settings.Name, areaKey: state.area.key}
				if _, seen := snap.ospfv3[key]; !seen {
					snap.ospfv3[key] = state.area.id
				}
			}
		}
		if isis != nil && !isis.Disable {
			rISIS := resolveISISIfNames(resolveIfName, isis)
			for _, iface := range rISIS.Interfaces {
				if iface == nil || iface.Disable || !validFRRInterfaceOperand(iface.Name) {
					continue
				}
				snap.isis[iface.Name] = true
			}
		}
		if rip != nil && !rip.Disable && !config.RIPISISDistanceConflict(rip, isis) {
			rRIP := resolveRIPIfNames(resolveIfName, rip)
			contested := make(map[string]bool)
			for _, iface := range config.RIPContestedInterfaces16625(rRIP) {
				contested[iface] = true
			}
			ripHeader := "router rip" + vrfSuffix
			for _, iface := range rRIP.Interfaces {
				if contested[iface] || !validFRRInterfaceOperand(iface) {
					continue
				}
				snap.rip[headerItemKey19109{header: ripHeader, item: iface}] = true
			}
		}
		if bgp != nil && !bgp.Disable && bgp.LocalAS > 0 {
			scope := bgpScopeKey19109{vrfSuffix: vrfSuffix, localAS: bgp.LocalAS}
			for _, n := range bgp.Neighbors {
				if n == nil || n.Disable || n.PeerAS == 0 || !validBGPNeighborAddress(n.Address) {
					continue
				}
				if n.AuthPassword.Reveal() != "" {
					tok, ok := authTokenOrOmit("bgp", &n.AuthPassword)
					if !ok || len(tok) > config.MaxBGPAuthKeyLen {
						continue
					}
				}
				key := bgpNeighborKey19109{
					scope: scope,
					canon: config.CanonicalBGPNeighborIdentity(n.Address),
				}
				if _, seen := snap.bgpNeigh[key]; !seen {
					snap.bgpNeigh[key] = n.Address
				}
			}
		}
	}

	collectScope("", fc.OSPF, fc.OSPFv3, fc.ISIS, fc.RIP, fc.BGP)
	for _, inst := range fc.Instances {
		// Forwarding instances have no VRF device and never render protocols (#9409/#16204).
		if inst.VRFName == "" && inst.TableID > 0 {
			continue
		}
		collectScope(inst.VRFName, inst.OSPF, inst.OSPFv3, inst.ISIS, inst.RIP, inst.BGP)
	}
	return snap
}

// buildGracefulShutdownWithdrawLinesLocked computes the single deterministic
// sorted vtysh withdrawal batch for #19122 (IFNAME-class owned statics) and
// #19109 (RG0-following global IGP interfaces and BGP neighbors). Caller holds
// reloadMu.
//
// Clean peered standby gate: each candidate is included iff it is present in
// managedSection, OR the manager is currently degraded (additive fallback may
// have left stale running config), OR the node owned the corresponding scope
// before resign (PreResignAnyRGOwned for #19122 statics; PreResignGlobalOwned
// for #19109 RG0-following peerings).
func (m *Manager) buildGracefulShutdownWithdrawLinesLocked(in GracefulShutdownWithdrawInput, managedSection string) []string {
	if in.AllOwned == nil {
		return nil
	}
	degraded := m.degraded.Load()
	presence := parseManagedSectionPresence19109(managedSection)

	var out []string

	// 1. #19122: IFNAME-class owned statics (AllOwned \ AllDemoted).
	if in.AllDemoted != nil {
		demoted := make(map[string]bool)
		for _, line := range m.RenderStaticLines(in.AllDemoted) {
			demoted[normalizeRouteLine19050(line)] = true
		}
		seenStatic := make(map[string]bool)
		var staticWithdraw []string
		for _, line := range m.RenderStaticLines(in.AllOwned) {
			norm := normalizeRouteLine19050(line)
			if norm == "" || demoted[norm] || seenStatic[norm] {
				continue
			}
			if !IsStaticIFNAMEClass19122(line) {
				continue
			}
			if !in.PreResignAnyRGOwned && !degraded && !presence.statics[norm] {
				continue
			}
			seenStatic[norm] = true
			staticWithdraw = append(staticWithdraw, "no "+line)
		}
		sort.Strings(staticWithdraw)
		out = append(out, staticWithdraw...)
	}

	if in.WithoutGlobal == nil {
		return out
	}

	allProto := collectProtocolWithdrawSnapshot19109(in.AllOwned)
	noGlobalProto := collectProtocolWithdrawSnapshot19109(in.WithoutGlobal)

	// 2. #19109: RG0-following IGP interfaces (AllOwned \ WithoutGlobal).
	// Collect interface-mode commands grouped by resolved kernel netdev name.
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
	for key, areaID := range allProto.ospf {
		if _, kept := noGlobalProto.ospf[key]; kept {
			continue
		}
		if !in.PreResignGlobalOwned && !degraded && !presence.ospfArea[key] {
			continue
		}
		entry := ensureIface(key.iface)
		entry.ospf = append(entry.ospf, "no ip ospf area "+areaID)
	}
	for key, areaID := range allProto.ospfv3 {
		if _, kept := noGlobalProto.ospfv3[key]; kept {
			continue
		}
		if !in.PreResignGlobalOwned && !degraded && !presence.ospf6Area[key] {
			continue
		}
		entry := ensureIface(key.iface)
		entry.ospfv3 = append(entry.ospfv3, "no ipv6 ospf6 area "+areaID)
	}
	for iface := range allProto.isis {
		if noGlobalProto.isis[iface] {
			continue
		}
		if !in.PreResignGlobalOwned && !degraded && !presence.isisIface[iface] {
			continue
		}
		ensureIface(iface).isis = true
	}
	ifaceNames := make([]string, 0, len(byIface))
	for name := range byIface {
		ifaceNames = append(ifaceNames, name)
	}
	sort.Strings(ifaceNames)
	for _, name := range ifaceNames {
		entry := byIface[name]
		sort.Strings(entry.ospf)
		sort.Strings(entry.ospfv3)
		out = append(out, "interface "+name)
		out = append(out, entry.ospf...)
		out = append(out, entry.ospfv3...)
		if entry.isis {
			out = append(out, "no ip router isis xpf", "no ipv6 router isis xpf")
		}
		out = append(out, "exit")
	}

	// RIP: grouped by `router rip[ vrf <vrf>]`.
	ripByHeader := make(map[string][]string)
	for key := range allProto.rip {
		if noGlobalProto.rip[key] {
			continue
		}
		if !in.PreResignGlobalOwned && !degraded && !presence.ripNet[key] {
			continue
		}
		ripByHeader[key.header] = append(ripByHeader[key.header], key.item)
	}
	ripHeaders := make([]string, 0, len(ripByHeader))
	for h := range ripByHeader {
		ripHeaders = append(ripHeaders, h)
	}
	sort.Strings(ripHeaders)
	for _, h := range ripHeaders {
		ifaces := ripByHeader[h]
		sort.Strings(ifaces)
		out = append(out, h)
		for _, iface := range ifaces {
			out = append(out, "no network "+iface)
		}
		out = append(out, "exit")
	}

	// 3. #19109: RG0-following BGP neighbors (AllOwned \ WithoutGlobal).
	// Grouped by (vrfSuffix, LocalAS); emits `no neighbor <addr>`, NEVER
	// `neighbor <addr> shutdown`.
	bgpByScope := make(map[bgpScopeKey19109][]string)
	for key, addr := range allProto.bgpNeigh {
		if _, kept := noGlobalProto.bgpNeigh[key]; kept {
			continue
		}
		header := fmt.Sprintf("router bgp %d%s", key.scope.localAS, key.scope.vrfSuffix)
		if !in.PreResignGlobalOwned && !degraded && !presence.bgpNeigh[headerItemKey19109{header: header, item: key.canon}] {
			continue
		}
		bgpByScope[key.scope] = append(bgpByScope[key.scope], addr)
	}
	bgpScopes := make([]bgpScopeKey19109, 0, len(bgpByScope))
	for scope := range bgpByScope {
		bgpScopes = append(bgpScopes, scope)
	}
	sort.Slice(bgpScopes, func(i, j int) bool {
		if bgpScopes[i].vrfSuffix != bgpScopes[j].vrfSuffix {
			return bgpScopes[i].vrfSuffix < bgpScopes[j].vrfSuffix
		}
		return bgpScopes[i].localAS < bgpScopes[j].localAS
	})
	for _, scope := range bgpScopes {
		addrs := bgpByScope[scope]
		sort.Strings(addrs)
		out = append(out, fmt.Sprintf("router bgp %d%s", scope.localAS, scope.vrfSuffix))
		for _, addr := range addrs {
			out = append(out, "no neighbor "+addr)
		}
		out = append(out, "exit")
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

// StopWithGracefulWithdraw stops background FRR workers and, when in is
// non-nil, executes a single bounded vtysh withdrawal batch for #19109
// (RG0-following global IGP/BGP peerings) and #19122 (IFNAME-class owned
// statics) without modifying frr.conf or running frr-reload.py. Any owed #19083
// static-NHT rebind cooperates inside ctx's budget in a separate batch.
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
			return
		}
		if !waitWGWithContext19109(ctx, &m.fastWG) {
			slog.Warn("frr: timed out waiting for fast-install worker during graceful shutdown (#19109, #19122)", "err", ctx.Err())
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

	managedSection, confReadErr := m.readManagedSectionLocked19109()
	if confReadErr != nil {
		slog.Warn("frr: unable to read frr.conf managed section during graceful HA shutdown; proceeding conservatively (#19109, #19122)", "err", confReadErr)
	}

	var withdrawLines []string
	if in != nil {
		effIn := *in
		if confReadErr != nil {
			effIn.PreResignGlobalOwned = true
			effIn.PreResignAnyRGOwned = true
		}
		withdrawLines = m.buildGracefulShutdownWithdrawLinesLocked(effIn, managedSection)
	}

	needWithdraw := len(withdrawLines) > 0
	needNHT := false
	if nhtOwed {
		if bound, err := m.writtenSectionBindsStaticNHT19083(); err != nil {
			slog.Error("frr: the static NHT re-evaluation owed at stop failed; a static registered since the last NHT event may stay an active, exportable route (#19083)", "err", err)
		} else {
			needNHT = bound
		}
	}
	if !needWithdraw && !needNHT {
		return
	}

	// Cooperate between graceful withdrawal and any owed #19083 NHT rebind in
	// separate VtyshConfigLines batches. When both are needed, split remaining
	// budget 50/50 with a 100ms minimum for the first batch (clamped to
	// remaining) so neither can starve the other.
	const minSplitBudget = 100 * time.Millisecond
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
					if split < minSplitBudget {
						split = minSplitBudget
					}
					if split > rem {
						split = rem
					}
					wctx, wcancel = context.WithTimeout(ctx, split)
				}
			}
			out, err := ex.VtyshConfigLines(wctx, withdrawLines)
			if wcancel != nil {
				wcancel()
			}
			if err != nil {
				slog.Warn("frr: graceful HA shutdown withdrawal batch failed; continuing shutdown (#19109, #19122)",
					"lines", len(withdrawLines),
					"err", m.scrubErrorLocked(err),
					"output", strings.TrimSpace(m.scrubOutputLocked(string(out))))
			} else {
				slog.Info("frr: withdrew RG0-following peerings and IFNAME-class statics on graceful HA shutdown (#19109, #19122)",
					"lines", len(withdrawLines))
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
		if err := m.rebindStaticNHTLocked19083(nctx, ex); err != nil {
			slog.Error("frr: the static NHT re-evaluation owed at stop failed; a static registered since the last NHT event may stay an active, exportable route (#19083)", "err", err)
			return
		}
		slog.Info("frr: settled the static NHT re-evaluation owed at stop (#19083)")
	}
}
