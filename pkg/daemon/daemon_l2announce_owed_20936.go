package daemon

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/l2announce"
)

type owedL2AnnounceState20936 struct {
	mu         sync.Mutex
	prevCfg    *config.Config
	tracker    *l2announce.OwedTracker
	stopCtx    func() bool
	booted     atomic.Bool
	lastLinkUp map[string]bool
}

func (s *owedL2AnnounceState20936) close() {
	s.mu.Lock()
	tr := s.tracker
	stop := s.stopCtx
	s.tracker = nil
	s.stopCtx = nil
	s.mu.Unlock()
	if stop != nil {
		stop()
	}
	if tr != nil {
		tr.Close()
	}
}

// daemonOwedL2Announce20936 stores per-*Daemon owed-announcement state outside
// Daemon struct fields to keep #20936 self-contained and zero-collision.
var daemonOwedL2Announce20936 sync.Map // *Daemon -> *owedL2AnnounceState20936

// setOwedL2AnnounceTrackerForTesting20936 binds a custom OwedTracker (with
// deterministic clock and no-socket seams) to d for unit tests (#20936).
func (d *Daemon) setOwedL2AnnounceTrackerForTesting20936(tr *l2announce.OwedTracker) func() {
	st := &owedL2AnnounceState20936{
		tracker:    tr,
		lastLinkUp: make(map[string]bool),
	}
	if prev, loaded := daemonOwedL2Announce20936.Swap(d, st); loaded && prev != nil {
		prev.(*owedL2AnnounceState20936).close()
	}
	return func() {
		if cur, loaded := daemonOwedL2Announce20936.LoadAndDelete(d); loaded && cur != nil {
			cur.(*owedL2AnnounceState20936).close()
		}
	}
}

func (d *Daemon) getOrInitOwedL2AnnounceState20936() *owedL2AnnounceState20936 {
	if existing, ok := daemonOwedL2Announce20936.Load(d); ok {
		return existing.(*owedL2AnnounceState20936)
	}
	// Only auto-start a live raw-socket tracker when the daemon has a live
	// lifecycle context (production run). Bare &Daemon{} unit-test fixtures
	// without a daemonCtx or injected test tracker stay inert.
	if d.daemonCtx == nil {
		return nil
	}
	st := &owedL2AnnounceState20936{
		tracker:    l2announce.NewOwedTracker(l2announce.OwedTrackerOptions{}),
		lastLinkUp: make(map[string]bool),
	}
	actual, loaded := daemonOwedL2Announce20936.LoadOrStore(d, st)
	if loaded {
		st.close()
		return actual.(*owedL2AnnounceState20936)
	}
	st.mu.Lock()
	st.stopCtx = context.AfterFunc(d.daemonCtx, func() {
		if cur, ok := daemonOwedL2Announce20936.LoadAndDelete(d); ok && cur != nil {
			cur.(*owedL2AnnounceState20936).close()
		}
	})
	st.mu.Unlock()
	return st
}

// reconcileOwedL2Announce20936 computes newly added interface addresses and
// newly joined IRB bridge-domain member ports between commits and feeds them
// into the daemon's l2announce.OwedTracker (#20936). The first apply after
// daemon boot/restart passes restarted=true so already-up interfaces run the
// full exponential repeat schedule.
func (d *Daemon) reconcileOwedL2Announce20936(cfg *config.Config) {
	if d == nil || cfg == nil {
		return
	}
	st := d.getOrInitOwedL2AnnounceState20936()
	if st == nil {
		return
	}
	st.mu.Lock()
	tr := st.tracker
	prev := st.prevCfg
	st.prevCfg = cfg
	st.mu.Unlock()
	if tr == nil {
		return
	}

	restarted := !st.booted.Swap(true)
	commits, snapshots := ComputeConfigAnnounceDiff20936(prev, cfg)
	tr.ReconcileState(snapshots)
	if len(commits) > 0 {
		tr.RecordCommit(commits, restarted)
	}
}

// notifyOwedL2AnnounceLinkUpdate20936 consumes non-AF_BRIDGE RTNL link events
// from transitGateWatch and re-arms owed GARP/unsolicited-NA delivery when a
// tracked link transitions down -> up (#20936).
func (d *Daemon) notifyOwedL2AnnounceLinkUpdate20936(update netlink.LinkUpdate) {
	if d == nil || update.IfInfomsg.Family == unix.AF_BRIDGE || update.Link == nil {
		return
	}
	attrs := update.Link.Attrs()
	if attrs == nil || attrs.Name == "" {
		return
	}
	existing, ok := daemonOwedL2Announce20936.Load(d)
	if !ok || existing == nil {
		return
	}
	st := existing.(*owedL2AnnounceState20936)
	isUp := update.Header.Type == unix.RTM_NEWLINK &&
		attrs.Flags&net.FlagUp != 0 &&
		(attrs.RawFlags&unix.IFF_RUNNING != 0 || attrs.OperState == netlink.OperUp)

	st.mu.Lock()
	tr := st.tracker
	if st.lastLinkUp == nil {
		st.lastLinkUp = make(map[string]bool)
	}
	wasUp, seen := st.lastLinkUp[attrs.Name]
	st.lastLinkUp[attrs.Name] = isUp
	st.mu.Unlock()

	if tr == nil {
		return
	}
	// Trigger link-up re-arm ONLY on genuine down -> up transition (seen && !wasUp && isUp)
	// so unrelated NEWLINK metadata updates on an already-up NIC do not spam.
	if seen && !wasUp && isUp {
		tr.NotifyLinkUp(attrs.Name)
	}
}

type unitAnnounceSnapshot20936 struct {
	logicalIf string
	isIRB     bool
	sourceMAC net.HardwareAddr
	addrs     []netip.Addr
	addrSet   map[netip.Addr]struct{}
	links     []l2announce.OwedLinkRef
	linkSet   map[l2announce.OwedLinkRef]struct{}
}

// isOwedL2AnnounceSkippedInterface20936 filters out interfaces that MUST NEVER
// emit standalone owed GARP/NA on commit (#20936):
//   - reth* and RETH member physical NICs: HA failover / RG activation owns
//     RETH GARP/NA exclusively (#17158/#15276); standby nodes must stay silent!
//   - lo*, st*, gr-*, ip-*, wg*, fab*: loopback, L3 tunnels, and HA fabric links.
func isOwedL2AnnounceSkippedInterface20936(ifName string, ifc *config.InterfaceConfig) bool {
	if ifc == nil || ifc.Disable || ifc.Tunnel != nil || ifc.LocalFabricMember != "" || ifc.RedundantParent != "" {
		return true
	}
	switch {
	case strings.HasPrefix(ifName, "lo"),
		strings.HasPrefix(ifName, "reth"),
		strings.HasPrefix(ifName, "st"),
		strings.HasPrefix(ifName, "gr-"),
		strings.HasPrefix(ifName, "ip-"),
		strings.HasPrefix(ifName, "wg"),
		strings.HasPrefix(ifName, "fab"):
		return true
	}
	return false
}

// ComputeConfigAnnounceDiff20936 diffs prev -> next and returns:
//   - commits: per-interface OwedInterfaceCommit records for newly added
//     unicast IPv4/IPv6 addresses AND for newly added enabled IRB bridge-domain
//     member ports (passing the full Links slice plus ForceRepeatLinks so
//     existing waiting/backoff members are preserved, with the BVI MAC as SourceMAC);
//   - snapshots: current configured addresses, source MACs, and links for all
//     eligible enabled units so active debts automatically drop removed addresses
//     and link-up transitions can re-arm completed interfaces.
func ComputeConfigAnnounceDiff20936(prev, next *config.Config) (commits []l2announce.OwedInterfaceCommit, snapshots []l2announce.OwedInterfaceCommit) {
	if next == nil {
		return nil, nil
	}
	prevMap := collectUnitAnnounceSnapshots20936(prev)
	nextMap := collectUnitAnnounceSnapshots20936(next)

	keys := make([]string, 0, len(nextMap))
	for k := range nextMap {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	snapshots = make([]l2announce.OwedInterfaceCommit, 0, len(keys))
	for _, k := range keys {
		ns := nextMap[k]
		snapshots = append(snapshots, l2announce.OwedInterfaceCommit{
			LogicalIf:    ns.logicalIf,
			IsIRB:        ns.isIRB,
			SourceMAC:    ns.sourceMAC,
			CurrentAddrs: ns.addrs,
			Links:        ns.links,
		})
		if len(ns.addrs) == 0 {
			continue
		}
		ps, hadPrev := prevMap[k]
		var addedAddrs []netip.Addr
		if !hadPrev {
			addedAddrs = append(addedAddrs, ns.addrs...)
		} else {
			for _, a := range ns.addrs {
				if _, existed := ps.addrSet[a]; !existed {
					addedAddrs = append(addedAddrs, a)
				}
			}
		}
		if len(addedAddrs) > 0 {
			commits = append(commits, l2announce.OwedInterfaceCommit{
				LogicalIf:    ns.logicalIf,
				IsIRB:        ns.isIRB,
				SourceMAC:    ns.sourceMAC,
				Addrs:        addedAddrs,
				CurrentAddrs: ns.addrs,
				Links:        ns.links,
			})
			continue
		}
		// Existing IRB unit with unchanged addresses: if one or more NEW
		// bridge-domain member ports joined, pass the FULL Links list AND
		// ForceRepeatLinks = newMembers so newly joined members run the full
		// repeat schedule WITHOUT wiping existing waiting/backoff members!
		if ns.isIRB && hadPrev {
			var newMembers []l2announce.OwedLinkRef
			for _, l := range ns.links {
				if _, existed := ps.linkSet[l]; !existed {
					newMembers = append(newMembers, l)
				}
			}
			if len(newMembers) > 0 {
				commits = append(commits, l2announce.OwedInterfaceCommit{
					LogicalIf:        ns.logicalIf,
					IsIRB:            true,
					SourceMAC:        ns.sourceMAC,
					Addrs:            ns.addrs,
					CurrentAddrs:     ns.addrs,
					Links:            ns.links,
					ForceRepeatLinks: newMembers,
				})
			}
		}
	}
	return commits, snapshots
}

// resolveIRBSourceMAC20936 returns the BVI MAC for an IRB bridge domain so
// owed GARP/unsolicited-NA frames advertise the BVI gateway MAC instead of a
// member NIC's physical MAC (#20936).
func resolveIRBSourceMAC20936(bd *config.BridgeDomainConfig, links []l2announce.OwedLinkRef) net.HardwareAddr {
	if bd == nil {
		return nil
	}
	if bd.BviMAC != "" {
		if hw, err := net.ParseMAC(strings.TrimSpace(bd.BviMAC)); err == nil && len(hw) == 6 {
			return hw
		}
	}
	firstMemberMAC := ""
	for _, l := range links {
		if ifi, err := net.InterfaceByName(l.Port); err == nil && len(ifi.HardwareAddr) == 6 {
			firstMemberMAC = ifi.HardwareAddr.String()
			break
		}
	}
	macStr := config.DeriveBridgeDomainBVIMACWithSeed(bd.Name, firstMemberMAC)
	if hw, err := net.ParseMAC(macStr); err == nil && len(hw) == 6 {
		return hw
	}
	return nil
}

// isRethBridgeMember20936 reports whether a bridge-domain member unit ref
// belongs to a RETH interface or a RETH member physical NIC (#20936/#20005).
func isRethBridgeMember20936(cfg *config.Config, mRef string) bool {
	base, _, _ := strings.Cut(strings.TrimSpace(mRef), ".")
	if base == "" {
		return false
	}
	if strings.HasPrefix(base, "reth") {
		return true
	}
	if cfg != nil && cfg.Interfaces.Interfaces != nil {
		if ifc := cfg.Interfaces.Interfaces[base]; ifc != nil {
			if ifc.RedundantParent != "" || ifc.RedundancyGroup > 0 {
				return true
			}
		}
	}
	return false
}

func bridgeDomainHasRethMember20936(cfg *config.Config, bd *config.BridgeDomainConfig, enabledMembers []string) bool {
	if bd == nil {
		return false
	}
	for _, mRef := range bd.Members {
		if isRethBridgeMember20936(cfg, mRef) {
			return true
		}
	}
	for _, mRef := range enabledMembers {
		if isRethBridgeMember20936(cfg, mRef) {
			return true
		}
	}
	return false
}

func collectUnitAnnounceSnapshots20936(cfg *config.Config) map[string]unitAnnounceSnapshot20936 {
	if cfg == nil || len(cfg.Interfaces.Interfaces) == 0 {
		return nil
	}
	out := make(map[string]unitAnnounceSnapshot20936)
	tunMap := cfg.TunnelNameMap()

	ifNames := make([]string, 0, len(cfg.Interfaces.Interfaces))
	for name := range cfg.Interfaces.Interfaces {
		ifNames = append(ifNames, name)
	}
	sort.Strings(ifNames)

	for _, ifName := range ifNames {
		ifc := cfg.Interfaces.Interfaces[ifName]
		if isOwedL2AnnounceSkippedInterface20936(ifName, ifc) {
			continue
		}
		unitNums := make([]int, 0, len(ifc.Units))
		for n := range ifc.Units {
			unitNums = append(unitNums, n)
		}
		sort.Ints(unitNums)
		for _, un := range unitNums {
			unit := ifc.Units[un]
			if unit == nil || unit.Disable {
				continue
			}
			addrs := extractAnnounceableAddrs20936(unit.Addresses)
			unitRef := fmt.Sprintf("%s.%d", ifName, un)
			kernelIf := cfg.ResolveKernelIfNameWith(unitRef, tunMap)
			if kernelIf == "" {
				continue
			}

			var links []l2announce.OwedLinkRef
			var sourceMAC net.HardwareAddr
			isIRB := false
			if ifName == "irb" {
				if bd := cfg.BridgeDomainForIRB(unitRef); bd != nil {
					memberUnits := cfg.BridgeDomainEnabledMemberUnits(bd)
					// HA standby silence (#20936/#20005): RG activation owns
					// GARP/NA for any IRB bridge domain with RETH members.
					// Skip the IRB completely so no snapshot or 0-member debt
					// is ever queued on commit or link-up.
					if bridgeDomainHasRethMember20936(cfg, bd, memberUnits) {
						continue
					}
					isIRB = true
					for _, mRef := range memberUnits {
						mKernel := cfg.ResolveKernelIfNameWith(mRef, tunMap)
						if mKernel == "" {
							continue
						}
						links = append(links, l2announce.OwedLinkRef{
							Port:   mKernel,
							Attach: bd.Name + ":" + mRef,
						})
					}
					sourceMAC = resolveIRBSourceMAC20936(bd, links)
				}
			}
			logicalIf := kernelIf
			if isIRB {
				logicalIf = unitRef
			} else {
				links = []l2announce.OwedLinkRef{{Port: kernelIf}}
			}

			addrSet := make(map[netip.Addr]struct{}, len(addrs))
			for _, a := range addrs {
				addrSet[a] = struct{}{}
			}
			linkSet := make(map[l2announce.OwedLinkRef]struct{}, len(links))
			for _, l := range links {
				linkSet[l] = struct{}{}
			}
			out[logicalIf] = unitAnnounceSnapshot20936{
				logicalIf: logicalIf,
				isIRB:     isIRB,
				sourceMAC: sourceMAC,
				addrs:     addrs,
				addrSet:   addrSet,
				links:     links,
				linkSet:   linkSet,
			}
		}
	}
	return out
}

func extractAnnounceableAddrs20936(cidrs []string) []netip.Addr {
	if len(cidrs) == 0 {
		return nil
	}
	seen := make(map[netip.Addr]struct{}, len(cidrs))
	out := make([]netip.Addr, 0, len(cidrs))
	for _, raw := range cidrs {
		var a netip.Addr
		if p, err := netip.ParsePrefix(strings.TrimSpace(raw)); err == nil && p.IsValid() {
			a = p.Addr().Unmap()
		} else if parsed, err := netip.ParseAddr(strings.TrimSpace(raw)); err == nil && parsed.IsValid() {
			a = parsed.Unmap()
		} else {
			continue
		}
		if a.IsLoopback() || a.IsUnspecified() || a.IsMulticast() || a.IsLinkLocalUnicast() {
			continue
		}
		if _, dup := seen[a]; dup {
			continue
		}
		seen[a] = struct{}{}
		out = append(out, a)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Compare(out[j]) < 0 })
	return out
}
