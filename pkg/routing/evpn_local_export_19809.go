package routing

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/psaab/xpf/pkg/config"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

const (
	// EVPNMaxLocalExportMACs caps how many locally learned AF_XDP bridge MACs
	// are queried per bridge domain in a single reconciliation pass (#19809).
	EVPNMaxLocalExportMACs = 4096

	defaultEVPNLocalExportInterval = 2 * time.Second
	evpnLocalTwinAliasPrefix       = "xpf-evpn:"
	evpnTruncWarnMinInterval       = 30 * time.Second
	defaultEVPNBridgeMacAgingSec   = 300
	evpnTruncatedRevalidateBatch   = 1024
)

// EVPNLocalMAC represents one locally learned AF_XDP bridge MAC eligible for
// export to Linux/FRR for EVPN Type-2 origination (#19809).
type EVPNLocalMAC struct {
	BridgeDomain    string
	VNI             uint32
	MAC             string
	Interface       string
	Ifindex         int32
	VlanID          uint16
	RedundancyGroup int32
	AgeSeconds      uint64
}

// EVPNLocalMACSource reads locally learned AF_XDP bridge MACs from the dataplane.
type EVPNLocalMACSource interface {
	ExportLocalBridgeMACs(ctx context.Context, bdFilter string, limit uint32) ([]EVPNLocalMAC, bool, error)
}

// EVPNLocalMACRevalidator optionally revalidates previously exported local MACs
// that fell beyond the EVPNMaxLocalExportMACs truncation cap (#19881). It
// returns the subset of candidates that remain live, non-aged, dynamically
// learned local MACs in bridgeDomain. Returning a non-nil error signals an
// interrupted or incomplete observation; callers fail closed and retain all
// omitted candidates until a complete observation succeeds.
type EVPNLocalMACRevalidator interface {
	RevalidateLocalBridgeMACs(
		ctx context.Context,
		bridgeDomain string,
		vni uint32,
		agingSeconds uint64,
		candidates [][6]byte,
	) (map[[6]byte]bool, error)
}

// EVPNLocalExportDomain describes one EVPN-enabled bridge domain configured for local MAC export.
type EVPNLocalExportDomain struct {
	BridgeDomain    string
	VNI             uint32
	LocalVTEP       netip.Addr
	DstPort         int
	UnderlayRG      int
	MemberRGs       []int
	MacAgingSeconds uint64
}

// EVPNLocalFDBEntry is one Linux AF_BRIDGE FDB row observed on a local bridge port.
type EVPNLocalFDBEntry struct {
	LinkIndex int
	MAC       [6]byte
	Flags     int
	State     int
	Vlan      int
}

// EVPNLocalFDBTarget identifies the kernel bridge and non-VXLAN local-MAC port
// backing one EVPN VNI twin where FRR zebra observes local MACs for Type-2 origination.
type EVPNLocalFDBTarget struct {
	VNI           uint32
	BridgeDomain  string
	BridgeIfindex int
	VxlanIfindex  int
	LocalIfindex  int
	LocalPortName string
	// DedicatedPort is true when LocalIfindex is an EVPN local-export dummy/twin
	// port (`bdl<vni>`, alias `xpf-evpn:<bd>`, or a dummy port). Only dedicated
	// ports sweep unowned static FDB rows; fallback bridge ports withdraw only
	// MACs this exporter tracked so foreign static FDB entries are never deleted.
	DedicatedPort bool
}

// EVPNLocalFDBBackend abstracts Linux netlink bridge FDB operations for local MAC export
// so unit tests and netns tests can exercise reconciliation deterministically (#19809).
type EVPNLocalFDBBackend interface {
	ResolveTargets(ctx context.Context, domains []EVPNLocalExportDomain) (map[uint32]EVPNLocalFDBTarget, error)
	ListBridgeFDB(ctx context.Context) ([]EVPNLocalFDBEntry, error)
	ProgramLocalMAC(ctx context.Context, target EVPNLocalFDBTarget, mac [6]byte) error
	WithdrawLocalMAC(ctx context.Context, target EVPNLocalFDBTarget, mac [6]byte) error
}

// IsExportedLocalFDBEntry reports whether an AF_BRIDGE FDB entry is a bridge-side
// static local entry (`bridge fdb replace ... master static`: NUD_NOARP, not NUD_PERMANENT,
// not NTF_SELF) owned by local-MAC export and therefore safe to withdraw on retirement.
func IsExportedLocalFDBEntry(flags, state, macLen int) bool {
	return flags&unix.NTF_SELF == 0 &&
		state&unix.NUD_NOARP != 0 &&
		state&unix.NUD_PERMANENT == 0 &&
		macLen == 6
}

// NetlinkEVPNLocalFDBBackend implements EVPNLocalFDBBackend against the live Linux
// kernel bridge/VXLAN netdevices in the active network namespace.
type NetlinkEVPNLocalFDBBackend struct{}

// ResolveTargets locates each VNI's Linux VXLAN device, its master bridge, and a
// non-VXLAN bridge port (preferring `bdl<vni>` or alias `xpf-evpn:<bd>`, then any
// dummy port, then any non-VXLAN enslaved port) so FRR zebra sees published MACs
// as local stations rather than remote VXLAN endpoints. When no kernel twin
// exists yet for a configured EVPN VNI, it declaratively creates and enslaves
// `br<vni>`, `vx<vni>`, and `bdl<vni>` (#20024).
func (NetlinkEVPNLocalFDBBackend) ResolveTargets(
	ctx context.Context,
	domains []EVPNLocalExportDomain,
) (map[uint32]EVPNLocalFDBTarget, error) {
	return reconcileNetlinkEVPNTargets20024(ctx, domains)
}

func selectLocalExportPort19809(ports []netlink.Link, vxlanIfindex int, dom EVPNLocalExportDomain) (netlink.Link, bool) {
	wantName := fmt.Sprintf("bdl%d", dom.VNI)
	wantAlias := evpnLocalTwinAliasPrefix + dom.BridgeDomain
	var best netlink.Link
	bestRank := 0
	for _, l := range ports {
		if l == nil {
			continue
		}
		attrs := l.Attrs()
		if attrs.Index == vxlanIfindex {
			continue
		}
		if _, isVx := l.(*netlink.Vxlan); isVx {
			continue
		}
		rank := 1
		if _, isDummy := l.(*netlink.Dummy); isDummy {
			rank = 2
		}
		if attrs.Name == wantName || attrs.Alias == wantAlias {
			rank = 3
		}
		if rank > bestRank || (rank == bestRank && best != nil && attrs.Name < best.Attrs().Name) {
			best = l
			bestRank = rank
		}
	}
	return best, bestRank >= 2
}

// ListBridgeFDB dumps untagged (Vlan == 0) Linux AF_BRIDGE FDB entries.
func (NetlinkEVPNLocalFDBBackend) ListBridgeFDB(ctx context.Context) ([]EVPNLocalFDBEntry, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	fdb, err := netlink.NeighList(0, unix.AF_BRIDGE)
	if err != nil {
		return nil, err
	}
	out := make([]EVPNLocalFDBEntry, 0, len(fdb))
	for i := range fdb {
		if len(fdb[i].HardwareAddr) != 6 || fdb[i].Vlan != 0 {
			continue
		}
		var mac [6]byte
		copy(mac[:], fdb[i].HardwareAddr)
		out = append(out, EVPNLocalFDBEntry{
			LinkIndex: fdb[i].LinkIndex,
			MAC:       mac,
			Flags:     fdb[i].Flags,
			State:     fdb[i].State,
			Vlan:      fdb[i].Vlan,
		})
	}
	return out, nil
}

// ProgramLocalMAC installs or replaces a `master static` (NUD_NOARP) bridge FDB
// entry on target.LocalIfindex using NeighSet (`NLM_F_CREATE | NLM_F_REPLACE`)
// so remote->local MAC mobility overwrites an existing remote/extern_learn FDB row
// instead of failing with EEXIST (#19809).
func (NetlinkEVPNLocalFDBBackend) ProgramLocalMAC(ctx context.Context, target EVPNLocalFDBTarget, mac [6]byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if target.LocalIfindex <= 0 {
		return fmt.Errorf("evpn local export target for vni %d has no local port ifindex", target.VNI)
	}
	return netlink.NeighSet(&netlink.Neigh{
		LinkIndex:    target.LocalIfindex,
		Family:       unix.AF_BRIDGE,
		State:        unix.NUD_NOARP,
		Flags:        unix.NTF_MASTER,
		HardwareAddr: net.HardwareAddr(mac[:]),
	})
}

// WithdrawLocalMAC deletes a previously programmed local bridge FDB entry
// (ENOENT/ENODEV-safe).
func (NetlinkEVPNLocalFDBBackend) WithdrawLocalMAC(ctx context.Context, target EVPNLocalFDBTarget, mac [6]byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if target.LocalIfindex <= 0 {
		return nil
	}
	err := netlink.NeighDel(&netlink.Neigh{
		LinkIndex:    target.LocalIfindex,
		Family:       unix.AF_BRIDGE,
		State:        unix.NUD_NOARP,
		Flags:        unix.NTF_MASTER,
		HardwareAddr: net.HardwareAddr(mac[:]),
	})
	if errors.Is(err, unix.ENOENT) || errors.Is(err, unix.ENODEV) {
		return nil
	}
	return err
}

type exportedVNIRecord19809 struct {
	target EVPNLocalFDBTarget
	// macs maps each exporter-owned local MAC (created by this exporter or on a
	// dedicated twin port) to its effective redundancy group (<=0 = RG0/standalone).
	// Only entries in macs carry delete authority.
	macs map[[6]byte]int
	// observed tracks pre-existing foreign static MACs seen on a fallback port
	// while wanted; included in loop-suppression notifications only and NEVER
	// withdrawn on aging, demotion, or shutdown (#19878).
	observed map[[6]byte]bool
}

type pendingRetireKey19809 struct {
	vni          uint32
	localIfindex int
	mac          [6]byte
}

// EVPNLocalMACExporter reconciles locally learned AF_XDP bridge FDB MACs onto
// the kernel EVPN bridge/VXLAN twin so FRR zebra/bgpd can originate EVPN Type-2
// routes, with HA standby gating, clean demotion retirement, and loop-prevention
// notification back to EVPNFDBMirror (#19809).
type EVPNLocalMACExporter struct {
	source           EVPNLocalMACSource
	backend          EVPNLocalFDBBackend
	exportInterval   time.Duration
	isActiveFn       func(rg int) bool
	onExportedChange func(map[uint32]map[string]bool)
	nudgeCh          chan struct{}

	lifecycleMu              sync.Mutex // serializes Apply/Stop (outer to mu)
	mu                       sync.Mutex
	stopped                  bool
	desired                  map[uint32]EVPNLocalExportDomain
	exported                 map[uint32]*exportedVNIRecord19809
	pendingRetire            map[pendingRetireKey19809]EVPNLocalFDBTarget
	lastNotified             map[uint32]map[string]bool
	lastTruncLog             map[uint32]time.Time
	lastMissingTargetLog     map[uint32]time.Time
	startupOrphanSwept       map[uint32]bool
	revalidateCursor         map[uint32][6]byte
	revalidateBatch          int
	cancel                   context.CancelFunc
	loopDone                 chan struct{}
	running                  atomic.Bool
	beforeTryStopDrainedHook func()
}

// NewEVPNLocalMACExporter constructs an idle local MAC exporter. No goroutines
// run until Apply sees at least one EVPN-enabled bridge domain.
func NewEVPNLocalMACExporter(
	source EVPNLocalMACSource,
	backend EVPNLocalFDBBackend,
	exportInterval time.Duration,
	isActiveFn func(rg int) bool,
	onExportedChange func(map[uint32]map[string]bool),
) *EVPNLocalMACExporter {
	if backend == nil {
		backend = NetlinkEVPNLocalFDBBackend{}
	}
	if exportInterval <= 0 {
		exportInterval = defaultEVPNLocalExportInterval
	}
	return &EVPNLocalMACExporter{
		source:               source,
		backend:              backend,
		exportInterval:       exportInterval,
		isActiveFn:           isActiveFn,
		onExportedChange:     onExportedChange,
		nudgeCh:              make(chan struct{}, 1),
		desired:              make(map[uint32]EVPNLocalExportDomain),
		exported:             make(map[uint32]*exportedVNIRecord19809),
		pendingRetire:        make(map[pendingRetireKey19809]EVPNLocalFDBTarget),
		lastTruncLog:         make(map[uint32]time.Time),
		lastMissingTargetLog: make(map[uint32]time.Time),
		startupOrphanSwept:   make(map[uint32]bool),
		revalidateCursor:     make(map[uint32][6]byte),
		revalidateBatch:      evpnTruncatedRevalidateBatch,
	}
}

// Running reports whether the background local-MAC export loop is active.
func (e *EVPNLocalMACExporter) Running() bool {
	return e != nil && e.running.Load()
}

// Nudge wakes an active export loop immediately (used on HA promotion/demotion).
func (e *EVPNLocalMACExporter) Nudge() {
	if e == nil || !e.running.Load() {
		return
	}
	select {
	case e.nudgeCh <- struct{}{}:
	default:
	}
}

// Cancel non-blockingly latches shutdown and cancels any active export loop
// (Tier 0 shutdown, #19108/#19809).
func (e *EVPNLocalMACExporter) Cancel() {
	if e == nil {
		return
	}
	e.mu.Lock()
	e.stopped = true
	cancel := e.cancel
	e.mu.Unlock()
	if cancel != nil {
		cancel()
	}
}

// ExportedSnapshot returns a deep copy of currently exported local MACs (VNI -> sorted lowercase MACs).
func (e *EVPNLocalMACExporter) ExportedSnapshot() map[uint32][]string {
	if e == nil {
		return nil
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if len(e.exported) == 0 {
		return nil
	}
	out := make(map[uint32][]string, len(e.exported))
	for vni, rec := range e.exported {
		if rec == nil || len(rec.macs) == 0 {
			continue
		}
		list := make([]string, 0, len(rec.macs))
		for mac := range rec.macs {
			list = append(list, formatMAC19809(mac))
		}
		sort.Strings(list)
		out[vni] = list
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func (e *EVPNLocalMACExporter) hasRetirementDebtLocked() bool {
	if len(e.pendingRetire) > 0 {
		return true
	}
	for _, rec := range e.exported {
		if rec != nil && len(rec.macs) > 0 {
			return true
		}
	}
	return false
}

func (e *EVPNLocalMACExporter) startLoopLocked(parentCtx context.Context) (context.Context, context.CancelFunc, chan struct{}) {
	if parentCtx == nil {
		parentCtx = context.Background()
	}
	loopCtx, cancel := context.WithCancel(parentCtx)
	done := make(chan struct{})
	e.cancel = cancel
	e.loopDone = done
	e.running.Store(true)
	return loopCtx, cancel, done
}

// Apply updates desired EVPN domains from cfg. If zero EVPN domains remain,
// previously exported local MACs are retired immediately; on healthy cleanup no
// background worker remains, while transient withdrawal failures retain a
// bounded draining cleanup worker until all debt retires (#19809, #19880).
func (e *EVPNLocalMACExporter) Apply(parentCtx context.Context, cfg *config.Config) {
	if e == nil {
		return
	}
	e.lifecycleMu.Lock()
	defer e.lifecycleMu.Unlock()

	e.mu.Lock()
	if e.stopped {
		e.mu.Unlock()
		return
	}
	desired := extractEVPNLocalExportDomains19809(cfg)
	e.desired = desired
	for vni := range e.revalidateCursor {
		if _, keep := desired[vni]; !keep {
			delete(e.revalidateCursor, vni)
		}
	}
	for vni := range e.startupOrphanSwept {
		if _, keep := desired[vni]; !keep {
			delete(e.startupOrphanSwept, vni)
		}
	}
	if len(desired) == 0 {
		cancel := e.cancel
		done := e.loopDone
		e.cancel = nil
		e.loopDone = nil
		e.mu.Unlock()
		if cancel != nil {
			cancel()
			if done != nil {
				<-done
			}
		}
		retireErr := e.retireAll(context.Background())
		e.mu.Lock()
		if !e.stopped && len(e.desired) == 0 && e.hasRetirementDebtLocked() {
			slog.Warn("evpn local mac disable withdrawal failed; retaining bounded cleanup worker", "err", retireErr)
			loopCtx, loopCancel, loopDone := e.startLoopLocked(parentCtx)
			e.mu.Unlock()
			go e.runLoop(loopCtx, loopCancel, loopDone, false)
			return
		}
		e.running.Store(false)
		e.mu.Unlock()
		return
	}
	needStart := e.cancel == nil
	var loopCtx context.Context
	var loopCancel context.CancelFunc
	var loopDone chan struct{}
	if needStart {
		loopCtx, loopCancel, loopDone = e.startLoopLocked(parentCtx)
	}
	e.mu.Unlock()

	if needStart {
		go e.runLoop(loopCtx, loopCancel, loopDone, true)
	} else {
		e.Nudge()
	}
}

// Stop cancels any active export loop, waits for exit, and retires all exported local MACs.
func (e *EVPNLocalMACExporter) Stop() {
	if e == nil {
		return
	}
	e.lifecycleMu.Lock()
	defer e.lifecycleMu.Unlock()

	e.mu.Lock()
	e.stopped = true
	cancel := e.cancel
	done := e.loopDone
	e.cancel = nil
	e.loopDone = nil
	e.mu.Unlock()
	if cancel != nil {
		cancel()
		if done != nil {
			<-done
		}
	}
	e.running.Store(false)
	if err := e.retireAll(context.Background()); err != nil {
		slog.Debug("evpn local mac retireAll on Stop returned error", "err", err)
	}
}

// tryStopDrained atomically checks that zero EVPN domains remain and all
// retirement debt is gone, detaches this loop under e.mu, and cancels its
// context so a concurrent Apply() re-enable cannot race self-exit (#19880).
func (e *EVPNLocalMACExporter) tryStopDrained(done chan struct{}) bool {
	e.mu.Lock()
	hook := e.beforeTryStopDrainedHook
	e.mu.Unlock()
	if hook != nil {
		hook()
	}
	e.mu.Lock()
	if e.loopDone != done || len(e.desired) > 0 || e.hasRetirementDebtLocked() {
		e.mu.Unlock()
		return false
	}
	cancel := e.cancel
	e.cancel = nil
	e.loopDone = nil
	e.running.Store(false)
	e.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	return true
}

func (e *EVPNLocalMACExporter) runLoop(ctx context.Context, cancel context.CancelFunc, done chan struct{}, runInitial bool) {
	defer func() {
		e.mu.Lock()
		if e.loopDone == done {
			e.cancel = nil
			e.loopDone = nil
			e.running.Store(false)
		}
		e.mu.Unlock()
		if cancel != nil {
			cancel()
		}
		close(done)
	}()
	if runInitial {
		if err := e.ExportOnce(ctx); err != nil && ctx.Err() == nil {
			slog.Debug("evpn local mac initial export failed (will retry)", "err", err)
		}
		if e.tryStopDrained(done) {
			return
		}
	}
	ticker := time.NewTicker(e.exportInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-e.nudgeCh:
			if err := e.ExportOnce(ctx); err != nil && ctx.Err() == nil {
				slog.Debug("evpn local mac nudged export failed (will retry)", "err", err)
			}
			if e.tryStopDrained(done) {
				return
			}
		case <-ticker.C:
			if err := e.ExportOnce(ctx); err != nil && ctx.Err() == nil {
				slog.Debug("evpn local mac periodic export failed", "err", err)
			}
			if e.tryStopDrained(done) {
				return
			}
		}
	}
}

func (e *EVPNLocalMACExporter) isRGActive(rg int) bool {
	if e.isActiveFn == nil {
		return true
	}
	return e.isActiveFn(rg)
}

func (e *EVPNLocalMACExporter) isDomainActive(d EVPNLocalExportDomain) bool {
	if d.UnderlayRG > 0 {
		return e.isRGActive(d.UnderlayRG)
	}
	if e.isRGActive(0) {
		return true
	}
	// Asymmetric HA (e.g. RG0-Secondary / RG1-Primary): allow domain polling if
	// any member port's redundancy group is active locally; per-MAC filtering
	// ensures only active-RG MACs are exported (#19809).
	for _, rg := range d.MemberRGs {
		if rg > 0 && e.isRGActive(rg) {
			return true
		}
	}
	return false
}

// ExportOnce executes one declarative mark-and-sweep pass exporting locally
// learned AF_XDP bridge MACs to the kernel EVPN bridge twin and retiring aged,
// moved, removed, or HA-demoted MACs (#19809).
func (e *EVPNLocalMACExporter) ExportOnce(ctx context.Context) error {
	if e == nil {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	e.mu.Lock()
	desired := make(map[uint32]EVPNLocalExportDomain, len(e.desired))
	for vni, d := range e.desired {
		desired[vni] = d
	}
	hadExported := len(e.exported) > 0 || len(e.pendingRetire) > 0
	e.mu.Unlock()

	if len(desired) == 0 {
		if hadExported {
			return e.retireAll(ctx)
		}
		return nil
	}

	activeDomains := make([]EVPNLocalExportDomain, 0, len(desired))
	inactiveDomains := make([]EVPNLocalExportDomain, 0, len(desired))
	activeByVNI := make(map[uint32]EVPNLocalExportDomain, len(desired))
	for _, d := range desired {
		if e.isDomainActive(d) {
			activeDomains = append(activeDomains, d)
			activeByVNI[d.VNI] = d
		} else {
			inactiveDomains = append(inactiveDomains, d)
		}
	}
	sort.Slice(activeDomains, func(i, j int) bool {
		return activeDomains[i].VNI < activeDomains[j].VNI
	})
	sort.Slice(inactiveDomains, func(i, j int) bool {
		return inactiveDomains[i].VNI < inactiveDomains[j].VNI
	})

	// HA standby fast-path: if zero EVPN domains are active on this node, retire
	// any previously exported entries, run the one-time crash-recovery orphan
	// sweep on dedicated twin ports (#20421), and avoid dataplane polling or
	// steady-state kernel mutations.
	if len(activeDomains) == 0 {
		var firstErr error
		if hadExported {
			firstErr = e.retireAll(ctx)
		}
		if sweepErr := e.sweepStandbyOrphansOnce(ctx, inactiveDomains); sweepErr != nil && firstErr == nil {
			firstErr = sweepErr
		}
		return firstErr
	}

	// Retire any previously exported VNI or member-RG MAC that was removed or
	// demoted to standby BEFORE polling the dataplane so demotion retirement
	// succeeds even if the helper is restarting (#19809). Also retry any
	// outstanding old-port retirements left over from target migration (#19879)
	// and perform one-time crash-orphan cleanup for inactive domains (#20421).
	retireErr := e.retireInactiveEntries(ctx, activeByVNI)
	if pendingErr := e.retryPendingRetirements(ctx); pendingErr != nil && retireErr == nil {
		retireErr = pendingErr
	}
	if sweepErr := e.sweepStandbyOrphansOnce(ctx, inactiveDomains); sweepErr != nil && retireErr == nil {
		retireErr = sweepErr
	}

	if e.source == nil {
		return retireErr
	}

	// Query per active bridge domain so one busy domain cannot truncate another
	// domain's export; if a domain hits EVPNMaxLocalExportMACs, suppress sweeping
	// on that domain so live MACs beyond the cap are never withdrawn (#19809).
	wantByVNI := make(map[uint32]map[[6]byte]int, len(activeDomains))
	truncatedVNIs := make(map[uint32]bool)
	var sourceErr error
	succeededBDs := 0
	for _, dom := range activeDomains {
		rows, truncated, err := e.source.ExportLocalBridgeMACs(ctx, dom.BridgeDomain, EVPNMaxLocalExportMACs)
		if err != nil {
			if sourceErr == nil {
				sourceErr = err
			}
			continue
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		succeededBDs++
		if truncated {
			truncatedVNIs[dom.VNI] = true
			e.logTruncationRateLimited(dom.BridgeDomain, dom.VNI, len(rows))
		}
		want := make(map[[6]byte]int, len(rows))
		for _, row := range rows {
			if row.VNI != dom.VNI {
				continue
			}
			rg := int(row.RedundancyGroup)
			if rg <= 0 {
				rg = dom.UnderlayRG
			}
			if rg > 0 && !e.isRGActive(rg) {
				continue
			}
			if rg <= 0 && !e.isRGActive(0) {
				continue
			}
			mac, ok := parseUnicastMAC19809(row.MAC)
			if !ok {
				continue
			}
			want[mac] = rg
		}
		wantByVNI[dom.VNI] = want
	}
	if succeededBDs == 0 && sourceErr != nil {
		return sourceErr
	}

	targets, err := e.backend.ResolveTargets(ctx, activeDomains)
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	fdbRows, err := e.backend.ListBridgeFDB(ctx)
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	targetByLocIf := make(map[int]EVPNLocalFDBTarget, len(targets))
	for _, t := range targets {
		if t.LocalIfindex > 0 {
			targetByLocIf[t.LocalIfindex] = t
		}
	}
	publishedByVNI := make(map[uint32]map[[6]byte]bool, len(targets))
	for _, row := range fdbRows {
		t, ok := targetByLocIf[row.LinkIndex]
		if !ok || row.Vlan != 0 {
			continue
		}
		if !IsExportedLocalFDBEntry(row.Flags, row.State, len(row.MAC)) {
			continue
		}
		if publishedByVNI[t.VNI] == nil {
			publishedByVNI[t.VNI] = make(map[[6]byte]bool)
		}
		publishedByVNI[t.VNI][row.MAC] = true
	}

	e.mu.Lock()
	prevExported := cloneExportedMap19809(e.exported)
	prevPending := clonePendingRetire19809(e.pendingRetire)
	e.mu.Unlock()

	// Pre-arm loop-prevention (prev U pendingRetire U want) BEFORE programming
	// kernel FDB so EVPNFDBMirror never races a newly programmed local MAC (#19809).
	e.notifyExportedChanged(buildPreArmExportedSet19809(prevExported, prevPending, wantByVNI))

	nextExported := make(map[uint32]*exportedVNIRecord19809, len(prevExported)+len(targets))
	// Carry forward any inactive VNI whose earlier retirement failed so next pass retries.
	for vni, rec := range prevExported {
		if _, isActive := activeByVNI[vni]; !isActive && len(rec.macs) > 0 {
			nextExported[vni] = rec
		}
	}

	var addedPendingRetire map[pendingRetireKey19809]EVPNLocalFDBTarget
	var cancelledPendingRetire []pendingRetireKey19809
	firstErr := retireErr
	if firstErr == nil {
		firstErr = sourceErr
	}

	for _, dom := range activeDomains {
		vni := dom.VNI
		want, polledOK := wantByVNI[vni]
		if !polledOK {
			// Retain previous tracking across transient per-BD source read failure.
			if prev := prevExported[vni]; prev != nil && len(prev.macs) > 0 {
				nextExported[vni] = prev
			}
			continue
		}

		target, hasTarget := targets[vni]
		if !hasTarget {
			// Twin missing or disappeared: retire previously exported MACs on old target,
			// retaining failures, and surface the missing target loudly (#20024).
			if prev := prevExported[vni]; prev != nil && len(prev.macs) > 0 {
				surviving := make(map[[6]byte]int)
				for _, mac := range sortedMACKeys19809(prev.macs) {
					if err := e.backend.WithdrawLocalMAC(ctx, prev.target, mac); err != nil {
						if firstErr == nil {
							firstErr = err
						}
						surviving[mac] = prev.macs[mac]
					}
				}
				if len(surviving) > 0 {
					nextExported[vni] = &exportedVNIRecord19809{target: prev.target, macs: surviving}
				}
			}
			e.logMissingTargetRateLimited(dom.BridgeDomain, vni)
			if firstErr == nil {
				firstErr = fmt.Errorf("evpn local export target missing for bridge-domain %q vni %d", dom.BridgeDomain, vni)
			}
			continue
		}

		// Target port ifindex changed (twin rebuilt): retire stale old-port entries,
		// retaining any failed withdrawals keyed by original target + MAC so later
		// passes retry independently of the new target's active record (#19879).
		if prev := prevExported[vni]; prev != nil && prev.target.LocalIfindex != target.LocalIfindex {
			for _, mac := range sortedMACKeys19809(prev.macs) {
				if err := e.backend.WithdrawLocalMAC(ctx, prev.target, mac); err != nil {
					if firstErr == nil {
						firstErr = err
					}
					if addedPendingRetire == nil {
						addedPendingRetire = make(map[pendingRetireKey19809]EVPNLocalFDBTarget)
					}
					addedPendingRetire[pendingRetireKey19809{
						vni:          vni,
						localIfindex: prev.target.LocalIfindex,
						mac:          mac,
					}] = prev.target
				}
			}
		}

		have := publishedByVNI[vni]
		prev := prevExported[vni]
		sameTargetPrev := prev != nil && prev.target.LocalIfindex == target.LocalIfindex
		nowPublished := make(map[[6]byte]int, len(want))
		var nowObserved map[[6]byte]bool

		for _, mac := range sortedMACKeys19809(want) {
			rg := want[mac]
			retireKey := pendingRetireKey19809{
				vni:          vni,
				localIfindex: target.LocalIfindex,
				mac:          mac,
			}
			if have[mac] {
				var prevOwned bool
				if sameTargetPrev {
					_, prevOwned = prev.macs[mac]
				}
				_, pendingOwned := prevPending[retireKey]
				// #19878/#19879: On dedicated twin ports, pre-existing static
				// rows are exporter-owned. On fallback bridge ports, only rows
				// created by this exporter (currently tracked in prev.macs or
				// pending old-port retirement) carry delete authority; foreign
				// static rows receive loop-suppression tracking without ownership.
				if target.DedicatedPort || prevOwned || pendingOwned {
					nowPublished[mac] = rg
					cancelledPendingRetire = append(cancelledPendingRetire, retireKey)
				} else {
					if nowObserved == nil {
						nowObserved = make(map[[6]byte]bool)
					}
					nowObserved[mac] = true
				}
				continue
			}
			if err := e.backend.ProgramLocalMAC(ctx, target, mac); err != nil {
				if firstErr == nil {
					firstErr = err
				}
				continue
			}
			nowPublished[mac] = rg
			cancelledPendingRetire = append(cancelledPendingRetire, retireKey)
		}

		if truncatedVNIs[vni] {
			// Truncation guard + bounded revalidation (#19809, #19881): never
			// blindly sweep omitted live MACs beyond the 4096 cap, and when the
			// source supports revalidation, check a bounded round-robin batch
			// of omitted prior records so aged MACs retire under sustained
			// truncation while interrupted reads fail closed.
			if prev := prevExported[vni]; prev != nil && prev.target.LocalIfindex == target.LocalIfindex {
				omitted := make([][6]byte, 0)
				for mac := range prev.macs {
					if _, present := nowPublished[mac]; !present {
						omitted = append(omitted, mac)
					}
				}
				if len(omitted) > 0 {
					sortMACSlice19809(omitted)
					if revalidator, ok := e.source.(EVPNLocalMACRevalidator); ok {
						batch, nextCursor := e.selectRevalidationBatch(vni, omitted)
						liveSet, rerr := revalidator.RevalidateLocalBridgeMACs(
							ctx, dom.BridgeDomain, vni, dom.MacAgingSeconds, batch,
						)
						if rerr != nil {
							// Fail closed on interrupted revalidation: retain all omitted MACs.
							if firstErr == nil {
								firstErr = rerr
							}
							for _, mac := range omitted {
								nowPublished[mac] = prev.macs[mac]
							}
						} else {
							e.setRevalidateCursor(vni, nextCursor)
							checked := make(map[[6]byte]bool, len(batch))
							for _, mac := range batch {
								checked[mac] = true
							}
							for _, mac := range omitted {
								if !checked[mac] || liveSet[mac] {
									nowPublished[mac] = prev.macs[mac]
									continue
								}
								if err := e.backend.WithdrawLocalMAC(ctx, target, mac); err != nil {
									if firstErr == nil {
										firstErr = err
									}
									nowPublished[mac] = prev.macs[mac]
								}
							}
						}
					} else {
						for _, mac := range omitted {
							nowPublished[mac] = prev.macs[mac]
						}
					}
				}
			}
		} else {
			e.clearRevalidateCursor(vni)
			toWithdraw := make(map[[6]byte]int)
			if target.DedicatedPort {
				for mac := range have {
					if _, desired := want[mac]; !desired {
						toWithdraw[mac] = dom.UnderlayRG
					}
				}
			}
			if prev := prevExported[vni]; prev != nil && prev.target.LocalIfindex == target.LocalIfindex {
				for mac, rg := range prev.macs {
					if _, desired := want[mac]; !desired {
						toWithdraw[mac] = rg
					}
				}
			}
			for _, mac := range sortedMACKeys19809(toWithdraw) {
				if err := e.backend.WithdrawLocalMAC(ctx, target, mac); err != nil {
					if firstErr == nil {
						firstErr = err
					}
					// Keep in nowPublished if withdrawal failed so next pass retries.
					nowPublished[mac] = toWithdraw[mac]
				}
			}
			e.markStartupOrphanSwept(vni)
		}

		if len(nowPublished) > 0 || len(nowObserved) > 0 {
			nextExported[vni] = &exportedVNIRecord19809{
				target:   target,
				macs:     nowPublished,
				observed: nowObserved,
			}
		}
	}

	e.commitExportedAndNotify(nextExported, addedPendingRetire, cancelledPendingRetire)
	return firstErr
}

func extractEVPNLocalExportDomains19809(cfg *config.Config) map[uint32]EVPNLocalExportDomain {
	out := make(map[uint32]EVPNLocalExportDomain)
	if cfg == nil {
		return out
	}
	for _, bd := range cfg.BridgeDomains {
		if bd == nil || bd.Name == "" || bd.VXLAN == nil || bd.VXLAN.VNI == 0 {
			continue
		}
		if !config.BridgeDomainEVPNEnabled(cfg, bd) {
			continue
		}
		agingSec := uint64(defaultEVPNBridgeMacAgingSec)
		if bd.MacAgingSeconds > 0 {
			agingSec = uint64(bd.MacAgingSeconds)
		}
		localIP, _ := config.ResolveBridgeVXLANLocalIP(cfg, bd.VXLAN)
		out[bd.VXLAN.VNI] = EVPNLocalExportDomain{
			BridgeDomain:    bd.Name,
			VNI:             bd.VXLAN.VNI,
			LocalVTEP:       localIP,
			DstPort:         bd.VXLAN.EffectiveDstPort(),
			UnderlayRG:      resolveEVPNUnderlayRG19809(cfg, bd.VXLAN),
			MemberRGs:       collectEVPNMemberRGs19809(cfg, bd),
			MacAgingSeconds: agingSec,
		}
	}
	return out
}

func resolveEVPNUnderlayRG19809(cfg *config.Config, vx *config.BridgeVXLANConfig) int {
	if cfg == nil || vx == nil || vx.SourceInterface == "" {
		return 0
	}
	base := vx.SourceInterface
	if b, _, err := config.SplitVXLANInterfaceUnitRef(vx.SourceInterface); err == nil && b != "" {
		base = b
	}
	if ifc := cfg.Interfaces.Interfaces[base]; ifc != nil && ifc.RedundancyGroup > 0 {
		return ifc.RedundancyGroup
	}
	return 0
}

func collectEVPNMemberRGs19809(cfg *config.Config, bd *config.BridgeDomainConfig) []int {
	if cfg == nil || bd == nil || len(cfg.Interfaces.Interfaces) == 0 {
		return nil
	}
	rgSet := make(map[int]bool)
	addBase := func(unitRef string) {
		base := unitRef
		if b, _, ok := strings.Cut(unitRef, "."); ok {
			base = b
		}
		if ifc := cfg.Interfaces.Interfaces[base]; ifc != nil && !ifc.Disable && ifc.RedundancyGroup > 0 {
			rgSet[ifc.RedundancyGroup] = true
		}
	}
	for _, m := range bd.Members {
		if m != "" {
			addBase(m)
		}
	}
	if len(bd.VlanIDs) > 0 {
		bdVlanSet := make(map[int]bool, len(bd.VlanIDs))
		for _, v := range bd.VlanIDs {
			bdVlanSet[v] = true
		}
		for _, ifc := range cfg.Interfaces.Interfaces {
			if ifc == nil || ifc.Disable || ifc.RedundancyGroup <= 0 {
				continue
			}
			for _, u := range ifc.Units {
				if u == nil || u.Disable || !u.FamilyBridge {
					continue
				}
				for _, vid := range u.BridgeVLANMembers {
					if bdVlanSet[vid] {
						rgSet[ifc.RedundancyGroup] = true
						break
					}
				}
			}
		}
	}
	if len(rgSet) == 0 {
		return nil
	}
	out := make([]int, 0, len(rgSet))
	for rg := range rgSet {
		out = append(out, rg)
	}
	sort.Ints(out)
	return out
}

func parseUnicastMAC19809(raw string) ([6]byte, bool) {
	hw, err := net.ParseMAC(strings.TrimSpace(raw))
	if err != nil || len(hw) != 6 || hw[0]&0x01 != 0 || isAllZeroMAC19576(hw) {
		return [6]byte{}, false
	}
	var mac [6]byte
	copy(mac[:], hw)
	return mac, true
}

func formatMAC19809(mac [6]byte) string {
	return strings.ToLower(net.HardwareAddr(mac[:]).String())
}

func sortedMACKeys19809(set map[[6]byte]int) [][6]byte {
	out := make([][6]byte, 0, len(set))
	for m := range set {
		out = append(out, m)
	}
	sort.Slice(out, func(i, j int) bool {
		for k := 0; k < 6; k++ {
			if out[i][k] != out[j][k] {
				return out[i][k] < out[j][k]
			}
		}
		return false
	})
	return out
}
