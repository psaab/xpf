package routing

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"reflect"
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
	// are exported in a single reconciliation pass (#19809).
	EVPNMaxLocalExportMACs = 4096

	defaultEVPNLocalExportInterval = 2 * time.Second
	evpnLocalTwinAliasPrefix       = "xpf-evpn:"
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

// EVPNLocalExportDomain describes one EVPN-enabled bridge domain configured for local MAC export.
type EVPNLocalExportDomain struct {
	BridgeDomain string
	VNI          uint32
	UnderlayRG   int
}

// EVPNLocalFDBEntry is one Linux AF_BRIDGE FDB row observed on a local bridge port.
type EVPNLocalFDBEntry struct {
	LinkIndex int
	MAC       [6]byte
	Flags     int
	State     int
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
// static local entry (`bridge fdb add ... master static`: NUD_NOARP, not NUD_PERMANENT,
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
// as local stations rather than remote VXLAN endpoints.
func (NetlinkEVPNLocalFDBBackend) ResolveTargets(
	ctx context.Context,
	domains []EVPNLocalExportDomain,
) (map[uint32]EVPNLocalFDBTarget, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if len(domains) == 0 {
		return nil, nil
	}
	wantByVNI := make(map[uint32]EVPNLocalExportDomain, len(domains))
	for _, d := range domains {
		if d.VNI > 0 {
			wantByVNI[d.VNI] = d
		}
	}
	links, err := netlink.LinkList()
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	vxlanByVNI := make(map[uint32]*netlink.Vxlan, len(wantByVNI))
	portsByBridge := make(map[int][]netlink.Link)
	for _, l := range links {
		if l == nil {
			continue
		}
		attrs := l.Attrs()
		if attrs.MasterIndex > 0 {
			portsByBridge[attrs.MasterIndex] = append(portsByBridge[attrs.MasterIndex], l)
		}
		if vx, ok := l.(*netlink.Vxlan); ok && vx != nil {
			vni := uint32(vx.VxlanId)
			if _, want := wantByVNI[vni]; want && attrs.MasterIndex > 0 {
				vxlanByVNI[vni] = vx
			}
		}
	}

	targets := make(map[uint32]EVPNLocalFDBTarget, len(vxlanByVNI))
	for vni, vx := range vxlanByVNI {
		dom := wantByVNI[vni]
		brIdx := vx.Attrs().MasterIndex
		vxIdx := vx.Attrs().Index
		loc := selectLocalExportPort19809(portsByBridge[brIdx], vxIdx, dom)
		if loc == nil {
			continue
		}
		targets[vni] = EVPNLocalFDBTarget{
			VNI:           vni,
			BridgeDomain:  dom.BridgeDomain,
			BridgeIfindex: brIdx,
			VxlanIfindex:  vxIdx,
			LocalIfindex:  loc.Attrs().Index,
			LocalPortName: loc.Attrs().Name,
		}
	}
	return targets, nil
}

func selectLocalExportPort19809(ports []netlink.Link, vxlanIfindex int, dom EVPNLocalExportDomain) netlink.Link {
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
	return best
}

// ListBridgeFDB dumps Linux AF_BRIDGE FDB entries.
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
		if len(fdb[i].HardwareAddr) != 6 {
			continue
		}
		var mac [6]byte
		copy(mac[:], fdb[i].HardwareAddr)
		out = append(out, EVPNLocalFDBEntry{
			LinkIndex: fdb[i].LinkIndex,
			MAC:       mac,
			Flags:     fdb[i].Flags,
			State:     fdb[i].State,
		})
	}
	return out, nil
}

// ProgramLocalMAC adds a `master static` (NUD_NOARP) bridge FDB entry on target.LocalIfindex.
func (NetlinkEVPNLocalFDBBackend) ProgramLocalMAC(ctx context.Context, target EVPNLocalFDBTarget, mac [6]byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if target.LocalIfindex <= 0 {
		return fmt.Errorf("evpn local export target for vni %d has no local port ifindex", target.VNI)
	}
	return netlink.NeighAppend(&netlink.Neigh{
		LinkIndex:    target.LocalIfindex,
		Family:       unix.AF_BRIDGE,
		State:        unix.NUD_NOARP,
		Flags:        unix.NTF_MASTER,
		HardwareAddr: net.HardwareAddr(mac[:]),
	})
}

// WithdrawLocalMAC deletes a previously programmed local bridge FDB entry (ENOENT-safe).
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
	if errors.Is(err, unix.ENOENT) {
		return nil
	}
	return err
}

type exportedVNIRecord19809 struct {
	target EVPNLocalFDBTarget
	macs   map[[6]byte]bool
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

	mu           sync.Mutex
	desired      map[uint32]EVPNLocalExportDomain
	exported     map[uint32]*exportedVNIRecord19809
	lastNotified map[uint32]map[string]bool
	cancel       context.CancelFunc
	wg           sync.WaitGroup
	running      atomic.Bool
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
		source:           source,
		backend:          backend,
		exportInterval:   exportInterval,
		isActiveFn:       isActiveFn,
		onExportedChange: onExportedChange,
		nudgeCh:          make(chan struct{}, 1),
		desired:          make(map[uint32]EVPNLocalExportDomain),
		exported:         make(map[uint32]*exportedVNIRecord19809),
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

// Apply updates desired EVPN domains from cfg. If zero EVPN domains remain, the
// background loop is stopped and any previously exported local MACs are retired.
func (e *EVPNLocalMACExporter) Apply(parentCtx context.Context, cfg *config.Config) {
	if e == nil {
		return
	}
	desired := extractEVPNLocalExportDomains19809(cfg)

	e.mu.Lock()
	e.desired = desired
	if len(desired) == 0 {
		cancel := e.cancel
		e.cancel = nil
		e.mu.Unlock()
		if cancel != nil {
			cancel()
			e.wg.Wait()
		}
		e.retireAll(context.Background())
		return
	}
	needStart := e.cancel == nil
	var loopCtx context.Context
	if needStart {
		if parentCtx == nil {
			parentCtx = context.Background()
		}
		var cancel context.CancelFunc
		loopCtx, cancel = context.WithCancel(parentCtx)
		e.cancel = cancel
		e.running.Store(true)
		e.wg.Add(1)
	}
	e.mu.Unlock()

	if needStart {
		go e.runLoop(loopCtx)
	} else {
		e.Nudge()
	}
}

// Stop cancels any active export loop, waits for exit, and retires all exported local MACs.
func (e *EVPNLocalMACExporter) Stop() {
	if e == nil {
		return
	}
	e.mu.Lock()
	cancel := e.cancel
	e.cancel = nil
	e.mu.Unlock()
	if cancel != nil {
		cancel()
		e.wg.Wait()
	}
	e.retireAll(context.Background())
}

func (e *EVPNLocalMACExporter) runLoop(ctx context.Context) {
	defer func() {
		e.running.Store(false)
		e.wg.Done()
	}()
	if err := e.ExportOnce(ctx); err != nil && ctx.Err() == nil {
		slog.Debug("evpn local mac initial export failed (will retry)", "err", err)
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
		case <-ticker.C:
			if err := e.ExportOnce(ctx); err != nil && ctx.Err() == nil {
				slog.Debug("evpn local mac periodic export failed", "err", err)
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
	return e.isRGActive(0)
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
	hadExported := len(e.exported) > 0
	e.mu.Unlock()

	if len(desired) == 0 {
		if hadExported {
			e.retireAll(ctx)
		}
		return nil
	}

	activeDomains := make([]EVPNLocalExportDomain, 0, len(desired))
	activeByVNI := make(map[uint32]EVPNLocalExportDomain, len(desired))
	for _, d := range desired {
		if e.isDomainActive(d) {
			activeDomains = append(activeDomains, d)
			activeByVNI[d.VNI] = d
		}
	}
	sort.Slice(activeDomains, func(i, j int) bool {
		return activeDomains[i].VNI < activeDomains[j].VNI
	})

	// HA standby fast-path: if zero EVPN domains are active on this node, never
	// mutate kernel bridge FDB when nothing was previously exported; if we were
	// previously active and just demoted, retire cleanly and stop mutating.
	if len(activeDomains) == 0 {
		if hadExported {
			e.retireAll(ctx)
		}
		return nil
	}

	// Retire any previously exported VNI that was removed or demoted to standby
	// BEFORE polling the dataplane so demotion retirement succeeds even if the
	// helper is restarting.
	e.retireInactiveVNIs(ctx, activeByVNI)

	if e.source == nil {
		return nil
	}
	rows, _, err := e.source.ExportLocalBridgeMACs(ctx, "", EVPNMaxLocalExportMACs)
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	wantByVNI := make(map[uint32]map[[6]byte]bool, len(activeDomains))
	for _, d := range activeDomains {
		wantByVNI[d.VNI] = make(map[[6]byte]bool)
	}
	for _, row := range rows {
		dom, ok := activeByVNI[row.VNI]
		if !ok {
			continue
		}
		rg := int(row.RedundancyGroup)
		if rg <= 0 {
			rg = dom.UnderlayRG
		}
		if rg > 0 && !e.isRGActive(rg) {
			continue
		}
		mac, ok := parseUnicastMAC19809(row.MAC)
		if !ok {
			continue
		}
		wantByVNI[row.VNI][mac] = true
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
		if !ok {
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
	prevExported := make(map[uint32]*exportedVNIRecord19809, len(e.exported))
	for vni, rec := range e.exported {
		cp := make(map[[6]byte]bool, len(rec.macs))
		for m := range rec.macs {
			cp[m] = true
		}
		prevExported[vni] = &exportedVNIRecord19809{target: rec.target, macs: cp}
	}
	e.mu.Unlock()

	nextExported := make(map[uint32]*exportedVNIRecord19809, len(targets))
	var firstErr error
	for _, dom := range activeDomains {
		vni := dom.VNI
		target, hasTarget := targets[vni]
		if !hasTarget {
			// If a twin disappeared for a previously exported VNI, attempt cleanup on old target.
			if prev := prevExported[vni]; prev != nil {
				for mac := range prev.macs {
					_ = e.backend.WithdrawLocalMAC(ctx, prev.target, mac)
				}
			}
			continue
		}
		// If the target port ifindex changed (twin rebuilt), retire stale port entries.
		if prev := prevExported[vni]; prev != nil && prev.target.LocalIfindex != target.LocalIfindex {
			for mac := range prev.macs {
				_ = e.backend.WithdrawLocalMAC(ctx, prev.target, mac)
			}
		}

		want := wantByVNI[vni]
		have := publishedByVNI[vni]
		nowPublished := make(map[[6]byte]bool, len(want))

		// Deterministic sorted MAC order for adds/withdrawals.
		wantSorted := sortedMACs19809(want)
		for _, mac := range wantSorted {
			if have[mac] {
				nowPublished[mac] = true
				continue
			}
			if err := e.backend.ProgramLocalMAC(ctx, target, mac); err != nil {
				if firstErr == nil {
					firstErr = err
				}
				continue
			}
			nowPublished[mac] = true
		}

		// Sweep any entry present in kernel FDB or previously tracked that is no longer desired.
		toWithdraw := make(map[[6]byte]bool)
		for mac := range have {
			if !want[mac] {
				toWithdraw[mac] = true
			}
		}
		if prev := prevExported[vni]; prev != nil && prev.target.LocalIfindex == target.LocalIfindex {
			for mac := range prev.macs {
				if !want[mac] {
					toWithdraw[mac] = true
				}
			}
		}
		for _, mac := range sortedMACs19809(toWithdraw) {
			if err := e.backend.WithdrawLocalMAC(ctx, target, mac); err != nil {
				if firstErr == nil {
					firstErr = err
				}
				// Keep in nowPublished if withdrawal failed so next pass retries.
				nowPublished[mac] = true
			}
		}
		if len(nowPublished) > 0 {
			nextExported[vni] = &exportedVNIRecord19809{
				target: target,
				macs:   nowPublished,
			}
		}
	}

	e.commitExportedAndNotify(nextExported)
	return firstErr
}

func (e *EVPNLocalMACExporter) retireInactiveVNIs(ctx context.Context, activeByVNI map[uint32]EVPNLocalExportDomain) {
	e.mu.Lock()
	var retire []*exportedVNIRecord19809
	for vni, rec := range e.exported {
		if _, ok := activeByVNI[vni]; !ok {
			retire = append(retire, rec)
			delete(e.exported, vni)
		}
	}
	e.mu.Unlock()
	if len(retire) == 0 {
		return
	}
	for _, rec := range retire {
		for _, mac := range sortedMACs19809(rec.macs) {
			_ = e.backend.WithdrawLocalMAC(ctx, rec.target, mac)
		}
	}
	e.mu.Lock()
	snapshot := cloneExportedRecords19809(e.exported)
	e.mu.Unlock()
	e.notifyExportedChanged(snapshot)
}

func (e *EVPNLocalMACExporter) retireAll(ctx context.Context) {
	e.mu.Lock()
	if len(e.exported) == 0 {
		hasNotified := len(e.lastNotified) > 0
		e.mu.Unlock()
		if hasNotified {
			e.notifyExportedChanged(nil)
		}
		return
	}
	retire := make([]*exportedVNIRecord19809, 0, len(e.exported))
	for _, rec := range e.exported {
		retire = append(retire, rec)
	}
	e.exported = make(map[uint32]*exportedVNIRecord19809)
	e.mu.Unlock()

	for _, rec := range retire {
		for _, mac := range sortedMACs19809(rec.macs) {
			_ = e.backend.WithdrawLocalMAC(ctx, rec.target, mac)
		}
	}
	e.notifyExportedChanged(nil)
}

func (e *EVPNLocalMACExporter) commitExportedAndNotify(next map[uint32]*exportedVNIRecord19809) {
	e.mu.Lock()
	e.exported = next
	snapshot := cloneExportedRecords19809(next)
	e.mu.Unlock()
	e.notifyExportedChanged(snapshot)
}

func (e *EVPNLocalMACExporter) notifyExportedChanged(byVNI map[uint32]map[string]bool) {
	e.mu.Lock()
	changed := !reflect.DeepEqual(e.lastNotified, byVNI)
	if changed {
		e.lastNotified = byVNI
	}
	cb := e.onExportedChange
	e.mu.Unlock()
	if changed && cb != nil {
		cb(byVNI)
	}
}

func cloneExportedRecords19809(recs map[uint32]*exportedVNIRecord19809) map[uint32]map[string]bool {
	if len(recs) == 0 {
		return nil
	}
	out := make(map[uint32]map[string]bool, len(recs))
	for vni, rec := range recs {
		if rec == nil || len(rec.macs) == 0 {
			continue
		}
		m := make(map[string]bool, len(rec.macs))
		for mac := range rec.macs {
			m[formatMAC19809(mac)] = true
		}
		out[vni] = m
	}
	if len(out) == 0 {
		return nil
	}
	return out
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
		out[bd.VXLAN.VNI] = EVPNLocalExportDomain{
			BridgeDomain: bd.Name,
			VNI:          bd.VXLAN.VNI,
			UnderlayRG:   resolveEVPNUnderlayRG19809(cfg, bd.VXLAN),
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

func sortedMACs19809(set map[[6]byte]bool) [][6]byte {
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
