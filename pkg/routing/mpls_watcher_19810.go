package routing

import (
	"context"
	"errors"
	"log/slog"
	"reflect"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/psaab/xpf/pkg/config"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"
	"golang.org/x/sys/unix"
)

const (
	// nlGroupMPLSRoute is Linux RTNLGRP_MPLS_ROUTE (uapi/linux/rtnetlink.h = 27).
	nlGroupMPLSRoute = 27

	defaultMPLSDebounceWindow = 50 * time.Millisecond
	defaultMPLSResyncInterval = 15 * time.Second
	defaultMPLSErrorBackoff   = 200 * time.Millisecond
)

// MPLSLabelRoute represents one dynamic kernel AF_MPLS LFIB route observed via
// netlink (e.g. programmed by FRR ldpd/bgpd/isisd/staticd) (#19810).
type MPLSLabelRoute struct {
	InLabel          uint32     `json:"in_label"`
	Action           string     `json:"action"`
	OutLabels        []uint32   `json:"out_labels,omitempty"`
	PathOutLabels    [][]uint32 `json:"path_out_labels,omitempty"`
	NextHops         []string   `json:"next_hops,omitempty"`
	NextHopWeights   []uint16   `json:"next_hop_weights,omitempty"`
	EgressInterfaces []string   `json:"egress_interfaces,omitempty"`
	Payload          string     `json:"payload,omitempty"`
	Table            string     `json:"table,omitempty"`
	TableID          uint32     `json:"table_id,omitempty"`
	TTLMode          string     `json:"ttl_mode,omitempty"`
	Source           string     `json:"source,omitempty"`
}

// MPLSRouteEvent is a trigger emitted when the kernel AF_MPLS route table changes.
type MPLSRouteEvent struct {
	Overflow bool
}

// MPLSRouteProvider dumps the complete kernel AF_MPLS route table (injectable for tests).
type MPLSRouteProvider interface {
	ListMPLSLabelRoutes(ctx context.Context, vrfByTableID map[uint32]string) ([]MPLSLabelRoute, error)
}

// MPLSRouteSubscriber subscribes to kernel AF_MPLS netlink route notifications (injectable for tests).
type MPLSRouteSubscriber interface {
	Subscribe(ctx context.Context) (<-chan MPLSRouteEvent, error)
}

// NetlinkMPLSRouteProvider reads AF_MPLS routes from Linux netlink.
type NetlinkMPLSRouteProvider struct{}

type mplsLinkInfo19810 struct {
	Name  string
	IsVRF bool
	Table uint32
}

// ListMPLSLabelRoutes dumps all Linux AF_MPLS routes and converts them into
// canonical MPLSLabelRoute records.
func (NetlinkMPLSRouteProvider) ListMPLSLabelRoutes(
	ctx context.Context,
	vrfByTableID map[uint32]string,
) ([]MPLSLabelRoute, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	routes, err := netlink.RouteListFiltered(unix.AF_MPLS, &netlink.Route{}, 0)
	if err != nil {
		// Gracefully treat absent mpls_router kernel module / unsupported family as empty.
		if errors.Is(err, unix.EAFNOSUPPORT) || errors.Is(err, unix.EOPNOTSUPP) {
			return nil, nil
		}
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	linkCache := make(map[int]mplsLinkInfo19810)
	lookupLink := func(idx int) mplsLinkInfo19810 {
		if idx <= 0 {
			return mplsLinkInfo19810{}
		}
		if cached, ok := linkCache[idx]; ok {
			return cached
		}
		var info mplsLinkInfo19810
		if lnk, lerr := netlink.LinkByIndex(idx); lerr == nil && lnk != nil {
			info.Name = lnk.Attrs().Name
			if vrf, ok := lnk.(*netlink.Vrf); ok {
				info.IsVRF = true
				info.Table = vrf.Table
			}
		}
		linkCache[idx] = info
		return info
	}
	out := make([]MPLSLabelRoute, 0, len(routes))
	for _, r := range routes {
		if entry, ok := convertNetlinkMPLSRoute19810(r, vrfByTableID, lookupLink); ok {
			out = append(out, entry)
		}
	}
	return out, nil
}

func convertNetlinkMPLSRoute19810(
	r netlink.Route,
	vrfByTableID map[uint32]string,
	lookupLink func(int) mplsLinkInfo19810,
) (MPLSLabelRoute, bool) {
	if r.MPLSDst == nil {
		return MPLSLabelRoute{}, false
	}
	inLabel := uint32(*r.MPLSDst)
	if inLabel < config.MinMPLSLocalLabel || inLabel > config.MaxMPLSLabel {
		return MPLSLabelRoute{}, false
	}
	entry := MPLSLabelRoute{
		InLabel: inLabel,
		Source:  kernelMPLSRouteSource19810(r.Protocol),
	}
	if len(r.MultiPath) > 0 {
		populateMPLSMultiPath19810(&entry, r.MultiPath, lookupLink)
		return entry, true
	}

	outLabels, isImplicitNull := extractMPLSNewDstLabels19810(r.NewDst)
	linkInfo := lookupLink(r.LinkIndex)
	nhStr := extractMPLSNextHopAddr19810(r.Gw, r.Via)
	if nhStr != "" {
		entry.NextHops = append(entry.NextHops, nhStr)
	}
	if linkInfo.Name != "" && !linkInfo.IsVRF {
		entry.EgressInterfaces = append(entry.EgressInterfaces, linkInfo.Name)
	}
	switch {
	case len(outLabels) > 0:
		entry.Action = "swap"
		entry.OutLabels = outLabels
	case isImplicitNull || nhStr != "" || (linkInfo.Name != "" && !linkInfo.IsVRF):
		entry.Action = "php"
	case linkInfo.IsVRF:
		vrfName := strings.TrimPrefix(linkInfo.Name, "vrf-")
		if known, ok := vrfByTableID[linkInfo.Table]; ok {
			vrfName = known
		}
		entry.Action = "vrf-pop"
		entry.Table = vrfName + ".inet.0"
		entry.TableID = uint32(config.StableRoutingInstanceTableID(vrfName))
	case r.Table > 0 && r.Table != unix.RT_TABLE_MAIN:
		if known, ok := vrfByTableID[uint32(r.Table)]; ok {
			entry.Action = "vrf-pop"
			entry.Table = known + ".inet.0"
			entry.TableID = uint32(config.StableRoutingInstanceTableID(known))
		} else {
			return MPLSLabelRoute{}, false
		}
	default:
		entry.Action = "pop"
	}
	return entry, true
}

func populateMPLSMultiPath19810(
	entry *MPLSLabelRoute,
	mps []*netlink.NexthopInfo,
	lookupLink func(int) mplsLinkInfo19810,
) {
	anySwap := false
	anyEgressIface := false
	for _, mp := range mps {
		if mp == nil {
			continue
		}
		nhStr := extractMPLSNextHopAddr19810(mp.Gw, mp.Via)
		linkInfo := lookupLink(mp.LinkIndex)
		if nhStr == "" && linkInfo.Name == "" {
			continue
		}
		entry.NextHops = append(entry.NextHops, nhStr)
		entry.EgressInterfaces = append(entry.EgressInterfaces, linkInfo.Name)
		if linkInfo.Name != "" {
			anyEgressIface = true
		}
		entry.NextHopWeights = append(entry.NextHopWeights, clampMPLSWeight19810(mp.Hops))
		labels, isImpNull := extractMPLSNewDstLabels19810(mp.NewDst)
		if len(labels) > 0 {
			anySwap = true
			entry.PathOutLabels = append(entry.PathOutLabels, labels)
			if len(entry.OutLabels) == 0 {
				entry.OutLabels = append([]uint32(nil), labels...)
			}
		} else if isImpNull {
			entry.PathOutLabels = append(entry.PathOutLabels, []uint32{3})
		} else {
			entry.PathOutLabels = append(entry.PathOutLabels, []uint32{})
		}
	}
	if !anyEgressIface {
		entry.EgressInterfaces = nil
	}
	if anySwap {
		entry.Action = "swap"
	} else {
		entry.Action = "php"
		entry.PathOutLabels = nil
	}
}

func extractMPLSNewDstLabels19810(dst netlink.Destination) ([]uint32, bool) {
	if dst == nil {
		return nil, false
	}
	mplsDst, ok := dst.(*netlink.MPLSDestination)
	if !ok || len(mplsDst.Labels) == 0 {
		return nil, false
	}
	if len(mplsDst.Labels) == 1 && mplsDst.Labels[0] == 3 {
		return nil, true
	}
	var out []uint32
	for _, l := range mplsDst.Labels {
		if l == 0 || l == 2 || (l >= config.MinMPLSLocalLabel && l <= config.MaxMPLSLabel) {
			out = append(out, uint32(l))
		}
	}
	return out, false
}

func extractMPLSNextHopAddr19810(gw interface{ String() string }, via netlink.Destination) string {
	if gw != nil {
		if s := gw.String(); s != "" && s != "<nil>" {
			return s
		}
	}
	if via != nil {
		if v, ok := via.(*netlink.Via); ok && v.Addr != nil {
			return v.Addr.String()
		}
	}
	return ""
}

func clampMPLSWeight19810(hops int) uint16 {
	w := hops + 1
	if w < 1 {
		return 1
	}
	if w > 65535 {
		return 65535
	}
	return uint16(w)
}

func kernelMPLSRouteSource19810(proto netlink.RouteProtocol) string {
	switch int(proto) {
	case unix.RTPROT_STATIC:
		return "kernel-static"
	case unix.RTPROT_BGP:
		return "bgp"
	case unix.RTPROT_ZEBRA, 196:
		return "ldp"
	default:
		return "kernel"
	}
}

// NetlinkMPLSRouteSubscriber subscribes to Linux RTNLGRP_MPLS_ROUTE notifications.
type NetlinkMPLSRouteSubscriber struct {
	ErrorBackoff time.Duration
}

// Subscribe opens a NETLINK_ROUTE socket joined to RTNLGRP_MPLS_ROUTE and emits
// coalesced trigger events until ctx is cancelled.
func (s NetlinkMPLSRouteSubscriber) Subscribe(ctx context.Context) (<-chan MPLSRouteEvent, error) {
	sock, err := nl.Subscribe(unix.NETLINK_ROUTE, nlGroupMPLSRoute)
	if err != nil {
		return nil, err
	}
	_ = sock.SetReceiveTimeout(&unix.Timeval{Sec: 1})
	backoff := s.ErrorBackoff
	if backoff <= 0 {
		backoff = defaultMPLSErrorBackoff
	}
	ch := make(chan MPLSRouteEvent, 1)
	go func() {
		defer close(ch)
		defer sock.Close()
		for {
			select {
			case <-ctx.Done():
				return
			default:
			}
			msgs, _, rerr := sock.Receive()
			if rerr != nil {
				if errors.Is(rerr, unix.EAGAIN) || errors.Is(rerr, unix.EWOULDBLOCK) || errors.Is(rerr, unix.EINTR) {
					continue
				}
				if ctx.Err() != nil {
					return
				}
				slog.Debug("mpls netlink route receive error; scheduling resync", "err", rerr)
				select {
				case ch <- MPLSRouteEvent{Overflow: true}:
				default:
				}
				timer := time.NewTimer(backoff)
				select {
				case <-ctx.Done():
					timer.Stop()
					return
				case <-timer.C:
				}
				continue
			}
			relevant := false
			for _, msg := range msgs {
				if msg.Header.Type == unix.RTM_NEWROUTE || msg.Header.Type == unix.RTM_DELROUTE {
					relevant = true
					break
				}
			}
			if relevant {
				select {
				case ch <- MPLSRouteEvent{}:
				default:
				}
			}
		}
	}()
	return ch, nil
}

// MPLSWatcher watches live Linux AF_MPLS netlink route notifications with
// debounced event coalescing and periodic level-triggered resync fallback,
// pushing incremental dynamic LFIB updates to the dataplane (#19810).
// Stays completely idle (zero goroutines) when MPLS is unconfigured.
type MPLSWatcher struct {
	provider       MPLSRouteProvider
	subscriber     MPLSRouteSubscriber
	debounceWindow time.Duration
	resyncInterval time.Duration
	onUpdate       func([]MPLSLabelRoute) error
	nudgeCh        chan struct{}

	mu           sync.RWMutex
	vrfByTableID map[uint32]string
	state        []MPLSLabelRoute
	hasSynced    bool
	lastSyncErr  error
	cancel       context.CancelFunc
	wg           sync.WaitGroup
	running      atomic.Bool
}

// NewMPLSWatcher creates an idle AF_MPLS route watcher.
func NewMPLSWatcher(
	provider MPLSRouteProvider,
	subscriber MPLSRouteSubscriber,
	debounceWindow time.Duration,
	resyncInterval time.Duration,
	onUpdate func([]MPLSLabelRoute) error,
) *MPLSWatcher {
	if provider == nil {
		provider = NetlinkMPLSRouteProvider{}
	}
	if subscriber == nil {
		subscriber = NetlinkMPLSRouteSubscriber{}
	}
	if debounceWindow <= 0 {
		debounceWindow = defaultMPLSDebounceWindow
	}
	if resyncInterval <= 0 {
		resyncInterval = defaultMPLSResyncInterval
	}
	return &MPLSWatcher{
		provider:       provider,
		subscriber:     subscriber,
		debounceWindow: debounceWindow,
		resyncInterval: resyncInterval,
		onUpdate:       onUpdate,
		nudgeCh:        make(chan struct{}, 1),
		vrfByTableID:   make(map[uint32]string),
	}
}

// Running reports whether the AF_MPLS watcher loop is active.
func (w *MPLSWatcher) Running() bool {
	return w != nil && w.running.Load()
}

// Snapshot returns a deep copy of the last successfully synced dynamic MPLS routes.
func (w *MPLSWatcher) Snapshot() []MPLSLabelRoute {
	if w == nil {
		return nil
	}
	w.mu.RLock()
	defer w.mu.RUnlock()
	return cloneMPLSLabelRoutes19810(w.state)
}

// Apply enables or disables live AF_MPLS watching based on cfg.
// Zero goroutines run when MPLS is not configured in cfg.
func (w *MPLSWatcher) Apply(parentCtx context.Context, cfg *config.Config) {
	if w == nil {
		return
	}
	hasMPLS := cfgHasMPLS19810(cfg)
	vrfMap := buildMPLSVRFTableMap19810(cfg)

	w.mu.Lock()
	w.vrfByTableID = vrfMap
	if !hasMPLS {
		cancel := w.cancel
		w.cancel = nil
		w.mu.Unlock()
		if cancel != nil {
			cancel()
			w.wg.Wait()
		}
		w.mu.Lock()
		hadState := len(w.state) > 0
		cb := w.onUpdate
		w.state = nil
		w.hasSynced = false
		w.lastSyncErr = nil
		w.mu.Unlock()
		if hadState && cb != nil {
			if err := cb(nil); err != nil {
				slog.Debug("mpls watcher teardown withdraw push failed", "err", err)
			}
		}
		return
	}

	needStart := w.cancel == nil
	var loopCtx context.Context
	if needStart {
		if parentCtx == nil {
			parentCtx = context.Background()
		}
		var cancel context.CancelFunc
		loopCtx, cancel = context.WithCancel(parentCtx)
		w.cancel = cancel
		w.running.Store(true)
		w.wg.Add(1)
	}
	w.mu.Unlock()

	if needStart {
		go w.runLoop(loopCtx)
	} else {
		select {
		case w.nudgeCh <- struct{}{}:
		default:
		}
	}
}

// Stop cancels any active AF_MPLS route watcher loop and waits for clean exit.
func (w *MPLSWatcher) Stop() {
	if w == nil {
		return
	}
	w.mu.Lock()
	cancel := w.cancel
	w.cancel = nil
	w.mu.Unlock()
	if cancel != nil {
		cancel()
		w.wg.Wait()
	}
	w.mu.Lock()
	w.lastSyncErr = nil
	w.mu.Unlock()
}

func (w *MPLSWatcher) runLoop(ctx context.Context) {
	defer func() {
		w.running.Store(false)
		w.wg.Done()
	}()

	var eventCh <-chan MPLSRouteEvent
	if w.subscriber != nil {
		ch, err := w.subscriber.Subscribe(ctx)
		if err != nil {
			slog.Debug("mpls netlink subscribe unavailable; using periodic resync fallback", "err", err)
		} else {
			eventCh = ch
		}
	}

	// Initial dump runs AFTER subscription is open so no add/delete falls in the gap.
	if err := w.SyncOnce(ctx); err != nil && ctx.Err() == nil {
		slog.Debug("mpls watcher initial sync failed (will retry)", "err", err)
	}

	resyncTicker := time.NewTicker(w.resyncInterval)
	defer resyncTicker.Stop()

	var debounceTimer *time.Timer
	var debounceCh <-chan time.Time
	armDebounce := func() {
		if debounceTimer == nil {
			debounceTimer = time.NewTimer(w.debounceWindow)
			debounceCh = debounceTimer.C
		}
	}
	stopDebounce := func() {
		if debounceTimer != nil {
			if !debounceTimer.Stop() {
				select {
				case <-debounceTimer.C:
				default:
				}
			}
			debounceTimer = nil
			debounceCh = nil
		}
	}
	defer stopDebounce()

	for {
		select {
		case <-ctx.Done():
			return
		case _, ok := <-eventCh:
			if !ok {
				// Subscription ended; rely on periodic resync fallback until ctx.Done().
				eventCh = nil
				continue
			}
			armDebounce()
		case <-debounceCh:
			debounceTimer = nil
			debounceCh = nil
			if err := w.SyncOnce(ctx); err != nil && ctx.Err() == nil {
				slog.Debug("mpls watcher debounced sync failed (will retry)", "err", err)
			}
		case <-w.nudgeCh:
			stopDebounce()
			if err := w.SyncOnce(ctx); err != nil && ctx.Err() == nil {
				slog.Debug("mpls watcher nudged sync failed (will retry)", "err", err)
			}
		case <-resyncTicker.C:
			if err := w.SyncOnce(ctx); err != nil && ctx.Err() == nil {
				slog.Debug("mpls watcher periodic resync failed", "err", err)
			}
		}
	}
}

// SyncOnce performs one level-triggered dump of the kernel AF_MPLS table,
// normalizes and sorts the dynamic routes, and pushes them via onUpdate only
// when the set changed (or a previous push failed).
func (w *MPLSWatcher) SyncOnce(ctx context.Context) error {
	if w == nil {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	w.mu.RLock()
	vrfMap := make(map[uint32]string, len(w.vrfByTableID))
	for k, v := range w.vrfByTableID {
		vrfMap[k] = v
	}
	w.mu.RUnlock()

	raw, err := w.provider.ListMPLSLabelRoutes(ctx, vrfMap)
	if err != nil {
		if ctx.Err() == nil {
			w.mu.Lock()
			w.lastSyncErr = err
			w.mu.Unlock()
		}
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	next := canonicalizeMPLSLabelRoutes19810(raw)

	w.mu.RLock()
	changed := !w.hasSynced || !reflect.DeepEqual(w.state, next)
	prevErr := w.lastSyncErr
	cb := w.onUpdate
	w.mu.RUnlock()

	if (changed || prevErr != nil) && cb != nil {
		if err := cb(cloneMPLSLabelRoutes19810(next)); err != nil {
			w.mu.Lock()
			w.lastSyncErr = err
			w.mu.Unlock()
			return err
		}
	}

	w.mu.Lock()
	w.state = next
	w.hasSynced = true
	w.lastSyncErr = nil
	w.mu.Unlock()
	return nil
}

func canonicalizeMPLSLabelRoutes19810(raw []MPLSLabelRoute) []MPLSLabelRoute {
	if len(raw) == 0 {
		return nil
	}
	byLabel := make(map[uint32]MPLSLabelRoute, len(raw))
	for _, r := range raw {
		if r.InLabel < config.MinMPLSLocalLabel || r.InLabel > config.MaxMPLSLabel {
			continue
		}
		cp := cloneOneMPLSLabelRoute19810(r)
		if strings.TrimSpace(cp.Source) == "" || strings.EqualFold(cp.Source, "static") {
			cp.Source = "kernel"
		}
		byLabel[cp.InLabel] = cp
	}
	if len(byLabel) == 0 {
		return nil
	}
	out := make([]MPLSLabelRoute, 0, len(byLabel))
	for _, r := range byLabel {
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].InLabel < out[j].InLabel
	})
	return out
}

func cloneOneMPLSLabelRoute19810(r MPLSLabelRoute) MPLSLabelRoute {
	cp := r
	if len(r.OutLabels) > 0 {
		cp.OutLabels = append([]uint32(nil), r.OutLabels...)
	} else {
		cp.OutLabels = nil
	}
	if len(r.PathOutLabels) > 0 {
		cp.PathOutLabels = make([][]uint32, len(r.PathOutLabels))
		for i, p := range r.PathOutLabels {
			if len(p) > 0 {
				cp.PathOutLabels[i] = append([]uint32(nil), p...)
			} else {
				cp.PathOutLabels[i] = []uint32{}
			}
		}
	} else {
		cp.PathOutLabels = nil
	}
	if len(r.NextHops) > 0 {
		cp.NextHops = append([]string(nil), r.NextHops...)
	} else {
		cp.NextHops = nil
	}
	if len(r.NextHopWeights) > 0 {
		cp.NextHopWeights = append([]uint16(nil), r.NextHopWeights...)
	} else {
		cp.NextHopWeights = nil
	}
	if len(r.EgressInterfaces) > 0 {
		cp.EgressInterfaces = append([]string(nil), r.EgressInterfaces...)
	} else {
		cp.EgressInterfaces = nil
	}
	return cp
}

func cloneMPLSLabelRoutes19810(in []MPLSLabelRoute) []MPLSLabelRoute {
	if len(in) == 0 {
		return nil
	}
	out := make([]MPLSLabelRoute, len(in))
	for i, r := range in {
		out[i] = cloneOneMPLSLabelRoute19810(r)
	}
	return out
}

func cfgHasMPLS19810(cfg *config.Config) bool {
	if cfg == nil {
		return false
	}
	if cfg.Protocols.MPLS != nil &&
		(len(cfg.Protocols.MPLS.Interfaces) > 0 ||
			len(cfg.Protocols.MPLS.LabelRoutes) > 0 ||
			len(cfg.Protocols.MPLS.LSPs) > 0) {
		return true
	}
	for _, iface := range cfg.Interfaces.Interfaces {
		if iface == nil || iface.Disable {
			continue
		}
		for _, unit := range iface.Units {
			if unit != nil && !unit.Disable && unit.FamilyMPLS {
				return true
			}
		}
	}
	for _, sr := range cfg.RoutingOptions.StaticRoutes {
		if sr != nil && len(sr.Labels) > 0 {
			return true
		}
	}
	for _, sr := range cfg.RoutingOptions.Inet6StaticRoutes {
		if sr != nil && len(sr.Labels) > 0 {
			return true
		}
	}
	for _, ri := range cfg.RoutingInstances {
		if ri == nil {
			continue
		}
		for _, sr := range ri.StaticRoutes {
			if sr != nil && len(sr.Labels) > 0 {
				return true
			}
		}
		for _, sr := range ri.Inet6StaticRoutes {
			if sr != nil && len(sr.Labels) > 0 {
				return true
			}
		}
	}
	return false
}

func buildMPLSVRFTableMap19810(cfg *config.Config) map[uint32]string {
	m := make(map[uint32]string)
	if cfg == nil {
		return m
	}
	for _, ri := range cfg.RoutingInstances {
		if ri == nil {
			continue
		}
		m[uint32(config.StableRoutingInstanceTableID(ri.Name))] = ri.Name
	}
	return m
}
