package routing

import (
	"context"
	"errors"
	"fmt"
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
	defaultMPLSRetryInitial   = 200 * time.Millisecond
	defaultMPLSRetryMax       = 1 * time.Second
	mplsDumpInterruptedTries  = 3
	mplsMaxStackDepth19810    = 12

	// FRR RTPROT_* assignments (linux/rtnetlink.h / frr/zebra/rt_netlink.h).
	rtprotFRRISIS19810 = 187
	rtprotFRROSPF19810 = 188
	rtprotFRRZebraAlt  = 196
	rtprotFRRSRTE19810 = 197
)

// MPLSLabelRoute represents one dynamic kernel AF_MPLS LFIB route observed via
// netlink (e.g. programmed by FRR ldpd/bgpd/isisd/ospfd/staticd) (#19810).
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
type NetlinkMPLSRouteProvider struct {
	RouteListFiltered func(family int, filter *netlink.Route, filterMask uint64) ([]netlink.Route, error)
	LinkByIndex       func(index int) (netlink.Link, error)
}

// MPLSLinkInfo summarizes a Linux netlink link index for AF_MPLS route import (#19851).
type MPLSLinkInfo struct {
	Name  string
	IsVRF bool
	Table uint32
}

type mplsLinkInfo19810 = MPLSLinkInfo

// ListMPLSLabelRoutes dumps all Linux AF_MPLS routes (retrying NLM_F_DUMP_INTR
// up to 3 times) and converts them into canonical MPLSLabelRoute records.
func (p NetlinkMPLSRouteProvider) ListMPLSLabelRoutes(
	ctx context.Context,
	vrfByTableID map[uint32]string,
) ([]MPLSLabelRoute, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	routeListFn := p.RouteListFiltered
	if routeListFn == nil {
		routeListFn = netlink.RouteListFiltered
	}
	linkByIndexFn := p.LinkByIndex
	if linkByIndexFn == nil {
		linkByIndexFn = netlink.LinkByIndex
	}
	var (
		routes []netlink.Route
		err    error
	)
	for attempt := 0; attempt < mplsDumpInterruptedTries; attempt++ {
		if err = ctx.Err(); err != nil {
			return nil, err
		}
		routes, err = routeListFn(unix.AF_MPLS, &netlink.Route{}, 0)
		if err == nil || !errors.Is(err, netlink.ErrDumpInterrupted) {
			break
		}
	}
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
	linkCache := make(map[int]MPLSLinkInfo)
	lookupLink := func(idx int) (MPLSLinkInfo, error) {
		if idx <= 0 {
			return MPLSLinkInfo{}, nil
		}
		if cached, ok := linkCache[idx]; ok {
			return cached, nil
		}
		lnk, lerr := linkByIndexFn(idx)
		if lerr != nil {
			return MPLSLinkInfo{}, fmt.Errorf("lookup mpls link index %d: %w", idx, lerr)
		}
		if lnk == nil {
			return MPLSLinkInfo{}, fmt.Errorf("lookup mpls link index %d: nil link", idx)
		}
		info := MPLSLinkInfo{
			Name: lnk.Attrs().Name,
		}
		if vrf, ok := lnk.(*netlink.Vrf); ok {
			info.IsVRF = true
			info.Table = vrf.Table
		}
		linkCache[idx] = info
		return info, nil
	}
	out := make([]MPLSLabelRoute, 0, len(routes))
	for _, r := range routes {
		entry, ok, convErr := ConvertNetlinkMPLSRoute(r, vrfByTableID, lookupLink)
		if convErr != nil {
			return nil, convErr
		}
		if ok {
			out = append(out, entry)
		}
	}
	return out, nil
}

// ConvertNetlinkMPLSRoute is the canonical pure netlink AF_MPLS decoder shared
// by both the incremental MPLS watcher and cold snapshot import (#19851, #19882).
// Named VRFs (including a declared routing-instance literally named "default")
// always resolve to `<name>.inet.0` and `StableRoutingInstanceTableID(name)`,
// distinct from the operator-facing global-table alias used for static routes.
// Dependent positive-index link resolution failures return a non-nil error so
// callers preserve last-good state and never misclassify an interface route as
// a local pop.
func ConvertNetlinkMPLSRoute(
	r netlink.Route,
	vrfByTableID map[uint32]string,
	lookupLink func(int) (MPLSLinkInfo, error),
) (MPLSLabelRoute, bool, error) {
	return convertNetlinkMPLSRoute19810(r, vrfByTableID, lookupLink)
}

func convertNetlinkMPLSRoute19810(
	r netlink.Route,
	vrfByTableID map[uint32]string,
	lookupLink func(int) (MPLSLinkInfo, error),
) (MPLSLabelRoute, bool, error) {
	if r.MPLSDst == nil {
		return MPLSLabelRoute{}, false, nil
	}
	// Reject non-unicast route types (RTN_BLACKHOLE/UNREACHABLE/PROHIBIT/etc.)
	// fail-closed so blackhole labels never fall through to "pop" into inet.0 (#19810).
	if r.Type != 0 && r.Type != unix.RTN_UNICAST {
		return MPLSLabelRoute{}, false, nil
	}
	inLabel := uint32(*r.MPLSDst)
	if inLabel < config.MinMPLSLocalLabel || inLabel > config.MaxMPLSLabel {
		return MPLSLabelRoute{}, false, nil
	}
	entry := MPLSLabelRoute{
		InLabel: inLabel,
		Source:  kernelMPLSRouteSource19810(r.Protocol),
	}
	if len(r.MultiPath) > 0 {
		ok, err := populateMPLSMultiPath19810(&entry, r.MultiPath, lookupLink)
		if err != nil || !ok {
			return MPLSLabelRoute{}, false, err
		}
		return entry, true, nil
	}

	outLabels, isImplicitNull, validDst := extractMPLSNewDstLabels19810(r.NewDst)
	if !validDst {
		return MPLSLabelRoute{}, false, nil
	}
	var linkInfo MPLSLinkInfo
	if r.LinkIndex > 0 {
		if lookupLink == nil {
			return MPLSLabelRoute{}, false, fmt.Errorf("mpls route label %d: missing link lookup for index %d", inLabel, r.LinkIndex)
		}
		var err error
		linkInfo, err = lookupLink(r.LinkIndex)
		if err != nil {
			return MPLSLabelRoute{}, false, err
		}
	}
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
			return MPLSLabelRoute{}, false, nil
		}
	case r.LinkIndex > 0:
		// A route carrying a positive output ifindex whose link metadata resolved
		// to an empty non-VRF descriptor must never fall through to local "pop" (#19882).
		return MPLSLabelRoute{}, false, fmt.Errorf("mpls route label %d: unresolved positive link index %d", inLabel, r.LinkIndex)
	default:
		entry.Action = "pop"
	}
	return entry, true, nil
}

func populateMPLSMultiPath19810(
	entry *MPLSLabelRoute,
	mps []*netlink.NexthopInfo,
	lookupLink func(int) (MPLSLinkInfo, error),
) (bool, error) {
	anySwap := false
	anyEgressIface := false
	for _, mp := range mps {
		if mp == nil {
			continue
		}
		if mp.Flags&(unix.RTNH_F_DEAD|unix.RTNH_F_LINKDOWN) != 0 {
			continue
		}
		labels, isImpNull, validDst := extractMPLSNewDstLabels19810(mp.NewDst)
		if !validDst {
			continue
		}
		nhStr := extractMPLSNextHopAddr19810(mp.Gw, mp.Via)
		var linkInfo MPLSLinkInfo
		if mp.LinkIndex > 0 {
			if lookupLink == nil {
				return false, fmt.Errorf("mpls multipath label %d: missing link lookup for index %d", entry.InLabel, mp.LinkIndex)
			}
			var err error
			linkInfo, err = lookupLink(mp.LinkIndex)
			if err != nil {
				return false, err
			}
		}
		if linkInfo.IsVRF {
			continue
		}
		if nhStr == "" && linkInfo.Name == "" {
			continue
		}
		entry.NextHops = append(entry.NextHops, nhStr)
		entry.EgressInterfaces = append(entry.EgressInterfaces, linkInfo.Name)
		if linkInfo.Name != "" {
			anyEgressIface = true
		}
		entry.NextHopWeights = append(entry.NextHopWeights, clampMPLSWeight19810(mp.Hops))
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
	if len(entry.NextHops) == 0 {
		return false, nil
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
	return true, nil
}

// extractMPLSNewDstLabels19810 decodes RTA_NEWDST for an AF_MPLS route.
// Returns (labels, isImplicitNull, valid). Any illegal wire label (1, 4..15,
// >MaxMPLSLabel, or implicit-null 3 inside a multi-label stack) returns valid=false
// so the caller rejects the malformed route fail-closed instead of downgrading to PHP.
func extractMPLSNewDstLabels19810(dst netlink.Destination) ([]uint32, bool, bool) {
	if dst == nil {
		return nil, false, true
	}
	mplsDst, ok := dst.(*netlink.MPLSDestination)
	if !ok || mplsDst == nil || len(mplsDst.Labels) == 0 {
		return nil, false, false
	}
	if len(mplsDst.Labels) == 1 && mplsDst.Labels[0] == 3 {
		return nil, true, true
	}
	if len(mplsDst.Labels) > mplsMaxStackDepth19810 {
		return nil, false, false
	}
	out := make([]uint32, 0, len(mplsDst.Labels))
	for _, l := range mplsDst.Labels {
		if l == 0 || l == 2 || (l >= config.MinMPLSLocalLabel && l <= config.MaxMPLSLabel) {
			out = append(out, uint32(l))
			continue
		}
		return nil, false, false
	}
	return out, false, true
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
	case rtprotFRRISIS19810:
		return "isis"
	case rtprotFRROSPF19810:
		return "ospf"
	case rtprotFRRSRTE19810:
		return "sr-mpls"
	case unix.RTPROT_ZEBRA, rtprotFRRZebraAlt:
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
// coalesced trigger events until ctx is cancelled. Uses a wake pipe + unix.Poll
// so ctx cancellation unblocks immediately with zero fd-reuse races or goroutine leaks.
func (s NetlinkMPLSRouteSubscriber) Subscribe(ctx context.Context) (<-chan MPLSRouteEvent, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	sock, err := nl.Subscribe(unix.NETLINK_ROUTE, nlGroupMPLSRoute)
	if err != nil {
		return nil, err
	}
	// Set a non-blocking/short receive timeout as a belt-and-suspenders guard on top of poll.
	if err := sock.SetReceiveTimeout(&unix.Timeval{Usec: 50_000}); err != nil {
		sock.Close()
		return nil, err
	}
	var pipeFDs [2]int
	if err := unix.Pipe2(pipeFDs[:], unix.O_CLOEXEC|unix.O_NONBLOCK); err != nil {
		sock.Close()
		return nil, err
	}
	wakeRd, wakeWr := pipeFDs[0], pipeFDs[1]
	var closeWakeWrOnce sync.Once
	closeWakeWr := func() {
		closeWakeWrOnce.Do(func() {
			_ = unix.Close(wakeWr)
		})
	}
	stopAfter := context.AfterFunc(ctx, closeWakeWr)

	backoff := s.ErrorBackoff
	if backoff <= 0 {
		backoff = defaultMPLSErrorBackoff
	}
	ch := make(chan MPLSRouteEvent, 1)
	go func() {
		defer close(ch)
		defer func() {
			stopAfter()
			closeWakeWr()
			_ = unix.Close(wakeRd)
			sock.Close()
		}()
		sockFD := int32(sock.GetFd())
		pollFDs := []unix.PollFd{
			{Fd: sockFD, Events: unix.POLLIN},
			{Fd: int32(wakeRd), Events: unix.POLLIN},
		}
		for {
			if ctx.Err() != nil {
				return
			}
			pollFDs[0].Revents = 0
			pollFDs[1].Revents = 0
			n, perr := unix.Poll(pollFDs, -1)
			if perr != nil {
				if errors.Is(perr, unix.EINTR) {
					continue
				}
				slog.Debug("mpls netlink poll error; ending subscription", "err", perr)
				return
			}
			if ctx.Err() != nil || pollFDs[1].Revents != 0 {
				return
			}
			if n <= 0 {
				continue
			}
			if pollFDs[0].Revents&(unix.POLLERR|unix.POLLHUP|unix.POLLNVAL) != 0 &&
				pollFDs[0].Revents&unix.POLLIN == 0 {
				// Socket error/ENOBUFS: attempt one Receive to classify ENOBUFS vs fatal error.
				_, _, rerr := sock.Receive()
				if errors.Is(rerr, unix.ENOBUFS) {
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
				if rerr != nil && !errors.Is(rerr, unix.EAGAIN) && !errors.Is(rerr, unix.EWOULDBLOCK) && !errors.Is(rerr, unix.EINTR) {
					slog.Debug("mpls netlink fatal socket error; falling back to periodic resync", "err", rerr)
					return
				}
				continue
			}
			msgs, _, rerr := sock.Receive()
			if rerr != nil {
				if errors.Is(rerr, unix.EAGAIN) || errors.Is(rerr, unix.EWOULDBLOCK) || errors.Is(rerr, unix.EINTR) {
					continue
				}
				if ctx.Err() != nil {
					return
				}
				if errors.Is(rerr, unix.ENOBUFS) {
					slog.Debug("mpls netlink receive ENOBUFS; scheduling overflow resync")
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
				slog.Debug("mpls netlink fatal receive error; falling back to periodic resync", "err", rerr)
				return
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
	retryInitial   time.Duration
	onUpdate       func([]MPLSLabelRoute) error
	nudgeCh        chan struct{}

	lifecycleMu  sync.Mutex // serializes Apply/Stop (outer to mu)
	mu           sync.RWMutex
	stopped      bool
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
		retryInitial:   defaultMPLSRetryInitial,
		onUpdate:       onUpdate,
		nudgeCh:        make(chan struct{}, 1),
		vrfByTableID:   make(map[uint32]string),
	}
}

// Running reports whether the AF_MPLS watcher loop is active.
func (w *MPLSWatcher) Running() bool {
	return w != nil && w.running.Load()
}

// Cancel non-blockingly latches shutdown and cancels any active watcher loop
// (Tier 0 shutdown, #19108/#19810).
func (w *MPLSWatcher) Cancel() {
	if w == nil {
		return
	}
	w.mu.Lock()
	w.stopped = true
	cancel := w.cancel
	w.mu.Unlock()
	if cancel != nil {
		cancel()
	}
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
	w.lifecycleMu.Lock()
	defer w.lifecycleMu.Unlock()

	w.mu.Lock()
	if w.stopped {
		w.mu.Unlock()
		return
	}
	hasMPLS := cfgHasMPLS19810(cfg)
	vrfMap := buildMPLSVRFTableMap19810(cfg)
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

// Stop cancels any active AF_MPLS route watcher loop and waits for clean exit
// (including draining the subscriber channel so zero goroutines/FDs leak).
func (w *MPLSWatcher) Stop() {
	if w == nil {
		return
	}
	w.lifecycleMu.Lock()
	defer w.lifecycleMu.Unlock()

	w.mu.Lock()
	w.stopped = true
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
	var eventCh <-chan MPLSRouteEvent
	if w.subscriber != nil {
		ch, err := w.subscriber.Subscribe(ctx)
		if err != nil {
			slog.Debug("mpls netlink subscribe unavailable; using periodic resync fallback", "err", err)
		} else {
			eventCh = ch
		}
	}
	defer func() {
		// Wait for subscriber goroutine to close eventCh (bounded to avoid blocking
		// on misbehaving test stubs) so Stop() guarantees zero leaked netlink FDs.
		if eventCh != nil {
			drainTimer := time.NewTimer(500 * time.Millisecond)
			defer drainTimer.Stop()
		drain:
			for {
				select {
				case _, ok := <-eventCh:
					if !ok {
						break drain
					}
				case <-drainTimer.C:
					break drain
				}
			}
		}
		w.running.Store(false)
		w.wg.Done()
	}()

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

	retryBackoff := w.retryInitial
	if retryBackoff <= 0 {
		retryBackoff = defaultMPLSRetryInitial
	}
	var retryTimer *time.Timer
	var retryCh <-chan time.Time
	stopRetry := func() {
		if retryTimer != nil {
			if !retryTimer.Stop() {
				select {
				case <-retryTimer.C:
				default:
				}
			}
			retryTimer = nil
			retryCh = nil
		}
		retryBackoff = w.retryInitial
		if retryBackoff <= 0 {
			retryBackoff = defaultMPLSRetryInitial
		}
	}
	armRetry := func() {
		if retryTimer != nil {
			return
		}
		d := retryBackoff
		retryTimer = time.NewTimer(d)
		retryCh = retryTimer.C
		next := retryBackoff * 2
		if next > defaultMPLSRetryMax {
			next = defaultMPLSRetryMax
		}
		retryBackoff = next
	}
	defer stopRetry()

	runSync := func(label string) {
		if err := w.SyncOnce(ctx); err != nil && ctx.Err() == nil {
			slog.Debug(label, "err", err)
			armRetry()
			return
		}
		stopRetry()
	}

	// Initial dump runs AFTER subscription is open so no add/delete falls in the gap.
	runSync("mpls watcher initial sync failed (will retry)")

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
			runSync("mpls watcher debounced sync failed (will retry)")
		case <-retryCh:
			retryTimer = nil
			retryCh = nil
			runSync("mpls watcher retry sync failed (will retry)")
		case <-w.nudgeCh:
			stopDebounce()
			runSync("mpls watcher nudged sync failed (will retry)")
		case <-resyncTicker.C:
			runSync("mpls watcher periodic resync failed")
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
