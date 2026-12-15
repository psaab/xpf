package daemon

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/psaab/xpf/pkg/config"
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
	"github.com/psaab/xpf/pkg/pcp"
	"github.com/psaab/xpf/pkg/routing"
)

type pcpDataplaneClient interface {
	PCPPin(req dpuserspace.PCPPinControlRequest) (*dpuserspace.PCPPinControlResponse, error)
	PCPUnpin(req dpuserspace.PCPUnpinControlRequest) (bool, error)
}

type pcpGenerationClient interface {
	HelperGeneration() uint64
}

type pcpGenerationNotifier interface {
	SetOnHelperGenerationChanged(fn func(uint64))
}

type pcpInsideMeta struct {
	configName      string
	devName         string
	zone            string
	routingInstance string
	vrfTableID      uint32
	isVRF           bool
	vrfZones        map[string]bool
}

const (
	maxPendingPCPUnpins    = 4096
	pcpUnpinRetryBaseDelay = 200 * time.Millisecond
	pcpUnpinRetryMaxDelay  = 5 * time.Second
)

type pcpPendingUnpin struct {
	meta      pcpPinMeta
	enqueued  time.Time
	nextRetry time.Time
	attempts  int
}

type daemonPCPBackend struct {
	mu            sync.RWMutex
	cfg           *config.Config
	dpClientFn    func() pcpDataplaneClient
	nowFn         func() time.Time
	localAddrs    map[netip.Addr]bool
	insideIfs     map[uint16]pcpInsideMeta
	pinMetaByID   map[uint32]pcpPinMeta
	pendingUnpins map[uint32]pcpPendingUnpin
	nextTokenID   uint32
	resetEpoch    uint64

	retryMu     sync.Mutex
	retryCancel context.CancelFunc
	retryDone   chan struct{}
	unpinWakeCh chan struct{}

	genMu            sync.Mutex
	trackedHelperGen atomic.Uint64
}

type pcpPinMeta struct {
	pool        string
	proto       uint8
	inAddr      netip.Addr
	inPort      uint16
	vrf         uint32
	remote      netip.AddrPort
	nonce       pcp.Nonce
	incarnation uint64
}

func newDaemonPCPBackend(dpClientFn func() pcpDataplaneClient) *daemonPCPBackend {
	return &daemonPCPBackend{
		dpClientFn:    dpClientFn,
		nowFn:         time.Now,
		localAddrs:    make(map[netip.Addr]bool),
		insideIfs:     make(map[uint16]pcpInsideMeta),
		pinMetaByID:   make(map[uint32]pcpPinMeta),
		pendingUnpins: make(map[uint32]pcpPendingUnpin),
		nextTokenID:   1,
		unpinWakeCh:   make(chan struct{}, 1),
	}
}

func (b *daemonPCPBackend) now() time.Time {
	if b.nowFn != nil {
		return b.nowFn()
	}
	return time.Now()
}

func (b *daemonPCPBackend) wakeUnpinRetry() {
	if b == nil || b.unpinWakeCh == nil {
		return
	}
	select {
	case b.unpinWakeCh <- struct{}{}:
	default:
	}
}

func pcpUnpinBackoff(attempts int) time.Duration {
	if attempts <= 0 {
		return pcpUnpinRetryBaseDelay
	}
	d := pcpUnpinRetryBaseDelay
	for i := 0; i < attempts && d < pcpUnpinRetryMaxDelay; i++ {
		d *= 2
		if d > pcpUnpinRetryMaxDelay {
			return pcpUnpinRetryMaxDelay
		}
	}
	return d
}

func (b *daemonPCPBackend) startUnpinRetryLoop(ctx context.Context) {
	b.retryMu.Lock()
	if b.retryCancel != nil {
		b.retryMu.Unlock()
		return
	}
	runCtx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	b.retryCancel = cancel
	b.retryDone = done
	b.retryMu.Unlock()

	go func() {
		defer close(done)
		ticker := time.NewTicker(pcpUnpinRetryBaseDelay)
		defer ticker.Stop()
		for {
			select {
			case <-runCtx.Done():
				return
			case <-b.unpinWakeCh:
				b.flushPendingUnpins(b.now())
			case <-ticker.C:
				b.flushPendingUnpins(b.now())
			}
		}
	}()
}

func (b *daemonPCPBackend) stopUnpinRetryLoop() {
	b.retryMu.Lock()
	cancel := b.retryCancel
	done := b.retryDone
	b.retryCancel = nil
	b.retryDone = nil
	b.retryMu.Unlock()
	if cancel != nil {
		cancel()
	}
	if done != nil {
		<-done
	}
}

func (b *daemonPCPBackend) enqueuePendingUnpinLocked(tok uint32, meta pcpPinMeta, now time.Time) {
	if existing, ok := b.pendingUnpins[tok]; ok {
		existing.meta = meta
		existing.attempts++
		existing.nextRetry = now.Add(pcpUnpinBackoff(existing.attempts))
		b.pendingUnpins[tok] = existing
		return
	}
	if len(b.pendingUnpins) >= maxPendingPCPUnpins {
		// Evict the oldest queued retry to enforce strict memory bounds.
		var oldestTok uint32
		var oldestTime time.Time
		first := true
		for id, entry := range b.pendingUnpins {
			if first || entry.enqueued.Before(oldestTime) {
				oldestTok = id
				oldestTime = entry.enqueued
				first = false
			}
		}
		if !first {
			delete(b.pendingUnpins, oldestTok)
			delete(b.pinMetaByID, oldestTok)
			slog.Warn("pcp: pending unpin retry queue full; evicted oldest entry", "token", oldestTok)
		}
	}
	b.pendingUnpins[tok] = pcpPendingUnpin{
		meta:      meta,
		enqueued:  now,
		nextRetry: now.Add(pcpUnpinBackoff(0)),
		attempts:  1,
	}
}

func (b *daemonPCPBackend) cancelPendingUnpinsForKeyLocked(
	pool string,
	proto uint8,
	inAddr netip.Addr,
	inPort uint16,
	vrf uint32,
	remote netip.AddrPort,
) {
	inAddr = inAddr.Unmap()
	for tok, entry := range b.pendingUnpins {
		m := entry.meta
		if m.proto == proto && m.inAddr == inAddr && m.inPort == inPort &&
			m.vrf == vrf && m.remote == remote && (pool == "" || m.pool == "" || m.pool == pool) {
			delete(b.pendingUnpins, tok)
			delete(b.pinMetaByID, tok)
		}
	}
}

func buildPCPUnpinReq(meta pcpPinMeta) dpuserspace.PCPUnpinControlRequest {
	nonce := dpuserspace.WireFixed12Bytes(meta.nonce)
	var remoteIP string
	var remotePort uint16
	if meta.remote.IsValid() {
		remoteIP = meta.remote.Addr().Unmap().String()
		remotePort = meta.remote.Port()
	}
	var expectedInc *uint64
	if meta.incarnation != 0 {
		inc := meta.incarnation
		expectedInc = &inc
	}
	return dpuserspace.PCPUnpinControlRequest{
		PoolName:            meta.pool,
		Protocol:            meta.proto,
		InternalIP:          meta.inAddr.String(),
		InternalPort:        meta.inPort,
		RoutingScope:        meta.vrf,
		RemoteIP:            remoteIP,
		RemotePort:          remotePort,
		Nonce:               &nonce,
		ExpectedIncarnation: expectedInc,
	}
}

// flushPendingUnpins retries all due failed unpins idempotently without holding
// b.mu across dataplane RPCs (#19735). Returns the number of entries retired.
func (b *daemonPCPBackend) flushPendingUnpins(now time.Time) int {
	type item struct {
		tok  uint32
		meta pcpPinMeta
	}
	b.mu.RLock()
	if len(b.pendingUnpins) == 0 {
		b.mu.RUnlock()
		return 0
	}
	epoch := b.resetEpoch
	gen := b.trackedHelperGen.Load()
	due := make([]item, 0, len(b.pendingUnpins))
	for tok, entry := range b.pendingUnpins {
		if !entry.nextRetry.After(now) {
			due = append(due, item{tok: tok, meta: entry.meta})
		}
	}
	b.mu.RUnlock()
	if len(due) == 0 {
		return 0
	}
	dp := b.dpClientFn()
	if dp == nil {
		b.mu.Lock()
		if b.resetEpoch == epoch && b.trackedHelperGen.Load() == gen {
			for _, it := range due {
				if entry, ok := b.pendingUnpins[it.tok]; ok {
					entry.attempts++
					entry.nextRetry = now.Add(pcpUnpinBackoff(entry.attempts))
					b.pendingUnpins[it.tok] = entry
				}
			}
		}
		b.mu.Unlock()
		return 0
	}
	retired := 0
	for _, it := range due {
		// Both true (unpinned) and false (already absent/expired/replaced) with
		// err == nil are terminal reconciliations.
		_, err := dp.PCPUnpin(buildPCPUnpinReq(it.meta))
		b.mu.Lock()
		if b.resetEpoch != epoch || b.trackedHelperGen.Load() != gen {
			b.mu.Unlock()
			return retired
		}
		if err == nil {
			delete(b.pendingUnpins, it.tok)
			delete(b.pinMetaByID, it.tok)
			retired++
		} else if entry, ok := b.pendingUnpins[it.tok]; ok {
			entry.attempts++
			entry.nextRetry = now.Add(pcpUnpinBackoff(entry.attempts))
			b.pendingUnpins[it.tok] = entry
		}
		b.mu.Unlock()
	}
	return retired
}

func (b *daemonPCPBackend) pendingUnpinCount() int {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return len(b.pendingUnpins)
}

func (b *daemonPCPBackend) updateConfig(cfg *config.Config, insideIfs map[uint16]pcpInsideMeta) {
	locals := make(map[netip.Addr]bool)
	if cfg != nil {
		for _, iface := range cfg.Interfaces.Interfaces {
			if iface == nil {
				continue
			}
			for _, unit := range iface.Units {
				if unit == nil {
					continue
				}
				for _, raw := range unit.Addresses {
					if pfx, err := netip.ParsePrefix(raw); err == nil {
						locals[pfx.Addr().Unmap()] = true
					} else if addr, err := netip.ParseAddr(raw); err == nil {
						locals[addr.Unmap()] = true
					}
				}
			}
		}
	}
	copiedInside := make(map[uint16]pcpInsideMeta, len(insideIfs))
	for k, v := range insideIfs {
		copiedInside[k] = v
	}
	b.mu.Lock()
	b.cfg = cfg
	b.localAddrs = locals
	b.insideIfs = copiedInside
	b.mu.Unlock()
}

func (b *daemonPCPBackend) resetPins() {
	b.mu.Lock()
	b.resetEpoch++
	clear(b.pinMetaByID)
	clear(b.pendingUnpins)
	b.mu.Unlock()
}

// reconcileHelperGeneration fences PCP leases, backend pin metadata, and the
// RFC 6887 §8.5 epoch to the userspace helper process generation (#19737).
// When the helper restarts or dies (losing its in-memory allocator pins),
// Go leases and stale tokens are reset atomically so idle MAPs are never
// advertised after dataplane store loss.
func (b *daemonPCPBackend) reconcileHelperGeneration(srv *pcp.Server, now time.Time) {
	if b == nil || srv == nil {
		return
	}
	dp := b.dpClientFn()
	genClient, ok := dp.(pcpGenerationClient)
	if !ok {
		return
	}
	if b.trackedHelperGen.Load() == genClient.HelperGeneration() {
		return
	}
	b.genMu.Lock()
	defer b.genMu.Unlock()
	curGen := genClient.HelperGeneration()
	tracked := b.trackedHelperGen.Load()
	if tracked == curGen {
		return
	}
	if tracked == 0 {
		b.trackedHelperGen.Store(curGen)
		return
	}
	slog.Warn("pcp: userspace helper generation changed; resetting leases and epoch",
		"old_gen", tracked, "new_gen", curGen)
	srv.Reset(now, func() {
		b.resetPins()
		b.trackedHelperGen.Store(curGen)
	})
}

func (b *daemonPCPBackend) IsInside(ifID uint16) bool {
	if ifID == 0 {
		return false
	}
	b.mu.RLock()
	_, ok := b.insideIfs[ifID]
	b.mu.RUnlock()
	return ok
}

func (b *daemonPCPBackend) IsLocal(addr netip.Addr) bool {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return b.localAddrs[addr.Unmap()]
}

func (b *daemonPCPBackend) Subscriber(addr netip.Addr, ifID uint16) (pcp.Subscriber, bool) {
	addr = addr.Unmap()
	if !addr.IsValid() || ifID == 0 {
		return pcp.Subscriber{}, false
	}
	b.mu.RLock()
	cfg := b.cfg
	meta, inside := b.insideIfs[ifID]
	b.mu.RUnlock()
	if cfg == nil || !inside {
		return pcp.Subscriber{}, false
	}

	for _, rs := range cfg.Security.NAT.Source {
		if rs == nil {
			continue
		}
		if !sourceRuleSetMatchesInside(cfg, rs, meta) {
			continue
		}
		for _, rule := range rs.Rules {
			if rule == nil {
				continue
			}
			// Mirror userspace snapshot exclusion (#9877): unknown match leaves fail closed.
			if config.SourceNATRuleExcludedReason(rule) != "" {
				continue
			}
			// Mirror userspace snapshot #9874: a lenient-dropped empty match fails closed.
			if rule.LenientMatchDropped {
				return pcp.Subscriber{}, false
			}
			matched, poisoned := sourceRuleMatchesAddr(cfg, meta.zone, rule, addr)
			if poisoned {
				// Poisoned source address-name closure fails closed like nat_source.go.
				if rule.Then.Off {
					return pcp.Subscriber{}, false
				}
				continue
			}
			if !matched {
				continue
			}
			// Respect earlier `source-nat off` exemptions — never fall through to later rules.
			if rule.Then.Off {
				return pcp.Subscriber{}, false
			}
			if rule.Then.Interface || rule.Then.PoolName == "" {
				return pcp.Subscriber{}, false
			}
			pool := cfg.Security.NAT.SourcePools[rule.Then.PoolName]
			if pool == nil || pool.PortNoTranslation || pool.Deterministic != nil {
				return pcp.Subscriber{}, false
			}
			return pcp.Subscriber{
				Rule: rs.Name + "/" + rule.Name,
				Pool: rule.Then.PoolName,
				VRF:  meta.vrfTableID,
			}, true
		}
	}
	return pcp.Subscriber{}, false
}

func sourceRuleSetMatchesInside(cfg *config.Config, rs *config.NATRuleSet, meta pcpInsideMeta) bool {
	if rs.FromZone != "" {
		if meta.isVRF {
			if !meta.vrfZones[rs.FromZone] {
				return false
			}
		} else if meta.zone != rs.FromZone {
			return false
		}
	}
	if rs.FromInterface != "" {
		if meta.isVRF {
			return false
		}
		wantDev := pcpResolveInterfaceDevice(cfg, rs.FromInterface)
		if meta.configName != rs.FromInterface && meta.devName != wantDev {
			return false
		}
	}
	if rs.FromRoutingInstance != "" {
		if meta.routingInstance != rs.FromRoutingInstance {
			return false
		}
	}
	if rs.FromRoutingInstanceDefault {
		if meta.routingInstance != "" {
			return false
		}
	}
	return true
}

// sourceRuleMatchesAddr evaluates a source-NAT rule's source-address CIDRs and
// source-address-name entries against addr. Returns (matched, poisoned).
func sourceRuleMatchesAddr(cfg *config.Config, zone string, rule *config.NATRule, addr netip.Addr) (bool, bool) {
	cidrs := rule.Match.SourceAddressList()
	names := rule.Match.SourceAddressNameList()
	if len(cidrs) == 0 && len(names) == 0 {
		return true, false
	}
	for _, raw := range cidrs {
		if pcpAddrMatchesRaw(addr, raw) {
			return true, false
		}
	}
	if len(names) == 0 {
		return false, false
	}
	for _, name := range names {
		if name == "" {
			continue
		}
		resolved, ok := resolvePCPAddressBookName(cfg, zone, name)
		if !ok {
			return false, true
		}
		for _, raw := range resolved {
			if pcpAddrMatchesRaw(addr, raw) {
				return true, false
			}
		}
	}
	return false, false
}

func pcpAddrMatchesRaw(addr netip.Addr, raw string) bool {
	switch raw {
	case "any":
		return true
	case "any-ipv4", "0.0.0.0/0":
		return addr.Is4()
	case "any-ipv6", "::/0":
		return addr.Is6()
	}
	if pfx, err := netip.ParsePrefix(raw); err == nil {
		return pfx.Contains(addr)
	}
	if ip, err := netip.ParseAddr(raw); err == nil {
		return ip.Unmap() == addr
	}
	return false
}

func resolvePCPAddressBookName(cfg *config.Config, zone, name string) ([]string, bool) {
	switch name {
	case "any":
		return []string{"0.0.0.0/0", "::/0"}, true
	case "any-ipv4":
		return []string{"0.0.0.0/0"}, true
	case "any-ipv6":
		return []string{"::/0"}, true
	}
	if cfg == nil {
		return nil, false
	}
	// Check zone-local address book first, then global address book.
	var books []*config.AddressBook
	if zone != "" && cfg.Security.Zones != nil {
		if z := cfg.Security.Zones[zone]; z != nil && z.AddressBook != nil {
			books = append(books, z.AddressBook)
		}
	}
	if cfg.Security.AddressBook != nil {
		books = append(books, cfg.Security.AddressBook)
	}
	for _, ab := range books {
		if _, collision := ab.CollidingNames[name]; collision {
			return nil, false
		}
		visited := make(map[string]bool)
		out, ok := expandPCPAddressBook(ab, name, visited, 0)
		if ok {
			return out, true
		}
	}
	return nil, false
}

func expandPCPAddressBook(ab *config.AddressBook, name string, visited map[string]bool, depth int) ([]string, bool) {
	if ab == nil || depth > 16 || visited[name] {
		return nil, false
	}
	if _, collision := ab.CollidingNames[name]; collision {
		return nil, false
	}
	visited[name] = true
	defer delete(visited, name)

	if entry, ok := ab.Addresses[name]; ok && entry != nil {
		if entry.Value != "" {
			return []string{entry.Value}, true
		}
		return nil, false
	}
	if set, ok := ab.AddressSets[name]; ok && set != nil {
		var out []string
		for _, member := range set.Addresses {
			sub, ok := expandPCPAddressBook(ab, member, visited, depth+1)
			if !ok {
				return nil, false
			}
			out = append(out, sub...)
		}
		for _, subSet := range set.AddressSets {
			sub, ok := expandPCPAddressBook(ab, subSet, visited, depth+1)
			if !ok {
				return nil, false
			}
			out = append(out, sub...)
		}
		if len(out) == 0 {
			return nil, false
		}
		return out, true
	}
	return nil, false
}

func pcpFiltersToWire(filters []pcp.Filter, remote netip.AddrPort, opcode uint8) []dpuserspace.PCPFilterWire {
	if opcode == pcp.OpPeer && remote.IsValid() {
		ip := remote.Addr().Unmap()
		bits := uint8(32)
		if ip.Is6() {
			bits = 128
		}
		return []dpuserspace.PCPFilterWire{{
			RemoteIP:   ip.String(),
			PrefixLen:  bits,
			RemotePort: remote.Port(),
		}}
	}
	if len(filters) == 0 {
		return nil
	}
	out := make([]dpuserspace.PCPFilterWire, 0, len(filters))
	for _, f := range filters {
		if f.IsClearAll() || !f.RemoteIP.IsValid() {
			continue
		}
		out = append(out, dpuserspace.PCPFilterWire{
			RemoteIP:   f.RemoteIP.Unmap().String(),
			PrefixLen:  f.NativePrefixLen(),
			RemotePort: f.RemotePort,
		})
	}
	return out
}

func mapWireStatus(status string) pcp.PinStatus {
	switch status {
	case "ok":
		return pcp.PinOK
	case "cannot_provide_external":
		return pcp.PinCannotProvideExternal
	case "quota":
		return pcp.PinQuota
	case "busy":
		return pcp.PinBusy
	default:
		return pcp.PinNoResources
	}
}

func (b *daemonPCPBackend) Pin(req pcp.PinReq) (pcp.PinGrant, pcp.PinStatus) {
	dp := b.dpClientFn()
	if dp == nil {
		return pcp.PinGrant{}, pcp.PinUnavailable
	}
	if genClient, ok := dp.(pcpGenerationClient); ok {
		if gen := genClient.HelperGeneration(); gen != 0 {
			b.trackedHelperGen.CompareAndSwap(0, gen)
		}
	}
	sugIP := ""
	if req.SuggestedIP.IsValid() && !req.SuggestedIP.IsUnspecified() {
		sugIP = req.SuggestedIP.Unmap().String()
	} else if req.ExtAddr.IsValid() && !req.ExtAddr.IsUnspecified() {
		sugIP = req.ExtAddr.Unmap().String()
	}
	var remoteIP string
	var remotePort uint16
	var metaRemote netip.AddrPort
	if req.Opcode == pcp.OpPeer && req.Remote.IsValid() {
		metaRemote = netip.AddrPortFrom(req.Remote.Addr().Unmap(), req.Remote.Port())
		remoteIP = metaRemote.Addr().String()
		remotePort = metaRemote.Port()
	}
	resp, err := dp.PCPPin(dpuserspace.PCPPinControlRequest{
		PoolName:      req.Pool,
		RuleName:      req.Rule,
		Protocol:      req.Proto,
		InternalIP:    req.InAddr.Unmap().String(),
		InternalPort:  req.InPort,
		RoutingScope:  req.VRF,
		RemoteIP:      remoteIP,
		RemotePort:    remotePort,
		SuggestedIP:   sugIP,
		SuggestedPort: req.PreferPort,
		PreferFailure: req.PreferFailure,
		LifetimeSec:   req.LifetimeSec,
		Nonce:         dpuserspace.WireFixed12Bytes(req.Nonce),
		Opcode:        req.Opcode,
		Filters:       pcpFiltersToWire(req.Filters, req.Remote, req.Opcode),
	})
	if err != nil {
		return pcp.PinGrant{}, pcp.PinUnavailable
	}
	if st := mapWireStatus(resp.Status); st != pcp.PinOK {
		return pcp.PinGrant{}, st
	}
	extAddr, err := netip.ParseAddr(resp.ExternalIP)
	if err != nil {
		return pcp.PinGrant{}, pcp.PinNoResources
	}
	b.mu.Lock()
	b.cancelPendingUnpinsForKeyLocked(resp.PoolName, req.Proto, req.InAddr, req.InPort, req.VRF, metaRemote)
	tok := b.nextTokenID
	b.nextTokenID++
	b.pinMetaByID[tok] = pcpPinMeta{
		pool:        resp.PoolName,
		proto:       req.Proto,
		inAddr:      req.InAddr.Unmap(),
		inPort:      req.InPort,
		vrf:         req.VRF,
		remote:      metaRemote,
		nonce:       req.Nonce,
		incarnation: resp.Incarnation,
	}
	b.mu.Unlock()
	b.wakeUnpinRetry()
	return pcp.PinGrant{
		ExtAddr: extAddr.Unmap(),
		ExtPort: resp.ExternalPort,
		Pool:    resp.PoolName,
		Created: resp.Created,
		Token:   [2]uint32{tok, uint32(resp.Incarnation)},
	}, pcp.PinOK
}

func (b *daemonPCPBackend) Renew(req pcp.PinRenewReq) pcp.PinStatus {
	dp := b.dpClientFn()
	if dp == nil {
		return pcp.PinUnavailable
	}
	wantExt := req.Grant.ExtAddr.Unmap()
	wantPort := req.Grant.ExtPort
	var remoteIP string
	var remotePort uint16
	var metaRemote netip.AddrPort
	if req.Opcode == pcp.OpPeer && req.Remote.IsValid() {
		metaRemote = netip.AddrPortFrom(req.Remote.Addr().Unmap(), req.Remote.Port())
		remoteIP = metaRemote.Addr().String()
		remotePort = metaRemote.Port()
	}
	resp, err := dp.PCPPin(dpuserspace.PCPPinControlRequest{
		PoolName:      req.Pool,
		RuleName:      req.Rule,
		Protocol:      req.Proto,
		InternalIP:    req.InAddr.Unmap().String(),
		InternalPort:  req.InPort,
		RoutingScope:  req.VRF,
		RemoteIP:      remoteIP,
		RemotePort:    remotePort,
		SuggestedIP:   wantExt.String(),
		SuggestedPort: wantPort,
		PreferFailure: true,
		LifetimeSec:   req.LifetimeSec,
		Nonce:         dpuserspace.WireFixed12Bytes(req.Nonce),
		Opcode:        req.Opcode,
		Filters:       pcpFiltersToWire(req.Filters, req.Remote, req.Opcode),
	})
	if err != nil {
		return pcp.PinUnavailable
	}
	if st := mapWireStatus(resp.Status); st != pcp.PinOK {
		return st
	}
	gotExt, err := netip.ParseAddr(resp.ExternalIP)
	if err != nil || gotExt.Unmap() != wantExt || resp.ExternalPort != wantPort {
		// Never allow a Renew to silently drift external tuple identity.
		return pcp.PinCannotProvideExternal
	}
	b.mu.Lock()
	b.cancelPendingUnpinsForKeyLocked(resp.PoolName, req.Proto, req.InAddr, req.InPort, req.VRF, metaRemote)
	if meta, ok := b.pinMetaByID[req.Grant.Token[0]]; ok {
		meta.nonce = req.Nonce
		meta.remote = metaRemote
		if resp.Incarnation != 0 {
			meta.incarnation = resp.Incarnation
		}
		b.pinMetaByID[req.Grant.Token[0]] = meta
	}
	b.mu.Unlock()
	b.wakeUnpinRetry()
	return pcp.PinOK
}

func (b *daemonPCPBackend) Unpin(grant pcp.PinGrant) {
	tok := grant.Token[0]
	b.mu.RLock()
	epoch := b.resetEpoch
	gen := b.trackedHelperGen.Load()
	meta, ok := b.pinMetaByID[tok]
	if !ok {
		if pending, pok := b.pendingUnpins[tok]; pok {
			meta = pending.meta
			ok = true
		}
	}
	b.mu.RUnlock()
	if !ok {
		return
	}
	now := b.now()
	dp := b.dpClientFn()
	if dp == nil {
		b.mu.Lock()
		if b.resetEpoch == epoch && b.trackedHelperGen.Load() == gen {
			b.enqueuePendingUnpinLocked(tok, meta, now)
			b.mu.Unlock()
			b.wakeUnpinRetry()
			return
		}
		b.mu.Unlock()
		return
	}
	if _, err := dp.PCPUnpin(buildPCPUnpinReq(meta)); err != nil {
		slog.Warn("pcp: dataplane unpin failed; scheduling bounded retry",
			"pool", meta.pool, "internal", meta.inAddr, "port", meta.inPort, "err", err)
		b.mu.Lock()
		if b.resetEpoch == epoch && b.trackedHelperGen.Load() == gen {
			b.enqueuePendingUnpinLocked(tok, meta, now)
			b.mu.Unlock()
			b.wakeUnpinRetry()
			return
		}
		b.mu.Unlock()
		return
	}
	b.mu.Lock()
	if b.resetEpoch == epoch && b.trackedHelperGen.Load() == gen {
		delete(b.pinMetaByID, tok)
		delete(b.pendingUnpins, tok)
	}
	b.mu.Unlock()
}

func (b *daemonPCPBackend) Filter(_ uint8, _, _ netip.AddrPort) bool {
	return true
}

func (b *daemonPCPBackend) Log(ev pcp.LeaseEvent) {
	slog.Info("pcp nat attribution", "record", ev.FormatAttribution())
}

func pcpResolveInterfaceDevice(cfg *config.Config, ifName string) string {
	if cfg != nil {
		if resolved := cfg.ResolveKernelIfName(ifName); resolved != "" {
			if strings.HasSuffix(resolved, ".0") &&
				(cfg.Interfaces.Interfaces == nil || cfg.Interfaces.Interfaces[ifName] == nil) {
				return strings.TrimSuffix(resolved, ".0")
			}
			return resolved
		}
	}
	return config.LinuxIfName(strings.TrimSuffix(ifName, ".0"))
}

// pcpResolveRoutingInstance resolves a `listen-vrf` token against configured
// routing-instances using routing.VRFDeviceName (#16664). Exact routing-instance
// names win first (so an instance literally named "vrf-blue" maps to
// "vrf-vrf-blue" instead of colliding with a sibling "blue"), with fallback
// matching an already-prefixed kernel device name (e.g. "vrf-cust-a" -> RI
// "cust-a", device "vrf-cust-a") without double-prefixing.
func pcpResolveRoutingInstance(cfg *config.Config, vrfName string) (canonicalRI, devName string, tableID uint32, ok bool) {
	if vrfName == "" || cfg == nil {
		return "", "", 0, false
	}
	for _, ri := range cfg.RoutingInstances {
		if ri != nil && ri.Name == vrfName {
			tid := uint32(ri.TableID)
			if tid == 0 {
				tid = uint32(config.StableRoutingInstanceTableID(ri.Name))
			}
			return ri.Name, config.LinuxIfName(routing.VRFDeviceName(ri.Name)), tid, true
		}
	}
	for _, ri := range cfg.RoutingInstances {
		if ri == nil {
			continue
		}
		dev := config.LinuxIfName(routing.VRFDeviceName(ri.Name))
		if dev == vrfName {
			tid := uint32(ri.TableID)
			if tid == 0 {
				tid = uint32(config.StableRoutingInstanceTableID(ri.Name))
			}
			return ri.Name, dev, tid, true
		}
	}
	return "", "", 0, false
}

func pcpInterfaceZoneAndRI(cfg *config.Config, ifName, devName string) (zone, riName string, tableID uint32) {
	if cfg == nil {
		return "", "", 0
	}
	matchesRef := func(ref string) bool {
		if ref == ifName {
			return true
		}
		if pcpResolveInterfaceDevice(cfg, ref) == devName {
			return true
		}
		baseA, _, _ := config.SplitIfaceRef(ref)
		baseB, _, _ := config.SplitIfaceRef(ifName)
		return baseA != "" && baseA == baseB && config.LinuxIfName(baseA) == devName
	}
	for zName, z := range cfg.Security.Zones {
		if z == nil {
			continue
		}
		for _, zIf := range z.Interfaces {
			if matchesRef(zIf) {
				zone = zName
				break
			}
		}
		if zone != "" {
			break
		}
	}
	for _, ri := range cfg.RoutingInstances {
		if ri == nil {
			continue
		}
		for _, riIf := range ri.Interfaces {
			if matchesRef(riIf) {
				riName = ri.Name
				if ri.TableID > 0 {
					tableID = uint32(ri.TableID)
				} else {
					tableID = uint32(config.StableRoutingInstanceTableID(ri.Name))
				}
				return zone, riName, tableID
			}
		}
	}
	return zone, riName, tableID
}

func pcpVRFZones(cfg *config.Config, riName string) map[string]bool {
	out := make(map[string]bool)
	if cfg == nil || riName == "" {
		return out
	}
	var riIfs []string
	for _, ri := range cfg.RoutingInstances {
		if ri != nil && ri.Name == riName {
			riIfs = ri.Interfaces
			break
		}
	}
	for _, riIf := range riIfs {
		dev := pcpResolveInterfaceDevice(cfg, riIf)
		z, _, _ := pcpInterfaceZoneAndRI(cfg, riIf, dev)
		if z != "" {
			out[z] = true
		}
	}
	return out
}

// buildDaemonPCPBindings resolves configured listen-interface / listen-vrf
// entries (or inside source-NAT interfaces when neither is specified) into
// SO_BINDTODEVICE bindings and inside-interface metadata. Never emits a
// wildcard bind without a device (fail closed against WAN exposure).
func buildDaemonPCPBindings(
	cfg *config.Config,
	resolved pcp.Config,
	ifIndexFn func(dev string) (uint16, bool),
) ([]pcp.ListenBinding, map[uint16]pcpInsideMeta, string) {
	if ifIndexFn == nil {
		ifIndexFn = defaultPCPIfIndex
	}
	port := resolved.ListenPort
	if port == 0 {
		port = pcp.Port
	}
	addr := net.JoinHostPort("", strconv.Itoa(int(port)))

	listenIfs := append([]string(nil), resolved.ListenInterfaces...)
	listenVRFs := append([]string(nil), resolved.ListenVRFs...)

	// When neither listen-interface nor listen-vrf is explicitly configured,
	// derive ONLY inside interfaces/VRFs from active source-NAT rule-sets
	// (never bind a wildcard socket across WAN interfaces).
	if len(listenIfs) == 0 && len(listenVRFs) == 0 && cfg != nil {
		derivedIfs, derivedVRFs := derivePCPInsideFromSourceNAT(cfg)
		listenIfs = derivedIfs
		listenVRFs = derivedVRFs
	}

	var bindings []pcp.ListenBinding
	insideMeta := make(map[uint16]pcpInsideMeta)
	seenDev := make(map[string]bool)
	var keyParts []string

	for _, ifName := range listenIfs {
		dev := pcpResolveInterfaceDevice(cfg, ifName)
		if dev == "" || seenDev[dev] {
			continue
		}
		ifID, ok := ifIndexFn(dev)
		if !ok || ifID == 0 {
			slog.Warn("pcp: skipping unresolved listen-interface", "interface", ifName, "device", dev)
			continue
		}
		seenDev[dev] = true
		zone, riName, tableID := pcpInterfaceZoneAndRI(cfg, ifName, dev)
		insideMeta[ifID] = pcpInsideMeta{
			configName:      ifName,
			devName:         dev,
			zone:            zone,
			routingInstance: riName,
			vrfTableID:      tableID,
		}
		bindings = append(bindings, pcp.ListenBinding{
			Network: "udp",
			Address: addr,
			Device:  dev,
			IfID:    ifID,
		})
		keyParts = append(keyParts, fmt.Sprintf("if:%s=%s:%d", ifName, dev, ifID))
	}

	for _, vrfName := range listenVRFs {
		canonicalRI, dev, tableID, ok := pcpResolveRoutingInstance(cfg, vrfName)
		if !ok {
			slog.Warn("pcp: skipping unknown listen-vrf routing-instance", "vrf", vrfName)
			continue
		}
		if dev == "" || seenDev[dev] {
			continue
		}
		ifID, ok := ifIndexFn(dev)
		if !ok || ifID == 0 {
			slog.Warn("pcp: skipping unresolved listen-vrf device", "vrf", vrfName, "device", dev)
			continue
		}
		seenDev[dev] = true
		insideMeta[ifID] = pcpInsideMeta{
			configName:      canonicalRI,
			devName:         dev,
			routingInstance: canonicalRI,
			vrfTableID:      tableID,
			isVRF:           true,
			vrfZones:        pcpVRFZones(cfg, canonicalRI),
		}
		bindings = append(bindings, pcp.ListenBinding{
			Network: "udp",
			Address: addr,
			Device:  dev,
			IfID:    ifID,
		})
		keyParts = append(keyParts, fmt.Sprintf("vrf:%s=%s:%d:%d", canonicalRI, dev, ifID, tableID))
	}

	sort.Strings(keyParts)
	bindKey := fmt.Sprintf("%d|%s", port, strings.Join(keyParts, ","))
	return bindings, insideMeta, bindKey
}

func derivePCPInsideFromSourceNAT(cfg *config.Config) (ifaces []string, vrfs []string) {
	if cfg == nil {
		return nil, nil
	}
	egressZones := make(map[string]bool)
	egressIfs := make(map[string]bool)
	for _, rs := range cfg.Security.NAT.Source {
		if rs == nil {
			continue
		}
		if rs.ToZone != "" {
			egressZones[rs.ToZone] = true
		}
		if rs.ToInterface != "" {
			egressIfs[rs.ToInterface] = true
		}
	}
	seenIf := make(map[string]bool)
	seenVRF := make(map[string]bool)
	for _, rs := range cfg.Security.NAT.Source {
		if rs == nil {
			continue
		}
		hasPool := false
		for _, r := range rs.Rules {
			if r != nil && !r.Then.Off && !r.Then.Interface && r.Then.PoolName != "" {
				hasPool = true
				break
			}
		}
		if !hasPool {
			continue
		}
		if rs.FromInterface != "" && !egressIfs[rs.FromInterface] && !seenIf[rs.FromInterface] {
			seenIf[rs.FromInterface] = true
			ifaces = append(ifaces, rs.FromInterface)
		}
		if rs.FromZone != "" && !egressZones[rs.FromZone] {
			if z := cfg.Security.Zones[rs.FromZone]; z != nil {
				for _, zIf := range z.Interfaces {
					if !egressIfs[zIf] && !seenIf[zIf] {
						seenIf[zIf] = true
						ifaces = append(ifaces, zIf)
					}
				}
			}
		}
		if rs.FromRoutingInstance != "" && !seenVRF[rs.FromRoutingInstance] {
			seenVRF[rs.FromRoutingInstance] = true
			vrfs = append(vrfs, rs.FromRoutingInstance)
		}
	}
	sort.Strings(ifaces)
	sort.Strings(vrfs)
	return ifaces, vrfs
}

func defaultPCPIfIndex(dev string) (uint16, bool) {
	iface, err := net.InterfaceByName(dev)
	if err != nil || iface.Index <= 0 || iface.Index > 65535 {
		return 0, false
	}
	return uint16(iface.Index), true
}

func buildPCPServerConfig(cfg *config.PCPConfig) pcp.Config {
	out := pcp.DefaultConfig()
	if cfg == nil {
		return out
	}
	out.Enabled = cfg.Enabled
	if cfg.ListenPort > 0 {
		out.ListenPort = uint16(cfg.ListenPort)
	}
	out.ListenInterfaces = append([]string(nil), cfg.ListenInterfaces...)
	out.ListenVRFs = append([]string(nil), cfg.ListenVRFs...)
	if cfg.MinLifetime > 0 {
		out.MinLifetime = uint32(cfg.MinLifetime)
	}
	if cfg.MaxLifetime > 0 {
		out.MaxLifetime = uint32(cfg.MaxLifetime)
	}
	if cfg.MaxMappings > 0 {
		out.MaxMappings = cfg.MaxMappings
	}
	out.AllowThirdParty = cfg.AllowThirdParty
	for _, raw := range cfg.ThirdPartyPrefixes {
		if pfx, err := netip.ParsePrefix(raw); err == nil {
			out.ThirdPartyPrefixes = append(out.ThirdPartyPrefixes, pfx)
		} else if addr, err := netip.ParseAddr(raw); err == nil {
			out.ThirdPartyPrefixes = append(out.ThirdPartyPrefixes, netip.PrefixFrom(addr, addr.BitLen()))
		}
	}
	out.AllowPeer = cfg.AllowPeer
	if cfg.RatePerClientSet || cfg.RatePerClient > 0 {
		out.RatePerClient = float64(cfg.RatePerClient)
	}
	if cfg.RateGlobalSet || cfg.RateGlobal > 0 {
		out.RateGlobal = float64(cfg.RateGlobal)
	}
	return out
}

func (d *Daemon) pcpDPClient() pcpDataplaneClient {
	rt := d.dataplane()
	if rt == nil {
		return nil
	}
	if c, ok := rt.(pcpDataplaneClient); ok {
		return c
	}
	if adapter, ok := rt.(interface{ Manager() *dpuserspace.Manager }); ok {
		if mgr := adapter.Manager(); mgr != nil {
			return mgr
		}
	}
	return nil
}

func (d *Daemon) reconcilePCPHelperGenerationNow() {
	if d == nil || d.pcpShuttingDown.Load() {
		return
	}
	d.pcpMu.Lock()
	srv := d.pcpSrv
	backend := d.pcpBackend
	d.pcpMu.Unlock()
	if srv != nil && backend != nil {
		backend.reconcileHelperGeneration(srv, time.Now())
	}
}

// reconcilePCP starts, updates, or stops the RFC 6887 PCP server based on the
// compiled `security nat pcp` configuration (#19582).
func (d *Daemon) reconcilePCP(cfg *config.Config) {
	d.pcpMu.Lock()
	defer d.pcpMu.Unlock()

	if d.pcpShuttingDown.Load() {
		return
	}

	var pcpCfg *config.PCPConfig
	if cfg != nil {
		pcpCfg = cfg.Security.NAT.PCP
	}
	if pcpCfg == nil || !pcpCfg.Enabled {
		if d.pcpLn != nil {
			_ = d.pcpLn.Close()
			d.pcpLn = nil
			d.pcpBindingsKey = ""
		}
		if d.pcpSrv != nil {
			d.pcpSrv.StopExpiry()
			d.pcpSrv.Clear(netip.Addr{}, time.Now())
			d.pcpSrv = nil
		}
		if d.pcpBackend != nil {
			if notifier, ok := d.pcpBackend.dpClientFn().(pcpGenerationNotifier); ok {
				notifier.SetOnHelperGenerationChanged(nil)
			}
			d.pcpBackend.stopUnpinRetryLoop()
			d.pcpBackend.resetPins()
			d.pcpBackend.trackedHelperGen.Store(0)
			d.pcpBackend.updateConfig(cfg, nil)
		}
		return
	}

	resolved := buildPCPServerConfig(pcpCfg)
	bindings, insideMeta, bindKey := buildDaemonPCPBindings(cfg, resolved, d.pcpIfIndexFn)
	if d.pcpBackend == nil {
		d.pcpBackend = newDaemonPCPBackend(d.pcpDPClient)
	}
	d.pcpBackend.updateConfig(cfg, insideMeta)
	d.pcpBackend.startUnpinRetryLoop(context.Background())
	if d.pcpSrv == nil {
		d.pcpSrv = pcp.New(resolved, d.pcpBackend, time.Now())
	} else {
		d.pcpSrv.SetConfig(resolved)
	}
	// #19737: fence PCP leases/epoch to userspace helper generation both
	// synchronously on every PCP operation and asynchronously on helper exit/start.
	srvRef := d.pcpSrv
	backendRef := d.pcpBackend
	srvRef.SetPreCheckHook(func(now time.Time) {
		backendRef.reconcileHelperGeneration(srvRef, now)
	})
	if notifier, ok := backendRef.dpClientFn().(pcpGenerationNotifier); ok {
		notifier.SetOnHelperGenerationChanged(func(_ uint64) {
			d.reconcilePCPHelperGenerationNow()
		})
	}
	backendRef.reconcileHelperGeneration(srvRef, time.Now())
	// #19736: tie the single expiry ticker to Server lifetime rather than
	// Listener lifetime so leases expire even when zero bindings resolve.
	d.pcpSrv.StartExpiry(context.Background(), time.Second, time.Now)

	if len(bindings) == 0 {
		if d.pcpLn != nil {
			_ = d.pcpLn.Close()
			d.pcpLn = nil
			d.pcpBindingsKey = ""
		}
		slog.Warn("pcp: no inside listen-interface, listen-vrf, or source-NAT inside interfaces resolved; failing closed")
		return
	}
	if d.pcpLn != nil && d.pcpBindingsKey == bindKey {
		return
	}
	if d.pcpLn != nil {
		_ = d.pcpLn.Close()
		d.pcpLn = nil
		d.pcpBindingsKey = ""
	}
	ln, err := pcp.NewListener(d.pcpSrv, bindings)
	if err != nil {
		slog.Warn("pcp: failed to bind UDP listener", "err", err)
		return
	}
	ln.Start(context.Background())
	d.pcpLn = ln
	d.pcpBindingsKey = bindKey
}

func (d *Daemon) stopPCP() {
	d.pcpShuttingDown.Store(true)
	d.pcpMu.Lock()
	ln := d.pcpLn
	srv := d.pcpSrv
	backend := d.pcpBackend
	d.pcpLn = nil
	d.pcpBindingsKey = ""
	d.pcpMu.Unlock()
	if ln != nil {
		_ = ln.Close()
	}
	if srv != nil {
		srv.StopExpiry()
	}
	if backend != nil {
		if notifier, ok := backend.dpClientFn().(pcpGenerationNotifier); ok {
			notifier.SetOnHelperGenerationChanged(nil)
		}
		backend.stopUnpinRetryLoop()
	}
}

// PCPStats returns a live counter snapshot for Prometheus and CLI (`show security nat pcp`).
func (d *Daemon) PCPStats() *pcp.Stats {
	d.pcpMu.Lock()
	srv := d.pcpSrv
	d.pcpMu.Unlock()
	if srv == nil {
		return nil
	}
	now := time.Now()
	srv.Expire(now)
	st := srv.Stats(now)
	return &st
}

// PCPLeases returns active PCP-pinned leases for `show security nat pcp mappings`.
func (d *Daemon) PCPLeases() []pcp.LeaseInfo {
	d.pcpMu.Lock()
	srv := d.pcpSrv
	d.pcpMu.Unlock()
	if srv == nil {
		return nil
	}
	return srv.LeasesAt(time.Now())
}

// PCPClear clears active PCP leases for `clear security nat pcp [address <ip>]`.
// Each cleared lease is individually unpinned by srv.Clear (which removes its
// token from daemonPCPBackend.pinMetaByID on RPC success), so concurrent MAP
// requests never have their newly minted pin metadata wiped by an unsynchronized
// global map clear.
func (d *Daemon) PCPClear(inside netip.Addr) int {
	d.pcpMu.Lock()
	srv := d.pcpSrv
	d.pcpMu.Unlock()
	if srv == nil {
		return 0
	}
	return srv.Clear(inside, time.Now())
}
