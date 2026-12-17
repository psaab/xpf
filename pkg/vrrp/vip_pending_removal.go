package vrrp

import (
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"strings"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// PendingVIPRemoval reports a VIP whose resignation removal failed when its
// owning VRRP instance was retired from config (#20692).
type PendingVIPRemoval struct {
	Interface string
	VIP       string
	GroupID   int
	Family    string
	Err       string
}

type pendingVIPRemovalRecord struct {
	entry        PendingVIPRemoval
	linkByNameFn func(string) (netlink.Link, error)
	addrDelFn    func(netlink.Link, *netlink.Addr) error
}

func (m *Manager) recordPendingVIPRemovalLocked(vi *vrrpInstance, stopErr error) {
	if stopErr == nil {
		return
	}
	vips := vi.vipsSnapshot()
	if len(vips) == 0 {
		return
	}
	if m.pendingVIPRemovals == nil {
		m.pendingVIPRemovals = make(map[vipClaimKey]*pendingVIPRemovalRecord)
	}
	for _, vip := range vips {
		ck, ok := vipClaimKeyFor(vi.cfg.Interface, vip)
		if !ok {
			continue
		}
		m.pendingVIPRemovals[ck] = &pendingVIPRemovalRecord{
			entry: PendingVIPRemoval{
				Interface: vi.cfg.Interface,
				VIP:       vip,
				GroupID:   vi.cfg.GroupID,
				Family:    vi.cfg.Family,
				Err:       stopErr.Error(),
			},
			linkByNameFn: vi.linkByNameFn,
			addrDelFn:    vi.addrDelFn,
		}
	}
}

func isPendingVIPAlreadyAbsent(err error) bool {
	if err == nil {
		return true
	}
	return errors.Is(err, unix.EADDRNOTAVAIL) ||
		errors.Is(err, unix.ENODEV) ||
		errors.Is(err, unix.ENOENT) ||
		strings.Contains(err.Error(), "cannot assign requested address") ||
		strings.Contains(err.Error(), "not found") ||
		strings.Contains(err.Error(), "no such")
}

func deletePendingVIPRecord(rec *pendingVIPRemovalRecord) error {
	linkByName := rec.linkByNameFn
	if linkByName == nil {
		linkByName = netlink.LinkByName
	}
	link, err := linkByName(rec.entry.Interface)
	if err != nil {
		if isConfirmedLinkAbsent(err) {
			return nil
		}
		return fmt.Errorf("lookup interface %q for pending VIP remove: %w", rec.entry.Interface, err)
	}
	addr, err := netlink.ParseAddr(rec.entry.VIP)
	if err != nil {
		return nil
	}
	addrDel := rec.addrDelFn
	if addrDel == nil {
		addrDel = netlink.AddrDel
	}
	if err := addrDel(link, addr); err != nil && !isPendingVIPAlreadyAbsent(err) {
		return err
	}
	return nil
}

// reconcilePendingVIPRemovalsLocked retries failed withdrawals from retired
// instances, skipping and clearing any VIP now owned by a live instance (#20692).
func (m *Manager) reconcilePendingVIPRemovalsLocked(liveVIPs *liveVIPIndex) {
	if len(m.pendingVIPRemovals) == 0 {
		return
	}
	for ck, rec := range m.pendingVIPRemovals {
		if liveVIPs != nil && len(liveVIPs.byClaim[ck]) > 0 {
			delete(m.pendingVIPRemovals, ck)
			continue
		}
		if err := deletePendingVIPRecord(rec); err != nil {
			rec.entry.Err = err.Error()
			slog.Warn("vrrp: pending retired-VIP removal retry failed",
				"interface", rec.entry.Interface, "vip", rec.entry.VIP, "err", err)
			continue
		}
		slog.Info("vrrp: pending retired-VIP removal succeeded",
			"interface", rec.entry.Interface, "vip", rec.entry.VIP)
		delete(m.pendingVIPRemovals, ck)
	}
}

func (m *Manager) reconcilePendingVIPRemovals() {
	m.mu.RLock()
	hasPending := len(m.pendingVIPRemovals) > 0
	m.mu.RUnlock()
	if !hasPending {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.reconcilePendingVIPRemovalsLocked(buildLiveVIPIndex(m.instances))
}

// PendingVIPRemovals returns outstanding failed VIP withdrawals from retired
// instances in deterministic order (#20692).
func (m *Manager) PendingVIPRemovals() []PendingVIPRemoval {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if len(m.pendingVIPRemovals) == 0 {
		return nil
	}
	out := make([]PendingVIPRemoval, 0, len(m.pendingVIPRemovals))
	for _, rec := range m.pendingVIPRemovals {
		out = append(out, rec.entry)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Interface != out[j].Interface {
			return out[i].Interface < out[j].Interface
		}
		return out[i].VIP < out[j].VIP
	})
	return out
}

func (m *Manager) appendPendingVIPRemovalsStatusLocked(sb *strings.Builder) {
	if len(m.pendingVIPRemovals) == 0 {
		return
	}
	out := make([]PendingVIPRemoval, 0, len(m.pendingVIPRemovals))
	for _, rec := range m.pendingVIPRemovals {
		out = append(out, rec.entry)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Interface != out[j].Interface {
			return out[i].Interface < out[j].Interface
		}
		return out[i].VIP < out[j].VIP
	})
	for _, p := range out {
		sb.WriteString(fmt.Sprintf("  pending-vip-removal %s %s: %s\n", p.Interface, p.VIP, p.Err))
	}
}

func (m *Manager) pendingVIPRemovalReasonsForRGLocked(vrid int) []string {
	if len(m.pendingVIPRemovals) == 0 {
		return nil
	}
	var reasons []string
	for _, rec := range m.pendingVIPRemovals {
		if rec.entry.Family == "" && rec.entry.GroupID == vrid {
			reasons = append(reasons, fmt.Sprintf(
				"vrrp: retired RETH instance %s (VRID %d) pending VIP removal %s: %s",
				rec.entry.Interface, vrid, rec.entry.VIP, rec.entry.Err))
		}
	}
	return reasons
}
