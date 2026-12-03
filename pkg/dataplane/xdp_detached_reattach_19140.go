package dataplane

import (
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"

	"github.com/cilium/ebpf/link"
)

// xdpLinkXDPInfoFn reads the kernel-reported XDP attachment ifindex from a
// tracked bpf_link (ok=false when Info() errors or carries no XDP metadata).
// It is an unexported test seam because cilium/ebpf's link.Info XDP union
// fields are unexported; production uses xdpLinkKernelXDPInfo unchanged.
var xdpLinkXDPInfoFn = xdpLinkKernelXDPInfo

// attachXDPLinkFn is an unexported test seam around link.AttachXDP so unit
// tests can verify AttachXDP's post-eviction fall-through without CAP_BPF.
// Production leaves it nil and calls link.AttachXDP directly.
var attachXDPLinkFn func(link.XDPOptions) (link.Link, error)

func xdpLinkKernelXDPInfo(l link.Link) (ifindex int, ok bool) {
	if l == nil {
		return 0, false
	}
	info, err := l.Info()
	if err != nil || info == nil {
		return 0, false
	}
	xdp := info.XDP()
	if xdp == nil {
		return 0, false
	}
	return int(xdp.Ifindex), true
}

// xdpLinkDetachedInKernel reports whether the kernel positively proves that a
// tracked XDP bpf_link is no longer attached to ifindex (#19140: after
// `bpftool link detach`, BPF_OBJ_GET_INFO_BY_FD succeeds with
// info.XDP().Ifindex == 0; an ifindex mismatch is also treated as detached).
//
// Fail-safe polarity: nil handles, Info() errors, and absent XDP metadata
// return detached=false so callers keep the existing "already attached"
// short-circuit rather than evicting a link whose kernel state is unproven.
func xdpLinkDetachedInKernel(l link.Link, ifindex int) (reportedIfindex int, detached bool) {
	reported, ok := xdpLinkXDPInfoFn(l)
	if !ok {
		return 0, false
	}
	if reported == ifindex {
		return reported, false
	}
	return reported, true
}

// reconcileExistingXDPLink checks a tracked XDP link for ifindex while the
// caller holds m.xdpOwnershipMu.Lock(). If the kernel proves the handle is
// detached from ifindex (#19140), it evicts the stale entry, pin, and FD so
// AttachXDP falls through to a fresh attach. Otherwise it preserves #9847's
// missing-pin repair and returns the unchanged "already attached" error.
func (m *Manager) reconcileExistingXDPLink(ifindex int) (evicted bool, err error) {
	l, exists := m.xdpLinkFor(ifindex)
	if !exists {
		return false, nil
	}
	if reported, detached := xdpLinkDetachedInKernel(l, ifindex); detached {
		m.evictDetachedXDPLink(ifindex, l, reported)
		return true, nil
	}
	// #9847: the short-circuit never reaches the fresh-attach Pin below,
	// so re-pin a registered link whose pin is missing — otherwise this
	// process's first Close detaches it. Best-effort (warns inside);
	// same error either way.
	_ = ensureXDPLinkPinned(ifindex, l)
	return false, fmt.Errorf("XDP already attached to ifindex %d", ifindex)
}

// evictDetachedXDPLink removes a kernel-detached bpf_link from m.xdpLinks and
// releases its stale pin and FD so AttachXDP can perform a fresh attach.
// Caller holds m.xdpOwnershipMu.Lock() and does NOT hold m.mu (#6740).
//
// Detach debt (#10519/#15289) is intentionally NOT cleared here: AttachXDP
// runs before the new snapshot acceptance boundary (#5485), so keeping any
// pre-existing debt keeps the fence fail-closed if the subsequent fresh attach
// succeeds but the apply fails before acceptance (post-acceptance
// ReconcileDetachDebt clears it on success). If the fresh attach itself fails,
// AttachXDP discards the now-unobservable debt because m.xdpLinks[ifindex] is
// absent (already fail-closed).
func (m *Manager) evictDetachedXDPLink(ifindex int, l link.Link, reportedIfindex int) {
	pinFile := filepath.Join(linkPinPath, fmt.Sprintf("xdp_%d", ifindex))
	guardPinDir(pinFile)
	slog.Warn("AttachXDP: tracked bpf_link is detached in kernel; evicting stale handle to re-attach",
		"ifindex", ifindex, "reported_ifindex", reportedIfindex, "pin", pinFile, "issue", "#19140")
	m.deleteXDPLink(ifindex)
	m.clearGenericFallback(ifindex)
	if l != nil {
		if err := l.Unpin(); err != nil && !errors.Is(err, os.ErrNotExist) {
			slog.Debug("AttachXDP: unpin detached bpf_link", "ifindex", ifindex, "pin", pinFile, "err", err)
		}
		if err := removeStalePin(pinFile); err != nil {
			slog.Warn("AttachXDP: remove stale pin for detached bpf_link",
				"ifindex", ifindex, "pin", pinFile, "err", err)
		}
		if err := l.Close(); err != nil {
			slog.Debug("AttachXDP: close detached bpf_link", "ifindex", ifindex, "err", err)
		}
	}
}

// finishFailedPostEvictionAttach cleans up #863 flag claims and unobservable
// #10519 detach debt when fresh link.AttachXDP fails after evicting a
// kernel-detached bpf_link. Caller holds m.xdpOwnershipMu.Lock().
func (m *Manager) finishFailedPostEvictionAttach(ifindex int) {
	if err := detachXDPFlagClearFn(m, ifindex, false); err != nil {
		slog.Warn("AttachXDP: failed to clear IFACE_FLAG_XDP_ATTACHED after post-eviction attach failure",
			"ifindex", ifindex, "err", err, "issue", "#19140")
	} else {
		// Drop any residual in-memory #863 claims for ifindex when
		// iface_zone_map was absent so a later SetZone cannot see a stale
		// claimant for an untracked ifindex.
		for k, claims := range m.xdpFlagClaims {
			if claims[ifindex] {
				delete(claims, ifindex)
				if len(claims) == 0 {
					delete(m.xdpFlagClaims, k)
				}
			}
		}
	}
	m.ReconcileDetachDebt([]int{ifindex})
}
