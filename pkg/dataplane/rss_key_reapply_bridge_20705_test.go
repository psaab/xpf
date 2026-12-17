package dataplane

import (
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"
	"golang.org/x/sys/unix"
)

// TestRSSKeyReapplierIgnoresAFBridgeDelLink20705 pins #20705 defense-in-depth:
// RSSKeyReapplier.OnLinkUpdate must ignore AF_BRIDGE notifications (such as
// bridge-port detach RTM_DELLINK) so a live NIC is never marked deleted, never
// triggers an unwanted ethtool -X reprogram on the subsequent same-ifindex
// AF_UNSPEC RTM_NEWLINK, and never loses pending needsApply/retry state.
func TestRSSKeyReapplierIgnoresAFBridgeDelLink20705(t *testing.T) {
	r := NewRSSKeyReapplier()
	r.SyncFromApplyResult(&ApplyResult{
		RSSHashKeyIfaces: map[string]int{"ge-0-0-0": 10},
	})

	// 1. AF_BRIDGE RTM_DELLINK on a cleanly applied interface must not set
	// deleted or mutate gen; subsequent same-ifindex AF_UNSPEC RTM_NEWLINK must
	// not set needsApply or signal wake.
	r.mu.Lock()
	genBefore := r.gen
	r.mu.Unlock()

	r.OnLinkUpdate(netlink.LinkUpdate{
		IfInfomsg: nl.IfInfomsg{IfInfomsg: unix.IfInfomsg{Family: unix.AF_BRIDGE, Index: 10}},
		Header:    unix.NlMsghdr{Type: unix.RTM_DELLINK},
		Link:      &netlink.Device{LinkAttrs: netlink.LinkAttrs{Name: "ge-0-0-0", Index: 10, EncapType: "ether"}},
	})
	r.OnLinkUpdate(netlink.LinkUpdate{
		IfInfomsg: nl.IfInfomsg{IfInfomsg: unix.IfInfomsg{Family: unix.AF_UNSPEC, Index: 10}},
		Header:    unix.NlMsghdr{Type: unix.RTM_NEWLINK},
		Link:      &netlink.Device{LinkAttrs: netlink.LinkAttrs{Name: "ge-0-0-0", Index: 10, EncapType: "ether"}},
	})

	r.mu.Lock()
	entry := r.tracked["ge-0-0-0"]
	if entry.deleted || entry.needsApply || r.gen != genBefore {
		r.mu.Unlock()
		t.Fatalf("AF_BRIDGE RTM_DELLINK + same-ifindex NEWLINK mutated clean entry: deleted=%v needsApply=%v gen=%d (want false/false/%d) (#20705)",
			entry.deleted, entry.needsApply, r.gen, genBefore)
	}

	// 2. AF_BRIDGE RTM_DELLINK (both by-name and by-index with empty name) and
	// AF_BRIDGE RTM_NEWLINK must preserve pending needsApply/retryCount/nextRetry.
	wantNextRetry := time.Now().Add(time.Minute)
	entry.needsApply = true
	entry.retryCount = 2
	entry.nextRetry = wantNextRetry
	genPending := r.gen
	r.mu.Unlock()

	r.OnLinkUpdate(netlink.LinkUpdate{
		IfInfomsg: nl.IfInfomsg{IfInfomsg: unix.IfInfomsg{Family: unix.AF_BRIDGE, Index: 10}},
		Header:    unix.NlMsghdr{Type: unix.RTM_DELLINK},
		Link:      &netlink.Device{LinkAttrs: netlink.LinkAttrs{Name: "ge-0-0-0", Index: 10, EncapType: "ether"}},
	})
	r.OnLinkUpdate(netlink.LinkUpdate{
		IfInfomsg: nl.IfInfomsg{IfInfomsg: unix.IfInfomsg{Family: unix.AF_BRIDGE, Index: 10}},
		Header:    unix.NlMsghdr{Type: unix.RTM_DELLINK},
	})
	r.OnLinkUpdate(netlink.LinkUpdate{
		IfInfomsg: nl.IfInfomsg{IfInfomsg: unix.IfInfomsg{Family: unix.AF_BRIDGE, Index: 99}},
		Header:    unix.NlMsghdr{Type: unix.RTM_NEWLINK},
		Link:      &netlink.Device{LinkAttrs: netlink.LinkAttrs{Name: "ge-0-0-0", Index: 99, EncapType: "ether"}},
	})

	r.mu.Lock()
	if entry.deleted || !entry.needsApply || entry.retryCount != 2 || !entry.nextRetry.Equal(wantNextRetry) || entry.ifindex != 10 || r.gen != genPending {
		r.mu.Unlock()
		t.Fatalf("AF_BRIDGE updates clobbered pending entry: deleted=%v needsApply=%v retryCount=%d nextRetry=%v ifindex=%d gen=%d (#20705)",
			entry.deleted, entry.needsApply, entry.retryCount, entry.nextRetry, entry.ifindex, r.gen)
	}
	r.mu.Unlock()

	// 3. Positive control: genuine AF_UNSPEC RTM_DELLINK still marks deleted
	// and clears pending retry state.
	r.OnLinkUpdate(netlink.LinkUpdate{
		IfInfomsg: nl.IfInfomsg{IfInfomsg: unix.IfInfomsg{Family: unix.AF_UNSPEC, Index: 10}},
		Header:    unix.NlMsghdr{Type: unix.RTM_DELLINK},
		Link:      &netlink.Device{LinkAttrs: netlink.LinkAttrs{Name: "ge-0-0-0", Index: 10, EncapType: "ether"}},
	})

	r.mu.Lock()
	if !entry.deleted || entry.needsApply || entry.retryCount != 0 || !entry.nextRetry.IsZero() {
		r.mu.Unlock()
		t.Fatalf("genuine AF_UNSPEC RTM_DELLINK did not mark deleted/clear retry: deleted=%v needsApply=%v retryCount=%d nextRetry=%v",
			entry.deleted, entry.needsApply, entry.retryCount, entry.nextRetry)
	}
	r.mu.Unlock()
}
