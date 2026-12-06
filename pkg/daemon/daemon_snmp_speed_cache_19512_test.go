package daemon

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	nl "github.com/mdlayher/netlink"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"github.com/psaab/xpf/pkg/cluster"
)

// TestSNMPSpeedCacheHitExpiryAndInvalidation19512 verifies the core #19512
// cache contract on Daemon.buildSNMPIfData:
//  1. Repeated polls within TTL hit the cache with 0 additional reader calls.
//  2. Once TTL elapses, the next poll refreshes from the speed reader.
//  3. applyLinkState invalidates ONLY the transitioned ifIndex.
//  4. resyncLinkState(..., emit=true) invalidates all cached entries.
func TestSNMPSpeedCacheHitExpiryAndInvalidation19512(t *testing.T) {
	prevLister, prevSpeed := snmpLinkLister, snmpLinkSpeedReader
	t.Cleanup(func() {
		snmpLinkLister, snmpLinkSpeedReader = prevLister, prevSpeed
	})

	links := []netlink.Link{
		&netlink.Device{LinkAttrs: netlink.LinkAttrs{Index: 5, Name: "ge-0-0-0", Flags: net.FlagUp, OperState: netlink.OperUp}},
		&netlink.Device{LinkAttrs: netlink.LinkAttrs{Index: 6, Name: "ge-0-0-1", Flags: net.FlagUp, OperState: netlink.OperUp}},
	}
	snmpLinkLister = func() ([]netlink.Link, error) { return links, nil }

	var mu sync.Mutex
	curSpeeds := map[int]uint32{5: 10000, 6: 2500}
	var queriedBatches [][]int
	snmpLinkSpeedReader = func(in []netlink.Link) map[int]uint32 {
		mu.Lock()
		defer mu.Unlock()
		batch := make([]int, 0, len(in))
		out := make(map[int]uint32, len(in))
		for _, l := range in {
			idx := l.Attrs().Index
			batch = append(batch, idx)
			if spd, ok := curSpeeds[idx]; ok {
				out[idx] = spd
			}
		}
		queriedBatches = append(queriedBatches, batch)
		return out
	}

	now := time.Unix(1_700_000_000, 0)
	cache := newSNMPLinkSpeedCache(5 * time.Second)
	cache.nowFn = func() time.Time { return now }
	t.Cleanup(cache.close)

	d := &Daemon{}
	d.snmpSpeedCache.Store(cache)
	tracker := newLastChangeTracker(now)

	// Poll 1: cold cache -> queries both 5 and 6.
	rows := d.buildSNMPIfData(tracker)
	if got := findIfDataByIndex19513(t, rows, 5); got.IfHighSpeed != 10000 || got.IfSpeed != ^uint32(0) {
		t.Fatalf("poll 1 idx 5 speed = %d/%d, want %d/10000", got.IfSpeed, got.IfHighSpeed, ^uint32(0))
	}
	if got := findIfDataByIndex19513(t, rows, 6); got.IfHighSpeed != 2500 || got.IfSpeed != 2_500_000_000 {
		t.Fatalf("poll 1 idx 6 speed = %d/%d, want 2500000000/2500", got.IfSpeed, got.IfHighSpeed)
	}
	if len(queriedBatches) != 1 || len(queriedBatches[0]) != 2 {
		t.Fatalf("poll 1 batches = %v, want 1 batch of 2 links", queriedBatches)
	}

	// Polls 2 & 3 within TTL: 0 additional speed reader calls even if underlying speed changed.
	mu.Lock()
	curSpeeds[5] = 25000
	mu.Unlock()
	now = now.Add(1 * time.Second)
	rows = d.buildSNMPIfData(tracker)
	if got := findIfDataByIndex19513(t, rows, 5); got.IfHighSpeed != 10000 {
		t.Fatalf("poll 2 (within TTL) idx 5 = %d, want cached 10000", got.IfHighSpeed)
	}
	now = now.Add(3900 * time.Millisecond) // t + 4.9s (< 5s TTL)
	rows = d.buildSNMPIfData(tracker)
	if got := findIfDataByIndex19513(t, rows, 5); got.IfHighSpeed != 10000 {
		t.Fatalf("poll 3 (4.9s < 5s TTL) idx 5 = %d, want cached 10000", got.IfHighSpeed)
	}
	if len(queriedBatches) != 1 {
		t.Fatalf("polls within TTL invoked reader %d times, want 1", len(queriedBatches))
	}

	// Poll 4 at exact TTL boundary (t + 5s): expires and refreshes both links.
	now = now.Add(100 * time.Millisecond)
	rows = d.buildSNMPIfData(tracker)
	if got := findIfDataByIndex19513(t, rows, 5); got.IfHighSpeed != 25000 {
		t.Fatalf("poll 4 (TTL expired) idx 5 = %d, want refreshed 25000", got.IfHighSpeed)
	}
	if len(queriedBatches) != 2 {
		t.Fatalf("after TTL expiry reader calls = %d, want 2", len(queriedBatches))
	}

	// Single-link transition via applyLinkState invalidates ONLY idx 5.
	mu.Lock()
	curSpeeds[5] = 1000
	curSpeeds[6] = 40000
	mu.Unlock()
	prevOper := map[int]bool{5: true, 6: true}
	d.applyLinkState(prevOper, 5, "ge-0-0-0", false, true, false)

	now = now.Add(500 * time.Millisecond)
	rows = d.buildSNMPIfData(tracker)
	if got := findIfDataByIndex19513(t, rows, 5); got.IfHighSpeed != 1000 || got.IfSpeed != 1_000_000_000 {
		t.Fatalf("post-applyLinkState idx 5 = %d/%d, want 1000000000/1000", got.IfSpeed, got.IfHighSpeed)
	}
	if got := findIfDataByIndex19513(t, rows, 6); got.IfHighSpeed != 2500 {
		t.Fatalf("unaffected idx 6 = %d, want still cached 2500", got.IfHighSpeed)
	}
	if len(queriedBatches) != 3 || len(queriedBatches[2]) != 1 || queriedBatches[2][0] != 5 {
		t.Fatalf("post-applyLinkState queried batches = %v, want last batch [5]", queriedBatches)
	}

	// Post-ENOBUFS catch-up resyncLinkState(emit=true) flushes ALL cached speeds.
	d.linkStateList = func() ([]netlink.Link, error) { return links, nil }
	if !d.resyncLinkState(prevOper, true) {
		t.Fatal("resyncLinkState returned false")
	}
	now = now.Add(100 * time.Millisecond)
	rows = d.buildSNMPIfData(tracker)
	if got := findIfDataByIndex19513(t, rows, 6); got.IfHighSpeed != 40000 {
		t.Fatalf("post-resyncLinkState idx 6 = %d, want refreshed 40000", got.IfHighSpeed)
	}
	if len(queriedBatches) != 4 || len(queriedBatches[3]) != 2 {
		t.Fatalf("post-resyncLinkState batches = %v, want 4th batch of 2 links", queriedBatches)
	}
}

// TestSNMPSpeedCacheMonitorEventAndRethRGTransition19512 verifies that both
// live monitorLinkState LinkUpdates (including same-oper speed renegotiations)
// and recordSNMPRethRGTransition HA failovers invalidate cached link speeds.
func TestSNMPSpeedCacheMonitorEventAndRethRGTransition19512(t *testing.T) {
	prevLister, prevSpeed := snmpLinkLister, snmpLinkSpeedReader
	t.Cleanup(func() {
		snmpLinkLister, snmpLinkSpeedReader = prevLister, prevSpeed
	})

	member := &netlink.Device{LinkAttrs: netlink.LinkAttrs{
		Index: 5, Name: "ge-0-0-0", MTU: 1500, Flags: net.FlagUp, OperState: netlink.OperUp,
	}}
	memberLinks := func() ([]netlink.Link, error) { return []netlink.Link{member}, nil }
	snmpLinkLister = memberLinks

	var speed atomic.Uint32
	speed.Store(1000)
	var readerCalls atomic.Int32
	snmpLinkSpeedReader = func(links []netlink.Link) map[int]uint32 {
		readerCalls.Add(1)
		return map[int]uint32{5: speed.Load()}
	}

	store := newConfigStore(t, filepath.Join(t.TempDir(), "config.db"))
	if err := store.EnterConfigure(); err != nil {
		t.Fatalf("EnterConfigure: %v", err)
	}
	sets := "set chassis cluster cluster-id 1\n" +
		"set chassis cluster authentication-key test-cluster-psk-19512\n" +
		"set chassis cluster control-interface em0\n" +
		"set chassis cluster peer-address 10.99.0.2\n" +
		"set interfaces em0 unit 0 family inet address 10.99.0.1/24\n" +
		"set chassis cluster reth-count 1\n" +
		"set chassis cluster redundancy-group 1 node 0 priority 200\n" +
		"set chassis cluster redundancy-group 1 node 1 priority 100\n" +
		"set interfaces ge-0/0/0 gigether-options redundant-parent reth0\n" +
		"set interfaces reth0 redundant-ether-options redundancy-group 1\n" +
		"set snmp community public authorization read-only\n"
	if _, err := store.LoadSet(sets); err != nil {
		t.Fatalf("LoadSet: %v", err)
	}
	cfg, err := store.Commit()
	if err != nil {
		t.Fatalf("Commit: %v", err)
	}

	cm := cluster.NewManager(0, 1)
	cm.UpdateConfig(cfg.Chassis.Cluster)
	cm.SetGroupStateForTesting(1, cluster.StatePrimary)

	var subMu sync.Mutex
	var updateCh chan<- netlink.LinkUpdate
	seeded := make(chan struct{}, 1)

	rec := &snmpServeRecorder{}
	d := newSNMPReconcileDaemon(t, rec.serve)
	d.store = store
	d.cluster = cm
	d.linkStateList = func() ([]netlink.Link, error) {
		select {
		case seeded <- struct{}{}:
		default:
		}
		return memberLinks()
	}
	d.linkStateSubscribe = func(ch chan<- netlink.LinkUpdate, done <-chan struct{}, _ func(error)) error {
		subMu.Lock()
		updateCh = ch
		subMu.Unlock()
		go func() {
			defer close(ch)
			<-done
		}()
		return nil
	}
	d.linkByNameFn = func(name string) (netlink.Link, error) {
		if name == "ge-0-0-0" {
			return member, nil
		}
		return nil, netlink.LinkNotFoundError{}
	}

	if !d.reconcileSNMP(cfg) {
		t.Fatal("reconcileSNMP did not start SNMP agent")
	}
	select {
	case <-seeded:
	case <-time.After(2 * time.Second):
		t.Fatal("monitorLinkState did not run initial seed")
	}

	tracker := d.snmpLastChange.Load()
	// Seed cache at 1000 Mbps.
	poll1 := findIfDataByIndex19513(t, d.buildSNMPIfData(tracker), 5)
	if poll1.IfHighSpeed != 1000 || readerCalls.Load() != 1 {
		t.Fatalf("poll 1: speed=%d calls=%d, want 1000/1", poll1.IfHighSpeed, readerCalls.Load())
	}

	// Same-oper RTM_NEWLINK (e.g. link speed renegotiated 1G -> 10G while staying UP).
	speed.Store(10000)
	subMu.Lock()
	ch := updateCh
	subMu.Unlock()
	ch <- netlink.LinkUpdate{Link: member}

	if !waitUntil(t, 2*time.Second, func() bool {
		row := findIfDataByIndex19513(t, d.buildSNMPIfData(tracker), 5)
		return row.IfHighSpeed == 10000
	}) {
		t.Fatalf("monitorLinkState event did not invalidate cached speed (calls=%d)", readerCalls.Load())
	}

	// HA RG transition via recordSNMPRethRGTransition invalidates owning member speed.
	callsBeforeRG := readerCalls.Load()
	speed.Store(25000)
	d.recordSNMPRethRGTransition(1, true)
	rows := d.buildSNMPIfData(tracker)
	memberRow := findIfDataByIndex19513(t, rows, 5)
	rethRow := findIfDataByIndex19513(t, rows, snmpRethIndexBase)
	if memberRow.IfHighSpeed != 25000 || rethRow.IfHighSpeed != 25000 {
		t.Fatalf("post-RG-transition speeds: member=%d reth=%d, want 25000/25000",
			memberRow.IfHighSpeed, rethRow.IfHighSpeed)
	}
	if readerCalls.Load() != callsBeforeRG+1 {
		t.Fatalf("post-RG-transition reader calls = %d, want %d", readerCalls.Load(), callsBeforeRG+1)
	}
}

// TestSNMPSpeedCacheLinkTypeFilteringAndVLANInheritance19512 verifies that
// virtual non-physical link types (lo, vrf, xfrm, gre, veth, bridge, dummy)
// never trigger ethtool queries and VLAN/QinQ sub-interfaces inherit their
// parent's cached speed with zero extra ethtool queries.
func TestSNMPSpeedCacheLinkTypeFilteringAndVLANInheritance19512(t *testing.T) {
	prevLister, prevSpeed := snmpLinkLister, snmpLinkSpeedReader
	t.Cleanup(func() {
		snmpLinkLister, snmpLinkSpeedReader = prevLister, prevSpeed
	})

	links := []netlink.Link{
		&netlink.Device{LinkAttrs: netlink.LinkAttrs{Index: 1, Name: "lo", Flags: net.FlagUp, OperState: netlink.OperUnknown}},
		&netlink.Device{LinkAttrs: netlink.LinkAttrs{Index: 5, Name: "ge-0-0-0", Flags: net.FlagUp, OperState: netlink.OperUp}},
		&netlink.Vlan{LinkAttrs: netlink.LinkAttrs{Index: 12, Name: "ge-0-0-0.100", ParentIndex: 5, Flags: net.FlagUp, OperState: netlink.OperUp}},
		&netlink.Vlan{LinkAttrs: netlink.LinkAttrs{Index: 13, Name: "ge-0-0-0.100.200", ParentIndex: 12, Flags: net.FlagUp, OperState: netlink.OperUp}},
		&netlink.Bond{LinkAttrs: netlink.LinkAttrs{Index: 8, Name: "ae0", Flags: net.FlagUp, OperState: netlink.OperUp}},
		&netlink.Vrf{LinkAttrs: netlink.LinkAttrs{Index: 20, Name: "vrf-mgmt", Flags: net.FlagUp, OperState: netlink.OperUp}},
		&netlink.Xfrmi{LinkAttrs: netlink.LinkAttrs{Index: 21, Name: "st0.0", Flags: net.FlagUp, OperState: netlink.OperUnknown}},
		&netlink.Gretun{LinkAttrs: netlink.LinkAttrs{Index: 22, Name: "gr-0-0-0", Flags: net.FlagUp, OperState: netlink.OperUnknown}},
		&netlink.Veth{LinkAttrs: netlink.LinkAttrs{Index: 23, Name: "veth0", Flags: net.FlagUp, OperState: netlink.OperUp}},
		&netlink.Bridge{LinkAttrs: netlink.LinkAttrs{Index: 24, Name: "br0", Flags: net.FlagUp, OperState: netlink.OperUp}},
		&netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Index: 25, Name: "dummy0", Flags: net.FlagUp, OperState: netlink.OperUnknown}},
		&netlink.Vlan{LinkAttrs: netlink.LinkAttrs{Index: 26, Name: "veth0.10", ParentIndex: 23, Flags: net.FlagUp, OperState: netlink.OperUp}},
	}
	snmpLinkLister = func() ([]netlink.Link, error) { return links, nil }

	parentSpeed := uint32(25000)
	var queried [][]int
	snmpLinkSpeedReader = func(in []netlink.Link) map[int]uint32 {
		batch := make([]int, 0, len(in))
		out := make(map[int]uint32, len(in))
		for _, l := range in {
			idx := l.Attrs().Index
			batch = append(batch, idx)
			switch idx {
			case 5:
				out[idx] = parentSpeed
			case 8:
				out[idx] = 20000
			}
		}
		queried = append(queried, batch)
		return out
	}

	d := &Daemon{}
	cache := newSNMPLinkSpeedCache(5 * time.Second)
	t.Cleanup(cache.close)
	d.snmpSpeedCache.Store(cache)

	rows := d.buildSNMPIfData(newLastChangeTracker(time.Now()))
	if len(queried) != 1 || len(queried[0]) != 2 || queried[0][0] != 5 || queried[0][1] != 8 {
		t.Fatalf("queried link indexes = %v, want [[5 8]] (only physical NIC + bond)", queried)
	}
	for _, tc := range []struct {
		idx       int
		wantHigh  uint32
		wantSpeed uint32
	}{
		{1, 0, 0},
		{5, 25000, ^uint32(0)},
		{12, 25000, ^uint32(0)}, // VLAN inherits parent
		{13, 25000, ^uint32(0)}, // QinQ inherits root parent
		{8, 20000, ^uint32(0)},
		{20, 0, 0},
		{21, 0, 0},
		{22, 0, 0},
		{23, 0, 0},
		{24, 0, 0},
		{25, 0, 0},
		{26, 0, 0}, // VLAN on veth stays 0
	} {
		row := findIfDataByIndex19513(t, rows, tc.idx)
		if row.IfHighSpeed != tc.wantHigh || row.IfSpeed != tc.wantSpeed {
			t.Errorf("ifIndex %d: speed=%d/%d, want %d/%d",
				tc.idx, row.IfSpeed, row.IfHighSpeed, tc.wantSpeed, tc.wantHigh)
		}
	}

	// Invalidating parent idx 5 refreshes ONLY idx 5 and propagates to both VLANs.
	parentSpeed = 10000
	cache.invalidate(5)
	rows = d.buildSNMPIfData(newLastChangeTracker(time.Now()))
	if len(queried) != 2 || len(queried[1]) != 1 || queried[1][0] != 5 {
		t.Fatalf("after parent invalidation queried = %v, want second batch [5]", queried)
	}
	for _, idx := range []int{5, 12, 13} {
		if row := findIfDataByIndex19513(t, rows, idx); row.IfHighSpeed != 10000 {
			t.Errorf("ifIndex %d after parent refresh: ifHighSpeed=%d, want 10000", idx, row.IfHighSpeed)
		}
	}
}

type fakeEthtoolConn19512 struct {
	query  func(ifIndex int) (uint32, error)
	closed atomic.Int32
}

func (f *fakeEthtoolConn19512) QuerySpeed(ifIndex int) (uint32, error) {
	return f.query(ifIndex)
}

func (f *fakeEthtoolConn19512) Close() error {
	f.closed.Add(1)
	return nil
}

// TestEthtoolSpeedClientReusePerLinkErrorAndRedial19512 verifies persistent
// genetlink connection reuse, non-redial on ANY kernel NLMSG_ERROR reply
// (including non-whitelisted driver errors like EIO and EBUSY so subsequent
// NICs are never blacked out), automatic single redial + retry on real
// socket/syscall transport errors (*os.SyscallError), and no bogus-0 caching
// on dial failure.
func TestEthtoolSpeedClientReusePerLinkErrorAndRedial19512(t *testing.T) {
	var dialCalls atomic.Int32
	var conns []*fakeEthtoolConn19512
	failTransportOnce := atomic.Bool{}

	client := newEthtoolSpeedClient(func() (ethtoolConn, error) {
		dialCalls.Add(1)
		fc := &fakeEthtoolConn19512{
			query: func(ifIndex int) (uint32, error) {
				switch ifIndex {
				case 5:
					if failTransportOnce.CompareAndSwap(true, false) {
						return 0, &nl.OpError{
							Op:  "send",
							Err: &os.SyscallError{Syscall: "sendmsg", Err: unix.EPIPE},
						}
					}
					return 10000, nil
				case 6:
					return 0, &nl.OpError{Op: "receive", Err: unix.EOPNOTSUPP}
				case 7:
					return 0, errEthtoolSpeedOmitted
				case 8:
					return 0, &nl.OpError{Op: "receive", Err: unix.EIO}
				case 9:
					return 0, &nl.OpError{Op: "receive", Err: unix.EBUSY}
				case 10:
					return 25000, nil
				default:
					return 0, &nl.OpError{Op: "receive", Err: unix.ENODEV}
				}
			},
		}
		conns = append(conns, fc)
		return fc, nil
	})
	defer client.close()

	links := []netlink.Link{
		&netlink.Device{LinkAttrs: netlink.LinkAttrs{Index: 5, Name: "ge-0-0-0"}},
		&netlink.Device{LinkAttrs: netlink.LinkAttrs{Index: 6, Name: "ge-0-0-1"}},
		&netlink.Device{LinkAttrs: netlink.LinkAttrs{Index: 7, Name: "ge-0-0-2"}},
		&netlink.Device{LinkAttrs: netlink.LinkAttrs{Index: 8, Name: "ge-0-0-3"}},
		&netlink.Device{LinkAttrs: netlink.LinkAttrs{Index: 9, Name: "ge-0-0-4"}},
		&netlink.Device{LinkAttrs: netlink.LinkAttrs{Index: 10, Name: "ge-0-0-5"}},
	}

	// 1. Two consecutive reads reuse ONE socket despite EOPNOTSUPP, omitted,
	// EIO, and EBUSY kernel NLMSG_ERROR replies, and still return idx 10=25000.
	speeds1, queried1 := client.readQueryables(links)
	speeds2, queried2 := client.readQueryables(links)
	if dialCalls.Load() != 1 {
		t.Fatalf("dialCalls after 2 reads with kernel NLMSG_ERRORs = %d, want 1 (socket reused)", dialCalls.Load())
	}
	if speeds1[5] != 10000 || speeds2[5] != 10000 || speeds1[10] != 25000 || speeds2[10] != 25000 {
		t.Fatalf("speeds = %v / %v, want idx 5=10000 and idx 10=25000 (no blackout after EIO/EBUSY)", speeds1, speeds2)
	}
	for _, idx := range []int{5, 6, 7, 8, 9, 10} {
		if !queried1[idx] || !queried2[idx] {
			t.Fatalf("per-link queried[%d] = %v/%v, want true/true", idx, queried1[idx], queried2[idx])
		}
	}

	// 2. Socket/syscall transport error (*os.SyscallError EPIPE) closes broken
	// conn, redials once, retries idx 5, and succeeds for all links.
	failTransportOnce.Store(true)
	speeds3, queried3 := client.readQueryables(links)
	if dialCalls.Load() != 2 {
		t.Fatalf("dialCalls after EPIPE transport error = %d, want 2 (redialed once)", dialCalls.Load())
	}
	if conns[0].closed.Load() != 1 {
		t.Fatalf("broken conn Close count = %d, want 1", conns[0].closed.Load())
	}
	if speeds3[5] != 10000 || speeds3[10] != 25000 || !queried3[5] || !queried3[10] {
		t.Fatalf("after redial speeds=%v queried=%v, want idx 5=10000 and idx 10=25000", speeds3, queried3)
	}

	// 3. Dial failure must NOT mark links as queried (so cache does not pin bogus 0).
	client2 := newEthtoolSpeedClient(func() (ethtoolConn, error) {
		return nil, errors.New("genetlink unavailable")
	})
	cache2 := newSNMPLinkSpeedCache(5 * time.Second)
	cache2.client = client2
	t.Cleanup(cache2.close)
	_ = cache2.read(links, nil)
	cache2.mu.Lock()
	cachedCount := len(cache2.entries)
	cache2.mu.Unlock()
	if cachedCount != 0 {
		t.Fatalf("dial failure cached %d bogus zero entries, want 0", cachedCount)
	}

	// 4. close() closes the active conn cleanly.
	client.close()
	if conns[1].closed.Load() != 1 {
		t.Fatalf("active conn Close count after client.close() = %d, want 1", conns[1].closed.Load())
	}
}

// TestSNMPSpeedCacheBondSlaveEventInvalidatesMasterAndVLAN19512 verifies that
// a monitorLinkState event arriving for a bond slave (MasterIndex > 0)
// invalidates the bond master's cached aggregate speed and propagates the
// refreshed speed to child VLANs on the bond immediately without waiting for TTL.
func TestSNMPSpeedCacheBondSlaveEventInvalidatesMasterAndVLAN19512(t *testing.T) {
	prevLister, prevSpeed := snmpLinkLister, snmpLinkSpeedReader
	t.Cleanup(func() {
		snmpLinkLister, snmpLinkSpeedReader = prevLister, prevSpeed
	})

	slave := &netlink.Device{LinkAttrs: netlink.LinkAttrs{
		Index: 5, Name: "ge-0-0-0", MasterIndex: 8, Flags: net.FlagUp, OperState: netlink.OperUp,
	}}
	bond := &netlink.Bond{LinkAttrs: netlink.LinkAttrs{
		Index: 8, Name: "ae0", Flags: net.FlagUp, OperState: netlink.OperUp,
	}}
	vlan := &netlink.Vlan{LinkAttrs: netlink.LinkAttrs{
		Index: 12, Name: "ae0.100", ParentIndex: 8, Flags: net.FlagUp, OperState: netlink.OperUp,
	}}
	allLinks := func() ([]netlink.Link, error) { return []netlink.Link{slave, bond, vlan}, nil }
	snmpLinkLister = allLinks

	var bondSpeed atomic.Uint32
	bondSpeed.Store(20000)
	snmpLinkSpeedReader = func(in []netlink.Link) map[int]uint32 {
		out := make(map[int]uint32, len(in))
		for _, l := range in {
			switch l.Attrs().Index {
			case 5:
				out[5] = 10000
			case 8:
				out[8] = bondSpeed.Load()
			}
		}
		return out
	}

	var subMu sync.Mutex
	var updateCh chan<- netlink.LinkUpdate
	seeded := make(chan struct{}, 1)

	rec := &snmpServeRecorder{}
	d := newSNMPReconcileDaemon(t, rec.serve)
	d.linkStateList = func() ([]netlink.Link, error) {
		select {
		case seeded <- struct{}{}:
		default:
		}
		return allLinks()
	}
	d.linkStateSubscribe = func(ch chan<- netlink.LinkUpdate, done <-chan struct{}, _ func(error)) error {
		subMu.Lock()
		updateCh = ch
		subMu.Unlock()
		go func() {
			defer close(ch)
			<-done
		}()
		return nil
	}

	if err := d.applyConfigLocked(context.Background(), snmpEnabledConfig()); err != nil {
		t.Fatalf("applyConfigLocked: %v", err)
	}
	select {
	case <-seeded:
	case <-time.After(2 * time.Second):
		t.Fatal("monitorLinkState did not run initial seed")
	}

	tracker := d.snmpLastChange.Load()
	rows := d.buildSNMPIfData(tracker)
	if got := findIfDataByIndex19513(t, rows, 8); got.IfHighSpeed != 20000 {
		t.Fatalf("initial bond speed = %d, want 20000", got.IfHighSpeed)
	}
	if got := findIfDataByIndex19513(t, rows, 12); got.IfHighSpeed != 20000 {
		t.Fatalf("initial bond VLAN speed = %d, want 20000", got.IfHighSpeed)
	}

	// Slave link drops: kernel emits RTM_NEWLINK for slave (Index=5, MasterIndex=8)
	// only, while bond aggregate speed drops from 20G to 10G.
	bondSpeed.Store(10000)
	slaveDown := &netlink.Device{LinkAttrs: netlink.LinkAttrs{
		Index: 5, Name: "ge-0-0-0", MasterIndex: 8, Flags: net.FlagUp, OperState: netlink.OperDown,
	}}
	subMu.Lock()
	ch := updateCh
	subMu.Unlock()
	ch <- netlink.LinkUpdate{Link: slaveDown}

	if !waitUntil(t, 2*time.Second, func() bool {
		r := d.buildSNMPIfData(tracker)
		return findIfDataByIndex19513(t, r, 8).IfHighSpeed == 10000 &&
			findIfDataByIndex19513(t, r, 12).IfHighSpeed == 10000
	}) {
		t.Fatal("bond slave event with MasterIndex=8 did not invalidate bond and child VLAN cached speed")
	}
}

// TestSNMPSpeedCacheInFlightInvalidationDoesNotCacheStaleValue19512 proves
// that an invalidation arriving while an ethtool fetch is in flight prevents
// the completing stale fetch from populating the cache.
func TestSNMPSpeedCacheInFlightInvalidationDoesNotCacheStaleValue19512(t *testing.T) {
	cache := newSNMPLinkSpeedCache(5 * time.Second)
	t.Cleanup(cache.close)

	links := []netlink.Link{
		&netlink.Device{LinkAttrs: netlink.LinkAttrs{Index: 5, Name: "ge-0-0-0"}},
	}

	entered := make(chan struct{})
	release := make(chan struct{})
	var calls atomic.Int32
	reader := func(in []netlink.Link) map[int]uint32 {
		if calls.Add(1) == 1 {
			close(entered)
			<-release
			return map[int]uint32{5: 1000} // stale pre-flap speed
		}
		return map[int]uint32{5: 25000} // fresh post-flap speed
	}

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		_ = cache.read(links, reader)
	}()

	<-entered
	cache.invalidate(5)
	close(release)
	wg.Wait()

	got := cache.read(links, reader)
	if got[5] != 25000 {
		t.Fatalf("post-in-flight-invalidation speed = %d, want fresh 25000 (stale value was cached)", got[5])
	}
	if calls.Load() != 2 {
		t.Fatalf("reader calls = %d, want 2", calls.Load())
	}
}

// TestSNMPSpeedCacheConcurrentRace19512 hammers concurrent read, invalidate,
// and invalidateAll calls under -race to verify lock ordering and generation
// counter safety.
func TestSNMPSpeedCacheConcurrentRace19512(t *testing.T) {
	cache := newSNMPLinkSpeedCache(20 * time.Millisecond)
	t.Cleanup(cache.close)

	links := []netlink.Link{
		&netlink.Device{LinkAttrs: netlink.LinkAttrs{Index: 5, Name: "ge-0-0-0"}},
		&netlink.Vlan{LinkAttrs: netlink.LinkAttrs{Index: 12, Name: "ge-0-0-0.100", ParentIndex: 5}},
		&netlink.Device{LinkAttrs: netlink.LinkAttrs{Index: 6, Name: "ge-0-0-1"}},
		&netlink.Vrf{LinkAttrs: netlink.LinkAttrs{Index: 20, Name: "vrf-mgmt"}},
	}
	reader := func(in []netlink.Link) map[int]uint32 {
		out := make(map[int]uint32, len(in))
		for _, l := range in {
			out[l.Attrs().Index] = 10000
		}
		return out
	}

	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()

	var wg sync.WaitGroup
	for g := 0; g < 4; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; ctx.Err() == nil && i < 200; i++ {
				speeds := cache.read(links, reader)
				if speeds[5] != 10000 || speeds[12] != 10000 || speeds[6] != 10000 || speeds[20] != 0 {
					t.Errorf("worker %d unexpected speeds: %v", id, speeds)
					return
				}
				switch i % 5 {
				case 0:
					cache.invalidate(5)
				case 1:
					cache.invalidate(6)
				case 2:
					cache.invalidateAll()
				}
			}
		}(g)
	}
	wg.Wait()
}
