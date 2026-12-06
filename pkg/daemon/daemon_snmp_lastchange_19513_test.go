package daemon

import (
	"context"
	"errors"
	"net"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vishvananda/netlink"

	"github.com/psaab/xpf/pkg/cluster"
	"github.com/psaab/xpf/pkg/snmp"
)

func findIfDataByIndex19513(t *testing.T, rows []snmp.IfData, index int) snmp.IfData {
	t.Helper()
	for _, r := range rows {
		if r.IfIndex == index {
			return r
		}
	}
	t.Fatalf("ifIndex %d not found in %+v", index, rows)
	return snmp.IfData{}
}

// buildSNMPv2cGetSysUpTimeAndIfLastChange19513 builds an SNMPv2c GET request
// for [sysUpTime.0 (1.3.6.1.2.1.1.3.0), ifLastChange.<ifIndex> (1.3.6.1.2.1.2.2.1.9.<ifIndex>)].
func buildSNMPv2cGetSysUpTimeAndIfLastChange19513(community string, reqID byte, ifIndex byte) []byte {
	sysUpTimeOID := snmpTestTLV11427(0x06, []byte{0x2b, 0x06, 0x01, 0x02, 0x01, 0x01, 0x03, 0x00})
	vb1 := snmpTestTLV11427(0x30, append(sysUpTimeOID, 0x05, 0x00))
	ifLastChangeOID := snmpTestTLV11427(0x06, []byte{0x2b, 0x06, 0x01, 0x02, 0x01, 0x02, 0x02, 0x01, 0x09, ifIndex})
	vb2 := snmpTestTLV11427(0x30, append(ifLastChangeOID, 0x05, 0x00))
	varBindList := snmpTestTLV11427(0x30, append(vb1, vb2...))
	pduBody := append([]byte{0x02, 0x01, reqID, 0x02, 0x01, 0x00, 0x02, 0x01, 0x00}, varBindList...)
	pdu := snmpTestTLV11427(0xa0, pduBody)
	msgBody := append([]byte{0x02, 0x01, 0x01}, snmpTestTLV11427(0x04, []byte(community))...)
	msgBody = append(msgBody, pdu...)
	return snmpTestTLV11427(0x30, msgBody)
}

// readBER19513 decodes one BER TLV (short-form or 1-byte long-form length).
func readBER19513(t *testing.T, data []byte) (tag byte, val, rest []byte) {
	t.Helper()
	if len(data) < 2 {
		t.Fatalf("truncated BER TLV: %x", data)
	}
	tag = data[0]
	l := int(data[1])
	hdr := 2
	if l&0x80 != 0 {
		nBytes := l & 0x7f
		if nBytes == 0 || len(data) < 2+nBytes {
			t.Fatalf("unsupported BER length in %x", data)
		}
		l = 0
		for i := 0; i < nBytes; i++ {
			l = (l << 8) | int(data[2+i])
		}
		hdr = 2 + nBytes
	}
	if len(data) < hdr+l {
		t.Fatalf("truncated BER value (need %d, have %d): %x", hdr+l, len(data), data)
	}
	return tag, data[hdr : hdr+l], data[hdr+l:]
}

// parseSNMPv2cTimeTicksPair19513 parses a 2-varbind SNMPv2c GetResponse and
// returns (sysUpTime, ifLastChange).
func parseSNMPv2cTimeTicksPair19513(t *testing.T, pkt []byte) (sysUpTime, ifLastChange uint32) {
	t.Helper()
	tag, msgBody, _ := readBER19513(t, pkt)
	if tag != 0x30 {
		t.Fatalf("outer tag = 0x%x, want 0x30", tag)
	}
	_, _, rest := readBER19513(t, msgBody) // version
	_, _, rest = readBER19513(t, rest)     // community
	pduTag, pduBody, _ := readBER19513(t, rest)
	if pduTag != 0xa2 {
		t.Fatalf("PDU tag = 0x%x, want 0xa2 (GetResponse)", pduTag)
	}
	_, _, rest = readBER19513(t, pduBody) // request-id
	_, errStatus, rest := readBER19513(t, rest)
	if len(errStatus) != 1 || errStatus[0] != 0 {
		t.Fatalf("GetResponse error-status = %x, want 0", errStatus)
	}
	_, _, rest = readBER19513(t, rest) // error-index
	vbListTag, vbList, _ := readBER19513(t, rest)
	if vbListTag != 0x30 {
		t.Fatalf("varbind list tag = 0x%x, want 0x30", vbListTag)
	}
	decodeTicks := func(b []byte) uint32 {
		var v uint32
		for _, c := range b {
			v = (v << 8) | uint32(c)
		}
		return v
	}
	var vals []uint32
	for len(vbList) > 0 {
		_, vb, next := readBER19513(t, vbList)
		vbList = next
		_, _, valRest := readBER19513(t, vb) // OID
		vTag, vBytes, _ := readBER19513(t, valRest)
		if vTag != 0x43 {
			t.Fatalf("varbind tag = 0x%x, want 0x43 (TimeTicks)", vTag)
		}
		vals = append(vals, decodeTicks(vBytes))
	}
	if len(vals) != 2 {
		t.Fatalf("got %d TimeTicks varbinds, want 2: %v", len(vals), vals)
	}
	return vals[0], vals[1]
}

// TestIfLastChangeAnchoredToAgentSysUpTimeDay2AndVRFRebind19513 pins #19513
// acceptance criterion (a): ifLastChange is anchored to the running agent's
// StartTime() (the sysUpTime.0 monotonic clock) across both day-2 enable and
// management-VRF rebind restarts, so 0 <= ifLastChange <= sysUpTime ALWAYS
// holds and stale pre-restart timestamps never leak across agent restarts.
func TestIfLastChangeAnchoredToAgentSysUpTimeDay2AndVRFRebind19513(t *testing.T) {
	prevLister, prevSpeed := snmpLinkLister, snmpLinkSpeedReader
	t.Cleanup(func() {
		snmpLinkLister, snmpLinkSpeedReader = prevLister, prevSpeed
	})
	snmpLinkSpeedReader = func([]netlink.Link) map[int]uint32 { return nil }

	var linkMu sync.Mutex
	linkUp := true
	currentLinks := func() ([]netlink.Link, error) {
		linkMu.Lock()
		up := linkUp
		linkMu.Unlock()
		return []netlink.Link{linkFor(42, "ge-0-0-1", up)}, nil
	}
	snmpLinkLister = currentLinks

	// Simulate a daemon process that has already been running for an hour and
	// whose legacy package-level tracker holds a stale non-zero timestamp.
	snmpLastChangeTracker.mu.Lock()
	snmpLastChangeTracker.epoch = time.Now().Add(-time.Hour)
	snmpLastChangeTracker.prevOper[42] = 1
	snmpLastChangeTracker.changed[42] = 123456
	snmpLastChangeTracker.mu.Unlock()
	t.Cleanup(resetSNMPLastChangeForTest)

	// --- Part 1: Day-2 SNMP enable ---
	rec := &snmpServeRecorder{}
	d := newSNMPReconcileDaemon(t, rec.serve)
	d.linkStateList = currentLinks

	if err := d.applyConfigLocked(context.Background(), snmpEnabledConfig()); err != nil {
		t.Fatalf("applyConfigLocked(day-2 enable): %v", err)
	}
	tracker1 := d.snmpLastChange.Load()
	if d.snmpAgent == nil || tracker1 == nil {
		t.Fatal("day-2 enable did not initialize snmpAgent and per-agent snmpLastChange tracker")
	}
	if !tracker1.epoch.Equal(d.snmpAgent.StartTime()) {
		t.Fatalf("tracker epoch %v != agent StartTime %v", tracker1.epoch, d.snmpAgent.StartTime())
	}

	// Pre-start state must read 0 per RFC 2863 (no leak from stale package tracker).
	first := findIfDataByIndex19513(t, d.buildSNMPIfData(tracker1), 42)
	if first.LastChange != 0 {
		t.Fatalf("day-2 first poll ifLastChange = %d, want 0 (RFC 2863 pre-init state)", first.LastChange)
	}

	// Advance past agent start, flip link down, and confirm 0 < ifLastChange <= sysUpTime.
	time.Sleep(40 * time.Millisecond)
	linkMu.Lock()
	linkUp = false
	linkMu.Unlock()

	afterFlip := findIfDataByIndex19513(t, d.buildSNMPIfData(tracker1), 42)
	upTime1 := d.snmpAgent.SysUpTime()
	if afterFlip.LastChange == 0 {
		t.Fatalf("day-2 after link transition ifLastChange = 0, want > 0 (sysUpTime=%d)", upTime1)
	}
	if afterFlip.LastChange > upTime1 {
		t.Fatalf("day-2 clock inversion: ifLastChange (%d) > sysUpTime (%d)", afterFlip.LastChange, upTime1)
	}
	// Must be agent-relative (~4 ticks), nowhere near the 1-hour process clock (360000 ticks).
	if afterFlip.LastChange > 5000 {
		t.Fatalf("day-2 ifLastChange (%d) used stale process clock instead of agent StartTime (sysUpTime=%d)",
			afterFlip.LastChange, upTime1)
	}

	// Advance agent 1 well ahead of agent 2's upcoming transition for clean separation.
	time.Sleep(250 * time.Millisecond)
	linkMu.Lock()
	linkUp = true
	linkMu.Unlock()
	agent1Later := findIfDataByIndex19513(t, d.buildSNMPIfData(tracker1), 42)
	if agent1Later.LastChange <= afterFlip.LastChange {
		t.Fatalf("agent 1 second transition did not advance ifLastChange: %d -> %d",
			afterFlip.LastChange, agent1Later.LastChange)
	}
	firstAgent := d.snmpAgent
	agent1LastChange := agent1Later.LastChange

	// --- Part 2: Management-VRF rebind restart ---
	// Adding a management interface triggers teardownSNMPLocked + startSNMPLocked.
	d.linkByNameFn = func(name string) (netlink.Link, error) {
		return nil, netlink.LinkNotFoundError{}
	}
	if err := d.applyConfigLocked(context.Background(), snmpEnabledConfigWithMgmtInterface11740(true)); err != nil {
		t.Fatalf("applyConfigLocked(VRF rebind): %v", err)
	}
	tracker2 := d.snmpLastChange.Load()
	if d.snmpAgent == nil || d.snmpAgent == firstAgent || tracker2 == nil || tracker2 == tracker1 {
		t.Fatal("VRF rebind did not create a fresh SNMP agent and tracker")
	}
	if !tracker2.epoch.Equal(d.snmpAgent.StartTime()) {
		t.Fatalf("rebound tracker epoch %v != new agent StartTime %v",
			tracker2.epoch, d.snmpAgent.StartTime())
	}
	if !d.snmpAgent.StartTime().After(firstAgent.StartTime()) {
		t.Fatalf("new agent StartTime %v not after first agent StartTime %v",
			d.snmpAgent.StartTime(), firstAgent.StartTime())
	}

	// Immediately after VRF-rebind restart, pre-restart ifLastChange MUST NOT survive.
	reboundFirst := findIfDataByIndex19513(t, d.buildSNMPIfData(tracker2), 42)
	if reboundFirst.LastChange != 0 {
		t.Fatalf("post-VRF-rebind initial ifLastChange = %d, want 0 (pre-restart timestamp leaked)",
			reboundFirst.LastChange)
	}

	// Transition shortly after agent 2 starts: must satisfy 0 < ifLastChange <= sysUpTime
	// and be strictly smaller than agent 1's timestamp (re-anchored to agent 2's clock).
	time.Sleep(30 * time.Millisecond)
	linkMu.Lock()
	linkUp = false
	linkMu.Unlock()

	reboundAfter := findIfDataByIndex19513(t, d.buildSNMPIfData(tracker2), 42)
	upTime2 := d.snmpAgent.SysUpTime()
	if reboundAfter.LastChange == 0 {
		t.Fatalf("post-VRF-rebind transition ifLastChange = 0, want > 0 (sysUpTime=%d)", upTime2)
	}
	if reboundAfter.LastChange > upTime2 {
		t.Fatalf("post-VRF-rebind clock inversion: ifLastChange (%d) > sysUpTime (%d)",
			reboundAfter.LastChange, upTime2)
	}
	if reboundAfter.LastChange >= agent1LastChange {
		t.Fatalf("post-VRF-rebind ifLastChange (%d) >= pre-restart agent1 ifLastChange (%d); clock not re-anchored",
			reboundAfter.LastChange, agent1LastChange)
	}
}

// TestIfLastChangeAdvancesOnBetweenPollFlap19513 pins #19513 acceptance
// criterion (b): an up->down->up link flap completing entirely between two
// SNMP polls advances ifLastChange to the transition time (not 0 and not poll
// time), even when NO SNMP trap groups are configured.
func TestIfLastChangeAdvancesOnBetweenPollFlap19513(t *testing.T) {
	prevLister, prevSpeed := snmpLinkLister, snmpLinkSpeedReader
	t.Cleanup(func() {
		snmpLinkLister, snmpLinkSpeedReader = prevLister, prevSpeed
	})
	snmpLinkSpeedReader = func([]netlink.Link) map[int]uint32 { return nil }

	// Kernel reports idx 42 UP on both Poll 1 and Poll 2.
	upLinks := func() ([]netlink.Link, error) {
		return []netlink.Link{linkFor(42, "ge-0-0-1", true)}, nil
	}
	snmpLinkLister = upLinks

	var subMu sync.Mutex
	var updateCh chan<- netlink.LinkUpdate
	subscribed := make(chan struct{}, 1)
	seeded := make(chan struct{}, 1)

	rec := &snmpServeRecorder{}
	d := newSNMPReconcileDaemon(t, rec.serve)
	d.linkStateList = func() ([]netlink.Link, error) {
		select {
		case seeded <- struct{}{}:
		default:
		}
		return upLinks()
	}
	d.linkStateSubscribe = func(ch chan<- netlink.LinkUpdate, done <-chan struct{}, _ func(error)) error {
		subMu.Lock()
		updateCh = ch
		subMu.Unlock()
		select {
		case subscribed <- struct{}{}:
		default:
		}
		go func() {
			defer close(ch)
			<-done
		}()
		return nil
	}

	// Community-only config: ZERO trap groups configured.
	if err := d.applyConfigLocked(context.Background(), snmpEnabledConfig()); err != nil {
		t.Fatalf("applyConfigLocked(enable, community-only): %v", err)
	}
	select {
	case <-subscribed:
	case <-time.After(2 * time.Second):
		t.Fatal("link-state monitor did not subscribe without trap groups")
	}
	select {
	case <-seeded:
	case <-time.After(2 * time.Second):
		t.Fatal("link-state monitor did not run initial seed")
	}

	tracker := d.snmpLastChange.Load()
	// Poll 1: interface is UP, never changed since agent start -> 0.
	poll1 := findIfDataByIndex19513(t, d.buildSNMPIfData(tracker), 42)
	if poll1.OperStatus != 1 || poll1.LastChange != 0 {
		t.Fatalf("poll 1: oper=%d lastChange=%d, want oper=1 lastChange=0", poll1.OperStatus, poll1.LastChange)
	}

	// Wait so the flap happens at non-zero agent uptime, then stream UP->DOWN->UP
	// between polls with NO SNMP poll during the flap.
	time.Sleep(30 * time.Millisecond)
	subMu.Lock()
	ch := updateCh
	subMu.Unlock()
	ch <- netlink.LinkUpdate{Link: linkFor(42, "ge-0-0-1", false)}
	time.Sleep(20 * time.Millisecond)
	ch <- netlink.LinkUpdate{Link: linkFor(42, "ge-0-0-1", true)}

	// Wait until the monitor has processed the up->down->up sequence (tracker
	// back at oper=1 with non-zero changed timestamp).
	ok := waitUntil(t, 2*time.Second, func() bool {
		tracker.mu.Lock()
		defer tracker.mu.Unlock()
		return tracker.prevOper[42] == 1 && tracker.changed[42] > 0
	})
	if !ok {
		t.Fatal("monitorLinkState did not record between-poll up->down->up flap in snmpLastChange")
	}
	flapRecordedAt := d.snmpAgent.SysUpTime()

	// Wait clearly past the flap before Poll 2 so poll time > transition time.
	time.Sleep(40 * time.Millisecond)

	poll2 := findIfDataByIndex19513(t, d.buildSNMPIfData(tracker), 42)
	poll2Uptime := d.snmpAgent.SysUpTime()
	if poll2.OperStatus != 1 {
		t.Fatalf("poll 2: oper=%d, want 1", poll2.OperStatus)
	}
	if poll2.LastChange == 0 {
		t.Fatal("poll 2: ifLastChange stayed 0 after between-poll up->down->up flap")
	}
	if poll2.LastChange > flapRecordedAt {
		t.Fatalf("poll 2: ifLastChange (%d) > flap completion uptime (%d); stamped at poll time instead of event time",
			poll2.LastChange, flapRecordedAt)
	}
	if poll2.LastChange > poll2Uptime {
		t.Fatalf("poll 2: clock inversion ifLastChange (%d) > sysUpTime (%d)", poll2.LastChange, poll2Uptime)
	}

	// Subsequent poll with no further flap must preserve the exact same ifLastChange.
	time.Sleep(20 * time.Millisecond)
	poll3 := findIfDataByIndex19513(t, d.buildSNMPIfData(tracker), 42)
	if poll3.LastChange != poll2.LastChange {
		t.Fatalf("poll 3: ifLastChange drifted without transition: %d -> %d", poll2.LastChange, poll3.LastChange)
	}
}

// TestIfLastChangeTransitionBeforeFirstPoll19513 verifies that a transition
// occurring AFTER agent start (and initial monitor seed) but BEFORE the very
// first SNMP poll is stamped with its transition TimeTicks rather than being
// silently absorbed as 0 by lazy poll-time seeding.
func TestIfLastChangeTransitionBeforeFirstPoll19513(t *testing.T) {
	prevLister, prevSpeed := snmpLinkLister, snmpLinkSpeedReader
	t.Cleanup(func() {
		snmpLinkLister, snmpLinkSpeedReader = prevLister, prevSpeed
	})
	snmpLinkSpeedReader = func([]netlink.Link) map[int]uint32 { return nil }

	var linkMu sync.Mutex
	linkUp := true
	currentLinks := func() ([]netlink.Link, error) {
		linkMu.Lock()
		up := linkUp
		linkMu.Unlock()
		return []netlink.Link{linkFor(42, "ge-0-0-1", up)}, nil
	}
	snmpLinkLister = currentLinks

	var subMu sync.Mutex
	var updateCh chan<- netlink.LinkUpdate
	seeded := make(chan struct{}, 1)

	rec := &snmpServeRecorder{}
	d := newSNMPReconcileDaemon(t, rec.serve)
	d.linkStateList = func() ([]netlink.Link, error) {
		links, err := currentLinks()
		select {
		case seeded <- struct{}{}:
		default:
		}
		return links, err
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
		t.Fatal("initial seed did not run")
	}
	tracker := d.snmpLastChange.Load()
	if !waitUntil(t, 2*time.Second, func() bool {
		tracker.mu.Lock()
		defer tracker.mu.Unlock()
		return tracker.prevOper[42] == 1
	}) {
		t.Fatal("initial seed did not record idx 42 oper=1")
	}

	// Transition happens BEFORE any SNMP poll occurs.
	time.Sleep(30 * time.Millisecond)
	linkMu.Lock()
	linkUp = false
	linkMu.Unlock()
	subMu.Lock()
	ch := updateCh
	subMu.Unlock()
	ch <- netlink.LinkUpdate{Link: linkFor(42, "ge-0-0-1", false)}

	if !waitUntil(t, 2*time.Second, func() bool {
		tracker.mu.Lock()
		defer tracker.mu.Unlock()
		return tracker.prevOper[42] == 2 && tracker.changed[42] > 0
	}) {
		t.Fatal("pre-first-poll transition was not recorded")
	}

	// First SNMP poll must report non-zero ifLastChange <= sysUpTime.
	firstPoll := findIfDataByIndex19513(t, d.buildSNMPIfData(tracker), 42)
	upTime := d.snmpAgent.SysUpTime()
	if firstPoll.OperStatus != 2 {
		t.Fatalf("first poll oper = %d, want 2", firstPoll.OperStatus)
	}
	if firstPoll.LastChange == 0 || firstPoll.LastChange > upTime {
		t.Fatalf("first poll ifLastChange = %d (sysUpTime = %d), want 0 < ifLastChange <= sysUpTime",
			firstPoll.LastChange, upTime)
	}
}

// TestIfLastChangeRethMemberBetweenPollFlap19513 verifies that a bondless RETH
// synthetic row also advances ifLastChange when its owning local member flaps
// up->down->up between polls while the RG is primary.
func TestIfLastChangeRethMemberBetweenPollFlap19513(t *testing.T) {
	prevLister, prevSpeed := snmpLinkLister, snmpLinkSpeedReader
	t.Cleanup(func() {
		snmpLinkLister, snmpLinkSpeedReader = prevLister, prevSpeed
	})
	snmpLinkSpeedReader = func([]netlink.Link) map[int]uint32 { return nil }

	memberUp := func() ([]netlink.Link, error) {
		return []netlink.Link{&testLink{attrs: netlink.LinkAttrs{
			Index: 5, Name: "ge-0-0-0", MTU: 1500, Flags: net.FlagUp, OperState: netlink.OperUp,
		}}}, nil
	}
	snmpLinkLister = memberUp

	store := newConfigStore(t, filepath.Join(t.TempDir(), "config.db"))
	if err := store.EnterConfigure(); err != nil {
		t.Fatalf("EnterConfigure: %v", err)
	}
	sets := "set chassis cluster cluster-id 1\n" +
		"set chassis cluster authentication-key test-cluster-psk-19513\n" +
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

	rec := &snmpServeRecorder{}
	d := newSNMPReconcileDaemon(t, rec.serve)
	d.setDataplane(nil)
	d.userspaceDemotionPrepUntil = make(map[int]time.Time)
	d.store = store
	d.cluster = cm
	d.linkStateList = memberUp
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

	if !d.reconcileSNMP(cfg) {
		t.Fatal("reconcileSNMP did not start SNMP agent")
	}
	tracker := d.snmpLastChange.Load()
	if !waitUntil(t, 2*time.Second, func() bool {
		tracker.mu.Lock()
		defer tracker.mu.Unlock()
		return tracker.prevOper[snmpRethIndexBase] == 1
	}) {
		t.Fatal("initial seed did not populate synthetic reth0 state")
	}

	poll1 := findIfDataByIndex19513(t, d.buildSNMPIfData(tracker), snmpRethIndexBase)
	if poll1.OperStatus != 1 || poll1.LastChange != 0 {
		t.Fatalf("reth0 poll 1: oper=%d lastChange=%d, want oper=1 lastChange=0", poll1.OperStatus, poll1.LastChange)
	}

	time.Sleep(30 * time.Millisecond)
	subMu.Lock()
	ch := updateCh
	subMu.Unlock()
	ch <- netlink.LinkUpdate{Link: linkFor(5, "ge-0-0-0", false)}
	time.Sleep(20 * time.Millisecond)
	ch <- netlink.LinkUpdate{Link: linkFor(5, "ge-0-0-0", true)}

	if !waitUntil(t, 2*time.Second, func() bool {
		tracker.mu.Lock()
		defer tracker.mu.Unlock()
		return tracker.prevOper[snmpRethIndexBase] == 1 && tracker.changed[snmpRethIndexBase] > 0
	}) {
		t.Fatal("reth0 did not record member up->down->up flap")
	}

	poll2 := findIfDataByIndex19513(t, d.buildSNMPIfData(tracker), snmpRethIndexBase)
	upTime := d.snmpAgent.SysUpTime()
	if poll2.OperStatus != 1 || poll2.LastChange == 0 || poll2.LastChange > upTime {
		t.Fatalf("reth0 poll 2: oper=%d lastChange=%d sysUpTime=%d, want oper=1 and 0 < lastChange <= sysUpTime",
			poll2.OperStatus, poll2.LastChange, upTime)
	}
}

// TestIfLastChangeRethRGFailoverBetweenPolls19513 verifies that a between-poll
// HA redundancy-group Primary -> Secondary -> Primary failover updates the
// synthetic bondless RETH row's ifLastChange at failover time via
// handleClusterEventMerged (#19513).
func TestIfLastChangeRethRGFailoverBetweenPolls19513(t *testing.T) {
	prevLister, prevSpeed := snmpLinkLister, snmpLinkSpeedReader
	t.Cleanup(func() {
		snmpLinkLister, snmpLinkSpeedReader = prevLister, prevSpeed
	})
	snmpLinkSpeedReader = func([]netlink.Link) map[int]uint32 { return nil }

	member := &testLink{attrs: netlink.LinkAttrs{
		Index: 5, Name: "ge-0-0-0", MTU: 1500, Flags: net.FlagUp, OperState: netlink.OperUp,
	}}
	memberUp := func() ([]netlink.Link, error) { return []netlink.Link{member}, nil }
	snmpLinkLister = memberUp

	store := newConfigStore(t, filepath.Join(t.TempDir(), "config.db"))
	if err := store.EnterConfigure(); err != nil {
		t.Fatalf("EnterConfigure: %v", err)
	}
	sets := "set chassis cluster cluster-id 1\n" +
		"set chassis cluster authentication-key test-cluster-psk-19513\n" +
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

	rec := &snmpServeRecorder{}
	d := newSNMPReconcileDaemon(t, rec.serve)
	d.setDataplane(nil)
	d.userspaceDemotionPrepUntil = make(map[int]time.Time)
	d.store = store
	d.cluster = cm
	d.linkStateList = memberUp
	d.linkByNameFn = func(name string) (netlink.Link, error) {
		if name == "ge-0-0-0" {
			return member, nil
		}
		return nil, netlink.LinkNotFoundError{}
	}

	if !d.reconcileSNMP(cfg) {
		t.Fatal("reconcileSNMP did not start SNMP agent")
	}
	tracker := d.snmpLastChange.Load()
	if !waitUntil(t, 2*time.Second, func() bool {
		tracker.mu.Lock()
		defer tracker.mu.Unlock()
		return tracker.prevOper[snmpRethIndexBase] == 1
	}) {
		t.Fatal("initial seed did not populate synthetic reth0 state")
	}

	poll1 := findIfDataByIndex19513(t, d.buildSNMPIfData(tracker), snmpRethIndexBase)
	if poll1.OperStatus != 1 || poll1.LastChange != 0 {
		t.Fatalf("reth0 poll 1: oper=%d lastChange=%d, want oper=1 lastChange=0", poll1.OperStatus, poll1.LastChange)
	}

	// Between-poll HA failover + failback (Primary -> Secondary -> Primary).
	time.Sleep(30 * time.Millisecond)
	cm.SetGroupStateForTesting(1, cluster.StateSecondary)
	d.handleClusterEventMerged(context.Background(), cluster.ClusterEvent{
		GroupID: 1, OldState: cluster.StatePrimary, NewState: cluster.StateSecondary,
	}, nil, rgTransition{})

	time.Sleep(20 * time.Millisecond)
	cm.SetGroupStateForTesting(1, cluster.StatePrimary)
	d.handleClusterEventMerged(context.Background(), cluster.ClusterEvent{
		GroupID: 1, OldState: cluster.StateSecondary, NewState: cluster.StatePrimary,
	}, nil, rgTransition{})
	failbackUptime := d.snmpAgent.SysUpTime()

	// Wait clearly past failback before Poll 2.
	time.Sleep(40 * time.Millisecond)
	poll2 := findIfDataByIndex19513(t, d.buildSNMPIfData(tracker), snmpRethIndexBase)
	upTime := d.snmpAgent.SysUpTime()
	if poll2.OperStatus != 1 {
		t.Fatalf("reth0 poll 2 oper = %d, want 1", poll2.OperStatus)
	}
	if poll2.LastChange == 0 {
		t.Fatal("reth0 poll 2 ifLastChange stayed 0 after between-poll RG Primary->Secondary->Primary failover")
	}
	if poll2.LastChange > failbackUptime || poll2.LastChange > upTime {
		t.Fatalf("reth0 poll 2 ifLastChange=%d exceeded failbackUptime=%d / sysUpTime=%d",
			poll2.LastChange, failbackUptime, upTime)
	}
}

// TestLastChangeTrackerStalePollDoesNotClobberNewerEvent19513 proves that a
// poll whose snapshot timestamp precedes a live recordTransition event cannot
// rewind changed[ifIndex] or clobber prevOper[ifIndex] back to stale state.
func TestLastChangeTrackerStalePollDoesNotClobberNewerEvent19513(t *testing.T) {
	epoch := time.Now()
	tracker := newLastChangeTracker(epoch)

	// Seed idx 42 as UP at t+10ms (initial state -> LastChange=0).
	tSeed := epoch.Add(10 * time.Millisecond)
	if got := tracker.observe(42, 1, tSeed); got != 0 {
		t.Fatalf("seed observe = %d, want 0", got)
	}

	// Poll A captures tPoll = t+100ms, then blocks in LinkList/ethtool while a
	// live link-down transition arrives at tEvent = t+150ms.
	tPoll := epoch.Add(100 * time.Millisecond)
	tEvent := epoch.Add(150 * time.Millisecond)
	wantTicks := timeTicksSince(epoch, tEvent)
	if got := tracker.recordTransition(42, 2, tEvent); got != wantTicks {
		t.Fatalf("recordTransition = %d, want %d", got, wantTicks)
	}

	// Stale Poll A finally calls observe(42, 1, tPoll) with stale oper=1 and
	// tPoll < tEvent. It must NOT overwrite prevOper (2) or rewind changed.
	if got := tracker.observe(42, 1, tPoll); got != wantTicks {
		t.Fatalf("stale observe returned %d, want %d", got, wantTicks)
	}
	tracker.mu.Lock()
	gotOper := tracker.prevOper[42]
	gotChanged := tracker.changed[42]
	tracker.mu.Unlock()
	if gotOper != 2 || gotChanged != wantTicks {
		t.Fatalf("stale observe clobbered state: prevOper=%d changed=%d, want 2 and %d",
			gotOper, gotChanged, wantTicks)
	}

	// Next poll 60s later observes oper=2: must keep the original event time.
	tLater := epoch.Add(60 * time.Second)
	if got := tracker.observe(42, 2, tLater); got != wantTicks {
		t.Fatalf("later poll re-stamped changed: got %d, want %d", got, wantTicks)
	}
}

// TestMonitorLinkStateInitialSeedFailureNoFalseStampOrTrap19513 verifies that
// an initial resyncLinkState listing error (e.g. NLM_F_DUMP_INTR) does not
// prematurely set seeded=true: a benign RTM_NEWLINK for a pre-start interface
// retries the seed silently without stamping ifLastChange non-zero or emitting
// a bogus trap, and subsequent real transitions are still detected.
func TestMonitorLinkStateInitialSeedFailureNoFalseStampOrTrap19513(t *testing.T) {
	rec := &linkStateEmitRecorder{}
	var listCalls atomic.Int32
	linkList := func() ([]netlink.Link, error) {
		if listCalls.Add(1) == 1 {
			return nil, errors.New("netlink dump interrupted")
		}
		return []netlink.Link{linkFor(42, "ge-0-0-1", true)}, nil
	}

	var subMu sync.Mutex
	var updateCh chan<- netlink.LinkUpdate
	subscribed := make(chan struct{}, 1)
	subscribe := func(ch chan<- netlink.LinkUpdate, done <-chan struct{}, _ func(error)) error {
		subMu.Lock()
		updateCh = ch
		subMu.Unlock()
		select {
		case subscribed <- struct{}{}:
		default:
		}
		go func() {
			defer close(ch)
			<-done
		}()
		return nil
	}

	tracker := newLastChangeTracker(time.Now().Add(-time.Second))
	d := &Daemon{
		linkStateList:         linkList,
		linkStateSubscribe:    subscribe,
		linkStateEmit:         rec.emit,
		linkStateResubBackoff: time.Millisecond,
	}
	d.snmpLastChange.Store(tracker)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	doneCh := make(chan struct{})
	go func() {
		d.monitorLinkState(ctx)
		close(doneCh)
	}()

	select {
	case <-subscribed:
	case <-time.After(2 * time.Second):
		t.Fatal("monitor did not subscribe")
	}
	if !waitUntil(t, 2*time.Second, func() bool { return listCalls.Load() >= 1 }) {
		t.Fatal("initial resyncLinkState did not run")
	}

	// Stream a benign RTM_NEWLINK for the pre-start UP link: must trigger the
	// deferred initial seed with ZERO traps and ifLastChange staying 0.
	subMu.Lock()
	ch := updateCh
	subMu.Unlock()
	ch <- netlink.LinkUpdate{Link: linkFor(42, "ge-0-0-1", true)}

	if !waitUntil(t, 2*time.Second, func() bool {
		tracker.mu.Lock()
		defer tracker.mu.Unlock()
		return tracker.prevOper[42] == 1
	}) {
		t.Fatal("deferred initial seed did not populate idx 42")
	}
	if events := rec.snapshot(); len(events) != 0 {
		t.Fatalf("bogus trap emitted after initial seed failure: %+v", events)
	}
	tracker.mu.Lock()
	preTransitionLC := tracker.changed[42]
	tracker.mu.Unlock()
	if preTransitionLC != 0 {
		t.Fatalf("pre-start link falsely stamped ifLastChange=%d after initial seed failure, want 0", preTransitionLC)
	}

	// Now a real link-down transition MUST stamp ifLastChange > 0 and emit a trap.
	ch <- netlink.LinkUpdate{Link: linkFor(42, "ge-0-0-1", false)}
	if !waitUntil(t, 2*time.Second, func() bool {
		return len(rec.snapshot()) == 1
	}) {
		t.Fatalf("real post-seed link-down did not emit trap; events=%+v", rec.snapshot())
	}
	tracker.mu.Lock()
	postTransitionLC := tracker.changed[42]
	tracker.mu.Unlock()
	if postTransitionLC == 0 {
		t.Fatal("real post-seed link-down did not advance ifLastChange")
	}

	cancel()
	select {
	case <-doneCh:
	case <-time.After(2 * time.Second):
		t.Fatal("monitorLinkState did not exit after cancel")
	}
}

// TestSNMPAgentEndToEndGetSysUpTimeAndIfLastChange19513 exercises the real
// startSNMPLocked -> agent.SetIfDataFn -> Agent.Bind/Serve UDP/161 wire path
// with a poisoned legacy package-level snmpLastChangeTracker. Reverting
// startSNMPLocked to wire the global buildSNMPIfData fails immediately on the
// first GET (returns stale 123456 > sysUpTime instead of 0).
func TestSNMPAgentEndToEndGetSysUpTimeAndIfLastChange19513(t *testing.T) {
	prevLister, prevSpeed := snmpLinkLister, snmpLinkSpeedReader
	t.Cleanup(func() {
		snmpLinkLister, snmpLinkSpeedReader = prevLister, prevSpeed
	})
	snmpLinkSpeedReader = func([]netlink.Link) map[int]uint32 { return nil }
	upLinks := func() ([]netlink.Link, error) {
		return []netlink.Link{linkFor(42, "ge-0-0-1", true)}, nil
	}
	snmpLinkLister = upLinks

	// Poison the package-level fallback tracker to prove the live agent does
	// NOT read from it.
	snmpLastChangeTracker.mu.Lock()
	snmpLastChangeTracker.epoch = time.Now().Add(-time.Hour)
	snmpLastChangeTracker.prevOper[42] = 1
	snmpLastChangeTracker.changed[42] = 123456
	snmpLastChangeTracker.mu.Unlock()
	t.Cleanup(resetSNMPLastChangeForTest)

	var subMu sync.Mutex
	var updateCh chan<- netlink.LinkUpdate
	seeded := make(chan struct{}, 1)

	d := &Daemon{
		daemonCtx:        context.Background(),
		snmpBootsPath:    filepath.Join(t.TempDir(), "engineboots"),
		snmpEngineIDPath: filepath.Join(t.TempDir(), "engine-id"),
		linkStateList: func() ([]netlink.Link, error) {
			select {
			case seeded <- struct{}{}:
			default:
			}
			return upLinks()
		},
		linkStateSubscribe: func(ch chan<- netlink.LinkUpdate, done <-chan struct{}, _ func(error)) error {
			subMu.Lock()
			updateCh = ch
			subMu.Unlock()
			go func() {
				defer close(ch)
				<-done
			}()
			return nil
		},
	}
	d.snmpReconMu.Lock()
	err := d.startSNMPLocked(snmpEnabledConfig())
	d.snmpReconMu.Unlock()
	if err != nil {
		t.Fatalf("startSNMPLocked (real UDP/161 bind in testguard netns): %v", err)
	}
	// Registered AFTER snmpLinkLister cleanup so LIFO teardown joins d.snmpWg
	// before restoring package seams.
	t.Cleanup(d.teardownSNMP)

	select {
	case <-seeded:
	case <-time.After(2 * time.Second):
		t.Fatal("monitorLinkState did not run initial seed")
	}

	mgr, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatalf("listen UDP manager: %v", err)
	}
	t.Cleanup(func() { _ = mgr.Close() })
	server := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 161}

	query := func(reqID byte) (sysUpTime, ifLastChange uint32) {
		t.Helper()
		if err := mgr.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
			t.Fatal(err)
		}
		if _, err := mgr.WriteToUDP(buildSNMPv2cGetSysUpTimeAndIfLastChange19513("public", reqID, 42), server); err != nil {
			t.Fatalf("write GET %d: %v", reqID, err)
		}
		buf := make([]byte, 2048)
		n, _, err := mgr.ReadFromUDP(buf)
		if err != nil {
			t.Fatalf("read GetResponse %d: %v", reqID, err)
		}
		return parseSNMPv2cTimeTicksPair19513(t, buf[:n])
	}

	// Poll 1 over UDP/161: pre-start state must read 0 (not poisoned 123456).
	up1, lc1 := query(1)
	if lc1 != 0 || lc1 > up1 {
		t.Fatalf("wire GET 1: sysUpTime=%d ifLastChange=%d, want ifLastChange=0 <= sysUpTime", up1, lc1)
	}

	// Between-poll up->down->up flap on idx 42.
	time.Sleep(30 * time.Millisecond)
	subMu.Lock()
	ch := updateCh
	subMu.Unlock()
	ch <- netlink.LinkUpdate{Link: linkFor(42, "ge-0-0-1", false)}
	time.Sleep(20 * time.Millisecond)
	ch <- netlink.LinkUpdate{Link: linkFor(42, "ge-0-0-1", true)}

	tracker := d.snmpLastChange.Load()
	if !waitUntil(t, 2*time.Second, func() bool {
		tracker.mu.Lock()
		defer tracker.mu.Unlock()
		return tracker.prevOper[42] == 1 && tracker.changed[42] > 0
	}) {
		t.Fatal("between-poll flap was not recorded")
	}

	// Poll 2 over UDP/161: 0 < ifLastChange <= sysUpTime and agent-relative.
	up2, lc2 := query(2)
	if lc2 == 0 || lc2 > up2 || lc2 > 5000 {
		t.Fatalf("wire GET 2: sysUpTime=%d ifLastChange=%d, want 0 < ifLastChange <= sysUpTime and < 5000", up2, lc2)
	}
}

// TestTimeTicksSinceClampAndWraparound19513 verifies monotonic delta clamping
// and RFC 2578 32-bit TimeTicks wraparound.
func TestTimeTicksSinceClampAndWraparound19513(t *testing.T) {
	epoch := time.Now()
	if got := timeTicksSince(epoch, epoch.Add(-5*time.Second)); got != 0 {
		t.Fatalf("negative delta timeTicksSince = %d, want 0", got)
	}
	if got := timeTicksSince(epoch, epoch); got != 0 {
		t.Fatalf("zero delta timeTicksSince = %d, want 0", got)
	}
	if got := timeTicksSince(epoch, epoch.Add(15*time.Millisecond)); got != 1 {
		t.Fatalf("15ms timeTicksSince = %d, want 1", got)
	}
	if got := timeTicksSince(epoch, epoch.Add(100*time.Millisecond)); got != 10 {
		t.Fatalf("100ms timeTicksSince = %d, want 10", got)
	}
	// Wrap past 2^32 hundredths (~497.1 days).
	wrap := time.Duration(uint64(1)<<32)*10*time.Millisecond + 250*time.Millisecond
	if got := timeTicksSince(epoch, epoch.Add(wrap)); got != 25 {
		t.Fatalf("wrapped timeTicksSince = %d, want 25", got)
	}
}

// TestLastChangeTrackerConcurrentRace19513 exercises concurrent observe and
// recordTransition calls across both distinct and shared keys under -race,
// asserting TimeTicks bounds on every returned value.
func TestLastChangeTrackerConcurrentRace19513(t *testing.T) {
	epoch := time.Now().Add(-time.Second)
	tracker := newLastChangeTracker(epoch)
	var wg sync.WaitGroup
	for g := 0; g < 4; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 200; i++ {
				oper := 1 + (i+id)%2
				now := time.Now()
				var got uint32
				if i%2 == 0 {
					got = tracker.recordTransition(10+id, oper, now)
				} else {
					got = tracker.observe(10+id, oper, now)
				}
				if max := timeTicksSince(epoch, time.Now()); got > max {
					t.Errorf("per-goroutine key ifLastChange %d > elapsed %d", got, max)
				}
				// Shared-key contention on ifIndex 99.
				var shared uint32
				if i%2 == 0 {
					shared = tracker.recordTransition(99, oper, now)
				} else {
					shared = tracker.observe(99, oper, now)
				}
				if max := timeTicksSince(epoch, time.Now()); shared > max {
					t.Errorf("shared key ifLastChange %d > elapsed %d", shared, max)
				}
			}
		}(g)
	}
	wg.Wait()
}
