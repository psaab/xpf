package daemon

import (
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/bmp"
	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/forwarding"
)

func buildBMPFrame20652(msgType uint8, body []byte) []byte {
	total := uint32(bmp.CommonHeaderLen + len(body))
	buf := make([]byte, total)
	buf[0] = bmp.BMPVersion
	binary.BigEndian.PutUint32(buf[1:5], total)
	buf[5] = msgType
	copy(buf[bmp.CommonHeaderLen:], body)
	return buf
}

func buildBMPPerPeerHeader20652(addr netip.Addr, asn uint32) []byte {
	hdr := make([]byte, bmp.PerPeerHeaderLen)
	hdr[1] = 0x40 // post-policy (L flag)
	a := addr.As4()
	copy(hdr[22:26], a[:])
	binary.BigEndian.PutUint32(hdr[26:30], asn)
	binary.BigEndian.PutUint32(hdr[34:38], uint32(time.Now().Unix()))
	return hdr
}

func buildBGPOpen20652(asn uint16, bgpID [4]byte) []byte {
	buf := make([]byte, 29)
	for i := 0; i < 16; i++ {
		buf[i] = 0xff
	}
	binary.BigEndian.PutUint16(buf[16:18], 29)
	buf[18] = 1 // OPEN
	buf[19] = 4
	binary.BigEndian.PutUint16(buf[20:22], asn)
	binary.BigEndian.PutUint16(buf[22:24], 90)
	copy(buf[24:28], bgpID[:])
	return buf
}

func buildBGPUpdateV420652(add []netip.Prefix) []byte {
	var nlri []byte
	for _, p := range add {
		p = p.Masked()
		bits := p.Bits()
		nBytes := (bits + 7) / 8
		nlri = append(nlri, byte(bits))
		a := p.Addr().As4()
		nlri = append(nlri, a[:nBytes]...)
	}
	body := make([]byte, 4+len(nlri))
	// 2B withdrawn len (0) + 2B path attrs len (0) + NLRI
	copy(body[4:], nlri)
	total := 19 + len(body)
	msg := make([]byte, total)
	for i := 0; i < 16; i++ {
		msg[i] = 0xff
	}
	binary.BigEndian.PutUint16(msg[16:18], uint16(total))
	msg[18] = 2 // UPDATE
	copy(msg[19:], body)
	return msg
}

func publishBMPPrefix20652(t *testing.T, addr string, peer netip.Addr, pfx netip.Prefix) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatalf("Dial BMP %s: %v", addr, err)
	}
	t.Cleanup(func() { _ = conn.Close() })

	peerUpBody := buildBMPPerPeerHeader20652(peer, 65001)
	local := make([]byte, 20)
	binary.BigEndian.PutUint16(local[16:18], 179)
	binary.BigEndian.PutUint16(local[18:20], 50179)
	peerUpBody = append(peerUpBody, local...)
	peerUpBody = append(peerUpBody, buildBGPOpen20652(65001, [4]byte{1, 1, 1, 1})...)
	peerUpBody = append(peerUpBody, buildBGPOpen20652(65001, [4]byte{2, 2, 2, 2})...)
	if _, err := conn.Write(buildBMPFrame20652(bmp.TypePeerUp, peerUpBody)); err != nil {
		t.Fatalf("write PeerUp: %v", err)
	}

	rmBody := append(buildBMPPerPeerHeader20652(peer, 65001), buildBGPUpdateV420652([]netip.Prefix{pfx})...)
	if _, err := conn.Write(buildBMPFrame20652(bmp.TypeRouteMonitoring, rmBody)); err != nil {
		t.Fatalf("write RouteMonitoring: %v", err)
	}
	eorBody := append(buildBMPPerPeerHeader20652(peer, 65001), buildBGPUpdateV420652(nil)...)
	if _, err := conn.Write(buildBMPFrame20652(bmp.TypeRouteMonitoring, eorBody)); err != nil {
		t.Fatalf("write EoR: %v", err)
	}
}

func bmpForwardingConfig20652(listen, table string, expirySec int) *config.Config {
	return &config.Config{
		ForwardingOptions: config.ForwardingOptionsConfig{
			ForwardingGroups: map[string]*config.ForwardingGroupConfig{
				"wan": {
					Name:           "wan",
					RoutingTable:   table,
					BGPEligibility: true,
					Members: map[string]*config.ForwardingMemberConfig{
						"isp-a": {
							Name:        "isp-a",
							Interface:   "ge-0/0/1.0",
							NextHop:     "192.0.2.1",
							BGPNeighbor: "192.0.2.1",
							Weight:      100,
						},
					},
				},
			},
		},
		RoutingOptions: config.RoutingOptionsConfig{
			BMP: &config.BMPConfig{
				Listen:        listen,
				Table:         table,
				SettleMS:      50,
				ExpirySeconds: expirySec,
				Allow:         []string{"127.0.0.0/8"},
			},
		},
	}
}

func waitForBMPEligState20652(t *testing.T, mgr *forwarding.Manager, tbl string, want forwarding.EligState, timeout time.Duration) []forwarding.EligPrefixEntry {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		_, entries, state := mgr.EligibilitySnapshot(tbl)
		if state == want {
			return entries
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for table %q state=%v (got state=%v entries=%d)", tbl, want, state, len(entries))
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestBMPFailedSameTableRebindExpiresStaleEligibilityAndMatchesStatus20652(t *testing.T) {
	var failBind atomic.Bool
	var attempts atomic.Int32
	var mu sync.Mutex
	var lastAdopt *bmp.Snapshot

	d := &Daemon{
		bmpRetryInterval: 40 * time.Millisecond,
		bmpListenFn: func(cfg bmp.Config) (*bmp.Server, error) {
			attempts.Add(1)
			mu.Lock()
			lastAdopt = cfg.Adopt
			mu.Unlock()
			if failBind.Load() {
				return nil, errors.New("bind: cannot assign requested address")
			}
			cfg.Listen = "127.0.0.1:0"
			return bmp.Listen(cfg)
		},
	}
	defer d.stopBMP()

	const tbl = forwarding.DefaultTable
	peer := netip.MustParseAddr("192.0.2.1")
	pfx := netip.MustParsePrefix("198.51.100.0/24")

	// 1. Bind initial BMP server and publish a fresh eligibility table.
	d.reconcileBMPAndForwarding(bmpForwardingConfig20652("127.0.0.1:0", tbl, 1))
	mgr := d.forwardingManager()
	st0 := d.bmpStatus(false, 0)
	if !st0.Configured || st0.Error != "" || st0.Listen == "" {
		t.Fatalf("initial BMP listen failed: %+v", st0)
	}
	publishBMPPrefix20652(t, st0.Listen, peer, pfx)
	entries := waitForBMPEligState20652(t, mgr, tbl, forwarding.EligFresh, 3*time.Second)
	if len(entries) != 1 {
		t.Fatalf("expected 1 published prefix, got %+v", entries)
	}

	// 2. Force same-table listener replacement failure with 1s expiry.
	failBind.Store(true)
	rebindAttemptsBefore := attempts.Load()
	d.reconcileBMPAndForwarding(bmpForwardingConfig20652("198.51.100.10:11019", tbl, 1))

	// Immediately after failed rebind: manager retains stale table AND bmpStatus
	// reports stale (matching manager view, not pending).
	_, staleEntries, staleState := mgr.EligibilitySnapshot(tbl)
	if staleState != forwarding.EligStale || len(staleEntries) != 1 {
		t.Fatalf("post-rebind-fail EligibilitySnapshot = (state=%v, entries=%d), want (stale, 1)", staleState, len(staleEntries))
	}
	stStale := d.bmpStatus(false, 0)
	if stStale.State != forwarding.EligStale.String() || stStale.PrefixCount != 1 || stStale.Error == "" {
		t.Fatalf("post-rebind-fail bmpStatus = %+v, want state=stale prefix_count=1 with error", stStale)
	}

	// 3. Wait past the 1s expiry while bind retries continue failing:
	// manager view MUST transition to empty EligExpired and bmpStatus MUST agree.
	expiredEntries := waitForBMPEligState20652(t, mgr, tbl, forwarding.EligExpired, 3*time.Second)
	if len(expiredEntries) != 0 {
		t.Fatalf("expired manager view still retained %d entries: %+v", len(expiredEntries), expiredEntries)
	}
	if attempts.Load() <= rebindAttemptsBefore+1 {
		t.Fatalf("expected bind retries to run across outage; attempts=%d before=%d", attempts.Load(), rebindAttemptsBefore)
	}
	stExp := d.bmpStatus(false, 0)
	if stExp.State != forwarding.EligExpired.String() || stExp.PrefixCount != 0 || stExp.Error == "" {
		t.Fatalf("post-expiry bmpStatus = %+v, want state=expired prefix_count=0 with error", stExp)
	}

	// 4. Allow bind to recover AFTER expiry: must NOT resurrect the expired table.
	failBind.Store(false)
	d.scheduleBMPHAReconcile()
	deadline := time.Now().Add(3 * time.Second)
	for {
		cur := d.bmpStatus(false, 0)
		if cur.Configured && cur.Error == "" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("BMP listener did not recover after bind error cleared: %+v", cur)
		}
		time.Sleep(20 * time.Millisecond)
	}
	mu.Lock()
	gotAdopt := lastAdopt
	mu.Unlock()
	if gotAdopt != nil {
		t.Fatalf("post-expiry rebind resurrected stale snapshot: %+v", gotAdopt)
	}
	_, postEntries, _ := mgr.EligibilitySnapshot(tbl)
	if len(postEntries) != 0 {
		t.Fatalf("post-expiry recovered listener resurrected %d entries", len(postEntries))
	}
}

func TestBMPEarlyRebindRecoveryPreservesRemainingStaleWindow20652(t *testing.T) {
	var failBind atomic.Bool
	var mu sync.Mutex
	var adoptedOnRecover *bmp.Snapshot

	d := &Daemon{
		bmpRetryInterval: 50 * time.Millisecond,
		bmpListenFn: func(cfg bmp.Config) (*bmp.Server, error) {
			if failBind.Load() {
				return nil, errors.New("bind: cannot assign requested address")
			}
			mu.Lock()
			adoptedOnRecover = cfg.Adopt
			mu.Unlock()
			cfg.Listen = "127.0.0.1:0"
			return bmp.Listen(cfg)
		},
	}
	defer d.stopBMP()

	const tbl = forwarding.DefaultTable
	peer := netip.MustParseAddr("192.0.2.1")
	pfx := netip.MustParsePrefix("198.51.100.0/24")

	d.reconcileBMPAndForwarding(bmpForwardingConfig20652("127.0.0.1:0", tbl, 2))
	mgr := d.forwardingManager()
	st0 := d.bmpStatus(false, 0)
	publishBMPPrefix20652(t, st0.Listen, peer, pfx)
	waitForBMPEligState20652(t, mgr, tbl, forwarding.EligFresh, 3*time.Second)

	// Force same-table rebind failure with 2s expiry; wait ~800ms before allowing bind.
	failBind.Store(true)
	rebindAt := time.Now()
	d.reconcileBMPAndForwarding(bmpForwardingConfig20652("198.51.100.11:11019", tbl, 2))
	time.Sleep(800 * time.Millisecond)

	// Allow early recovery BEFORE the 2s expiry window closes.
	failBind.Store(false)
	d.scheduleBMPHAReconcile()
	recoverDeadline := time.Now().Add(2 * time.Second)
	for {
		cur := d.bmpStatus(false, 0)
		if cur.Configured && cur.Error == "" {
			break
		}
		if time.Now().After(recoverDeadline) {
			t.Fatalf("early rebind did not recover: %+v", cur)
		}
		time.Sleep(20 * time.Millisecond)
	}
	recoveredAt := time.Now()

	mu.Lock()
	adopt := adoptedOnRecover
	mu.Unlock()
	if adopt == nil || adopt.Table == nil || adopt.StaleSince.IsZero() {
		t.Fatalf("early rebind did not hand preserved StaleSince snapshot to new listener: %+v", adopt)
	}
	// StaleSince must reflect the original failed rebind timestamp, NOT recoveredAt.
	if adopt.StaleSince.After(rebindAt.Add(300 * time.Millisecond)) {
		t.Fatalf("adopted StaleSince=%v was reset instead of preserving original rebind time %v (recoveredAt=%v)",
			adopt.StaleSince, rebindAt, recoveredAt)
	}

	// Expiry MUST fire on the remaining window (~1.2s from recoveredAt, well under
	// a reset 2s window from recoveredAt).
	waitForBMPEligState20652(t, mgr, tbl, forwarding.EligExpired, 2500*time.Millisecond)
	elapsedSinceRecover := time.Since(recoveredAt)
	if elapsedSinceRecover >= 1900*time.Millisecond {
		t.Fatalf("recovered listener got a full reset expiry window (%s since recover) instead of remaining window", elapsedSinceRecover)
	}
}

func TestBMPDisableAndTableChangeClearPendingStaleOwner20652(t *testing.T) {
	runCase := func(t *testing.T, nextCfg *config.Config) {
		t.Helper()
		var failBind atomic.Bool
		d := &Daemon{
			bmpRetryInterval: time.Hour,
			bmpListenFn: func(cfg bmp.Config) (*bmp.Server, error) {
				if failBind.Load() {
					return nil, errors.New("bind: cannot assign requested address")
				}
				cfg.Listen = "127.0.0.1:0"
				return bmp.Listen(cfg)
			},
		}
		defer d.stopBMP()

		const tbl = forwarding.DefaultTable
		peer := netip.MustParseAddr("192.0.2.1")
		pfx := netip.MustParsePrefix("198.51.100.0/24")

		d.reconcileBMPAndForwarding(bmpForwardingConfig20652("127.0.0.1:0", tbl, 10))
		mgr := d.forwardingManager()
		publishBMPPrefix20652(t, d.bmpStatus(false, 0).Listen, peer, pfx)
		waitForBMPEligState20652(t, mgr, tbl, forwarding.EligFresh, 3*time.Second)

		failBind.Store(true)
		d.reconcileBMPAndForwarding(bmpForwardingConfig20652("198.51.100.12:11019", tbl, 10))
		_, _, st := mgr.EligibilitySnapshot(tbl)
		if st != forwarding.EligStale {
			t.Fatalf("expected EligStale before clear, got %v", st)
		}

		d.reconcileBMPAndForwarding(nextCfg)
		_, entries, afterState := mgr.EligibilitySnapshot(tbl)
		if afterState != forwarding.EligOff || len(entries) != 0 {
			t.Fatalf("old table %q after clear = (state=%v, entries=%d), want (off, 0)", tbl, afterState, len(entries))
		}
	}

	t.Run("disable_clears_stale", func(t *testing.T) {
		runCase(t, &config.Config{})
	})

	t.Run("table_change_clears_old_table_stale", func(t *testing.T) {
		runCase(t, bmpForwardingConfig20652("198.51.100.13:11019", "custom.inet.0", 10))
	})
}

func TestBMPExpirePendingSerializedAgainstRecoveryAndDisable20652(t *testing.T) {
	const tbl = forwarding.DefaultTable
	peer := netip.MustParseAddr("192.0.2.1")
	pfx := netip.MustParsePrefix("198.51.100.0/24")

	t.Run("concurrent_expire_cannot_wipe_recovered_listener", func(t *testing.T) {
		var failBind atomic.Bool
		var holdRecovery atomic.Bool
		entered := make(chan struct{}, 1)
		release := make(chan struct{})

		d := &Daemon{
			bmpRetryInterval: time.Hour,
			bmpListenFn: func(cfg bmp.Config) (*bmp.Server, error) {
				if failBind.Load() {
					return nil, errors.New("bind: cannot assign requested address")
				}
				if holdRecovery.CompareAndSwap(true, false) {
					entered <- struct{}{}
					<-release
				}
				cfg.Listen = "127.0.0.1:0"
				return bmp.Listen(cfg)
			},
		}
		defer d.stopBMP()

		d.reconcileBMPAndForwarding(bmpForwardingConfig20652("127.0.0.1:0", tbl, 10))
		mgr := d.forwardingManager()
		publishBMPPrefix20652(t, d.bmpStatus(false, 0).Listen, peer, pfx)
		waitForBMPEligState20652(t, mgr, tbl, forwarding.EligFresh, 3*time.Second)

		failBind.Store(true)
		d.reconcileBMPAndForwarding(bmpForwardingConfig20652("198.51.100.20:11019", tbl, 10))

		d.bmpMu.Lock()
		st := d.getPendingBMPStaleLocked()
		d.bmpMu.Unlock()
		if st == nil {
			t.Fatal("expected pending stale state after failed rebind")
		}
		staleSeq := st.seq

		// Launch recovery while holding bmpReconcileMu inside listenFn, then fire
		// expirePendingBMPStale concurrently with the stale seq.
		failBind.Store(false)
		holdRecovery.Store(true)
		recDone := make(chan struct{})
		go func() {
			defer close(recDone)
			d.reconcileBMPAndForwarding(bmpForwardingConfig20652("127.0.0.1:0", tbl, 10))
		}()
		<-entered

		expDone := make(chan struct{})
		go func() {
			defer close(expDone)
			d.expirePendingBMPStale(staleSeq, tbl)
		}()
		// Give expirePendingBMPStale time to block on bmpReconcileMu before releasing recovery.
		time.Sleep(30 * time.Millisecond)
		close(release)
		<-recDone
		<-expDone

		// Recovered listener MUST remain installed with its adopted stale table
		// (NOT overwritten with EligExpired by the concurrent expiry callback).
		_, entries, state := mgr.EligibilitySnapshot(tbl)
		if state != forwarding.EligStale || len(entries) != 1 {
			t.Fatalf("concurrent expire wiped recovered listener: state=%v entries=%d, want (stale, 1)", state, len(entries))
		}
		if cur := d.bmpStatus(false, 0); !cur.Configured || cur.Error != "" || cur.State != forwarding.EligStale.String() {
			t.Fatalf("unexpected bmpStatus after serialized recovery: %+v", cur)
		}
	})

	t.Run("concurrent_expire_cannot_trap_disabled_table_in_expired", func(t *testing.T) {
		var failBind atomic.Bool
		d := &Daemon{
			bmpRetryInterval: time.Hour,
			bmpListenFn: func(cfg bmp.Config) (*bmp.Server, error) {
				if failBind.Load() {
					return nil, errors.New("bind: cannot assign requested address")
				}
				cfg.Listen = "127.0.0.1:0"
				return bmp.Listen(cfg)
			},
		}
		defer d.stopBMP()

		d.reconcileBMPAndForwarding(bmpForwardingConfig20652("127.0.0.1:0", tbl, 10))
		mgr := d.forwardingManager()
		publishBMPPrefix20652(t, d.bmpStatus(false, 0).Listen, peer, pfx)
		waitForBMPEligState20652(t, mgr, tbl, forwarding.EligFresh, 3*time.Second)

		failBind.Store(true)
		d.reconcileBMPAndForwarding(bmpForwardingConfig20652("198.51.100.21:11019", tbl, 10))
		d.bmpMu.Lock()
		staleSeq := d.getPendingBMPStaleLocked().seq
		d.bmpMu.Unlock()

		// Serialize disable and expirePendingBMPStale concurrently.
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			d.reconcileBMPAndForwarding(&config.Config{})
		}()
		go func() {
			defer wg.Done()
			d.expirePendingBMPStale(staleSeq, tbl)
		}()
		wg.Wait()

		_, entries, state := mgr.EligibilitySnapshot(tbl)
		if state != forwarding.EligOff || len(entries) != 0 {
			t.Fatalf("disabled table trapped by concurrent expire: state=%v entries=%d, want (off, 0)", state, len(entries))
		}
	})
}

func TestBMPExpiryDuringListenFnRebindsWithoutStaleTable20652(t *testing.T) {
	const tbl = forwarding.DefaultTable
	peer := netip.MustParseAddr("192.0.2.1")
	pfx := netip.MustParsePrefix("198.51.100.0/24")

	var slowRebind atomic.Bool
	var mu sync.Mutex
	var rebindAdopts []*bmp.Snapshot

	d := &Daemon{
		bmpRetryInterval: time.Hour,
		bmpListenFn: func(cfg bmp.Config) (*bmp.Server, error) {
			if slowRebind.Load() {
				mu.Lock()
				rebindAdopts = append(rebindAdopts, cfg.Adopt)
				callNum := len(rebindAdopts)
				mu.Unlock()
				if callNum == 1 {
					// Sleep past the 1s expiry while listenFn holds the adopted snapshot.
					time.Sleep(1150 * time.Millisecond)
				}
			}
			cfg.Listen = "127.0.0.1:0"
			return bmp.Listen(cfg)
		},
	}
	defer d.stopBMP()

	d.reconcileBMPAndForwarding(bmpForwardingConfig20652("127.0.0.1:0", tbl, 1))
	mgr := d.forwardingManager()
	publishBMPPrefix20652(t, d.bmpStatus(false, 0).Listen, peer, pfx)
	waitForBMPEligState20652(t, mgr, tbl, forwarding.EligFresh, 3*time.Second)

	slowRebind.Store(true)
	d.reconcileBMPAndForwarding(bmpForwardingConfig20652("127.0.0.1:11020", tbl, 1))

	mu.Lock()
	gotAdopts := append([]*bmp.Snapshot(nil), rebindAdopts...)
	mu.Unlock()
	if len(gotAdopts) != 2 {
		t.Fatalf("expected 2 listenFn calls on expiry-during-bind rebind, got %d", len(gotAdopts))
	}
	if gotAdopts[0] == nil || gotAdopts[1] != nil {
		t.Fatalf("expected first call Adopt!=nil and clean rebind Adopt==nil, got [%v, %v]", gotAdopts[0], gotAdopts[1])
	}

	_, entries, state := mgr.EligibilitySnapshot(tbl)
	if len(entries) != 0 || state == forwarding.EligStale {
		t.Fatalf("installed server after expiry-during-bind retained stale table: state=%v entries=%d", state, len(entries))
	}
	if st := d.bmpStatus(false, 0); !st.Configured || st.Error != "" || st.State == forwarding.EligStale.String() || st.PrefixCount != 0 {
		t.Fatalf("bmpStatus after expiry-during-bind = %+v, want bound non-stale with 0 prefixes", st)
	}
}

func TestBMPStopRacingInFlightReconcileLeavesNoPendingStaleLeak20652(t *testing.T) {
	const tbl = forwarding.DefaultTable
	peer := netip.MustParseAddr("192.0.2.1")
	pfx := netip.MustParsePrefix("198.51.100.0/24")

	for _, returnErr := range []bool{true, false} {
		name := "listen_success_during_stop"
		if returnErr {
			name = "listen_error_during_stop"
		}
		t.Run(name, func(t *testing.T) {
			var blockRebind atomic.Bool
			entered := make(chan struct{}, 1)
			release := make(chan struct{})

			d := &Daemon{
				bmpRetryInterval: time.Hour,
				bmpListenFn: func(cfg bmp.Config) (*bmp.Server, error) {
					if blockRebind.CompareAndSwap(true, false) {
						entered <- struct{}{}
						<-release
						if returnErr {
							return nil, errors.New("bind: cannot assign requested address")
						}
					}
					cfg.Listen = "127.0.0.1:0"
					return bmp.Listen(cfg)
				},
			}

			d.reconcileBMPAndForwarding(bmpForwardingConfig20652("127.0.0.1:0", tbl, 10))
			mgr := d.forwardingManager()
			publishBMPPrefix20652(t, d.bmpStatus(false, 0).Listen, peer, pfx)
			waitForBMPEligState20652(t, mgr, tbl, forwarding.EligFresh, 3*time.Second)

			blockRebind.Store(true)
			recDone := make(chan struct{})
			go func() {
				defer close(recDone)
				d.reconcileBMPAndForwarding(bmpForwardingConfig20652("198.51.100.22:11019", tbl, 10))
			}()
			<-entered

			// Call stopBMP while reconcileBMPListenerInner is blocked in listenFn.
			d.stopBMP()
			close(release)
			<-recDone

			// No pending stale entry or timer may remain in bmpPendingStaleMap.
			bmpPendingStaleMu.Lock()
			leaked := bmpPendingStaleMap[d]
			bmpPendingStaleMu.Unlock()
			if leaked != nil {
				t.Fatalf("stopBMP racing in-flight reconcile leaked bmpPendingStaleMap entry: %+v", leaked)
			}

			st := d.bmpStatus(false, 0)
			if st.Configured || st.Error != "" || st.State != forwarding.EligOff.String() {
				t.Fatalf("bmpStatus after stopBMP race = %+v, want unconfigured/off/no error", st)
			}
			_, entries, state := mgr.EligibilitySnapshot(tbl)
			if state != forwarding.EligOff || len(entries) != 0 {
				t.Fatalf("manager eligibility after stopBMP race = (state=%v, entries=%d), want (off, 0)", state, len(entries))
			}
		})
	}
}
