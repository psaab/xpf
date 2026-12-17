package daemon

import (
	"net/netip"
	"testing"
	"time"

	"github.com/mdlayher/ndp"
	"github.com/psaab/xpf/pkg/cluster"
	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/dhcp"
	"github.com/psaab/xpf/pkg/ra"
)

// TestPeerPDPIOMonotonicExpirySurvivesWallStepsCacheToSender20621 pins #20621
// end-to-end from SessionSync peer PD PIO receipt through daemon merge into
// pkg/ra wire-marshaled Router Advertisements:
//   - ValidExpiresAtMono / ValidExpiresAtMonoSet are populated from
//     config.MonotonicExpiryNanos(entry.ExpiresAt).
//   - After 60s of monotonic elapsed time, both forward (+15m) and backward
//     (-15m) wall-clock steps leave the advertised wire PIO valid lifetime at
//     ~540s instead of prematurely dropping or extending deprecation.
//   - At true monotonic elapsed 600s, the wire PIO is omitted.
func TestPeerPDPIOMonotonicExpirySurvivesWallStepsCacheToSender20621(t *testing.T) {
	baseMono := time.Now()
	curNow := baseMono
	oldTimeNow := timeNowForRA
	timeNowForRA = func() time.Time { return curNow }
	t.Cleanup(func() { timeNowForRA = oldTimeNow })
	t.Cleanup(dhcp.SetClockForTesting(func() time.Time { return curNow }))

	storeNode1 := testStoreWithSetConfig(t, []string{
		"set chassis cluster cluster-id 1 node 1",
		"set chassis cluster authentication-key aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		"set chassis cluster no-private-rg-election",
		"set chassis cluster reth-count 2",
		"set chassis cluster redundancy-group 1 node 0 priority 200",
		"set chassis cluster redundancy-group 1 node 1 priority 100",
		"set interfaces ge-7/0/1 gigether-options redundant-parent reth1",
		"set interfaces reth1 redundant-ether-options redundancy-group 1",
		"set interfaces reth1 unit 0 family inet6",
	})

	ss := cluster.NewSessionSync(":0", "10.0.0.1:4785", nil)
	const grant = 600 * time.Second
	ss.RecordPeerPDPIOs([]cluster.PeerPDPIOEntry{
		{
			RAIface:        "reth1.0",
			Prefix:         netip.MustParsePrefix("2600:1234:9900::/64"),
			ValidRemaining: grant,
			InitialValid:   grant,
		},
	}, baseMono)

	d1 := &Daemon{
		store:       storeNode1,
		dhcp:        dhcp.NewManagerForTesting(nil),
		rgStates:    make(map[int]*rgStateMachine),
		sessionSync: ss,
	}
	d1.getOrCreateRGState(1).SetVRRP("reth1", true)

	desired, _ := d1.clusterRAConfigSets(storeNode1.ActiveConfig())
	if len(desired) != 1 || len(desired[0].Prefixes) != 1 {
		t.Fatalf("desired RA configs = %+v, want 1 config with 1 deprecated peer prefix", desired)
	}
	pfx := desired[0].Prefixes[0]
	if !pfx.ValidExpiresAtMonoSet {
		t.Fatal("#20621: merged peer PD PIO did not set ValidExpiresAtMonoSet=true")
	}
	peerEntries := ss.PeerPDPIOs(baseMono)
	if len(peerEntries) != 1 {
		t.Fatalf("PeerPDPIOs len = %d, want 1", len(peerEntries))
	}
	wantMono, ok := config.MonotonicExpiryNanos(peerEntries[0].ExpiresAt)
	if !ok || pfx.ValidExpiresAtMono != wantMono {
		t.Fatalf("ValidExpiresAtMono = %d (ok=%v), want %d", pfx.ValidExpiresAtMono, ok, wantMono)
	}

	findPIO := func(msg *ndp.RouterAdvertisement, want string) (*ndp.PrefixInformation, bool) {
		for _, opt := range msg.Options {
			pi, ok := opt.(*ndp.PrefixInformation)
			if ok && netip.PrefixFrom(pi.Prefix, int(pi.PrefixLength)).String() == want {
				return pi, true
			}
		}
		return nil, false
	}

	checkWireAt := func(t *testing.T, monoNow time.Time, wallShift time.Duration, wantInclude bool, wantValid time.Duration) {
		t.Helper()
		restoreClock := ra.SetClockForTesting(func() time.Time { return monoNow })
		defer restoreClock()
		rec, restoreListen := ra.InstallFakeListenForTesting()
		mgr := ra.New()
		defer func() {
			_ = mgr.Clear()
			restoreListen()
		}()

		shifted := *pfx
		// Shifting ValidExpiresAt by -wallShift simulates a +wallShift wall-clock
		// step relative to the recorded wall deadline while monotonic time is
		// governed strictly by monoNow vs ValidExpiresAtMono.
		shifted.ValidExpiresAt = pfx.ValidExpiresAt - int64(wallShift)
		cfg := []*config.RAInterfaceConfig{{
			Interface: "lo",
			Prefixes:  []*config.RAPrefix{&shifted},
		}}
		if err := mgr.Apply(cfg); err != nil {
			t.Fatalf("ra.Manager.Apply: %v", err)
		}
		ras := rec.WaitWrites("lo", 1, 2*time.Second)
		if len(ras) == 0 {
			t.Fatal("expected at least 1 RA write from sender")
		}
		pi, found := findPIO(ras[0], "2600:1234:9900::/64")
		if found != wantInclude {
			t.Fatalf("PIO present=%v, want %v (wallShift=%v)", found, wantInclude, wallShift)
		}
		if wantInclude && pi.ValidLifetime != wantValid {
			t.Fatalf("wire PIO ValidLifetime = %v, want %v (wallShift=%v)", pi.ValidLifetime, wantValid, wallShift)
		}
	}

	// 60s monotonic advance + 15m forward wall step: must still advertise 540s.
	t.Run("forward 15m wall step at 60s mono retains 540s", func(t *testing.T) {
		checkWireAt(t, baseMono.Add(60*time.Second), +15*time.Minute, true, 540*time.Second)
	})

	// 60s monotonic advance + 15m backward wall step: must still advertise 540s (no extension).
	t.Run("backward 15m wall step at 60s mono retains 540s", func(t *testing.T) {
		checkWireAt(t, baseMono.Add(60*time.Second), -15*time.Minute, true, 540*time.Second)
	})

	// 600s monotonic advance even with backward wall step: must omit expired PIO.
	t.Run("600s mono elapsed omits PIO despite backward wall step", func(t *testing.T) {
		checkWireAt(t, baseMono.Add(600*time.Second), -15*time.Minute, false, 0)
	})
}
