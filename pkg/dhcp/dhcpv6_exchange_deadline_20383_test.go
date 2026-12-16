package dhcp

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/insomniacslk/dhcp/dhcpv6"
	"github.com/insomniacslk/dhcp/dhcpv6/nclient6"
	"github.com/insomniacslk/dhcp/iana"
)

func TestV6ExchangeContextPreservesRFCDeadlines20383(t *testing.T) {
	base := context.Background()

	// Stateless Information-Request retains the 30s timeout.
	stCtx, stCancel := v6ExchangeContext(base, exchangeAcquire, true)
	defer stCancel()
	if dl, ok := stCtx.Deadline(); !ok || time.Until(dl) > v6StatelessExchangeTimeout+time.Second {
		t.Fatalf("stateless context deadline = (%v, %v), want ~%v cap", dl, ok, v6StatelessExchangeTimeout)
	}

	// Stateful RENEW, REBIND, REQUEST, and ACQUIRE must NOT impose a 30s cap
	// shorter than the caller's T2 / lease-expiry context deadline.
	wantDeadline := time.Now().Add(5 * time.Minute)
	parentCtx, parentCancel := context.WithDeadline(base, wantDeadline)
	defer parentCancel()

	for _, mode := range []dhcpExchangeMode{exchangeRenew, exchangeRebind, exchangeRequest, exchangeAcquire} {
		gotCtx, cancel := v6ExchangeContext(parentCtx, mode, false)
		dl, ok := gotCtx.Deadline()
		cancel()
		if !ok || !dl.Equal(wantDeadline) {
			t.Fatalf("mode %s deadline = (%v, %v), want caller deadline %v (must not truncate to 30s)", mode, dl, ok, wantDeadline)
		}
	}
}

func TestV6RenewRebindAndRequestRetransmitPast30s20383(t *testing.T) {
	// Spin up an in-process silent UDPv6 loopback sink so real v6SendAndRead
	// drives transmissions over a fake clock with zero wall-clock sleeps.
	srvConn, err := net.ListenUDP("udp6", &net.UDPAddr{IP: net.IPv6loopback, Port: 0})
	if err != nil {
		t.Fatalf("listen udp6 loopback: %v", err)
	}
	defer srvConn.Close()
	srvAddr := srvConn.LocalAddr().(*net.UDPAddr)

	cliConn, err := net.ListenUDP("udp6", &net.UDPAddr{IP: net.IPv6loopback, Port: 0})
	if err != nil {
		t.Fatalf("ListenUDP client: %v", err)
	}
	defer cliConn.Close()

	client, err := nclient6.NewWithConn(cliConn, net.HardwareAddr{0x02, 0x00, 0x00, 0x00, 0x00, 0x01},
		nclient6.WithRetry(1),
		nclient6.WithTimeout(v6ClientStepTimeout),
	)
	if err != nil {
		t.Fatalf("NewWithConn: %v", err)
	}
	defer client.Close()

	// Drain incoming UDP packets and record their decoded DHCPv6 messages.
	rxCh := make(chan *dhcpv6.Message, 64)
	go func() {
		buf := make([]byte, 2048)
		for {
			n, _, rerr := srvConn.ReadFromUDP(buf)
			if rerr != nil {
				return
			}
			if m, perr := dhcpv6.MessageFromBytes(buf[:n]); perr == nil {
				rxCh <- m
			}
		}
	}()

	drainMsgs := func() []*dhcpv6.Message {
		var out []*dhcpv6.Message
		for {
			select {
			case m := <-rxCh:
				out = append(out, m)
			default:
				return out
			}
		}
	}

	// 1. RENEW over a 180s T2 window must send retransmissions past 30s with
	// RFC 8415 REN_TIMEOUT=10s doubling and monotonically increasing ElapsedTime.
	t.Run("RENEW continues to T2 past 30s", func(t *testing.T) {
		drainMsgs()
		now := time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC)
		t2Window := 180 * time.Second
		pol := v6RenewRetransmitPolicy(false)
		pol.mrd = t2Window
		pol.now = func() time.Time { return now }
		pol.randUnit = func() float64 { return 0 }
		var waits []time.Duration
		pol.after = func(d time.Duration) <-chan time.Time {
			waits = append(waits, d)
			now = now.Add(d)
			ch := make(chan time.Time, 1)
			ch <- now
			return ch
		}

		msg, err := dhcpv6.NewMessage()
		if err != nil {
			t.Fatal(err)
		}
		msg.MessageType = dhcpv6.MessageTypeRenew
		msg.AddOption(dhcpv6.OptClientID(&dhcpv6.DUIDLL{HWType: iana.HWTypeEthernet, LinkLayerAddr: net.HardwareAddr{1, 2, 3, 4, 5, 6}}))

		exCtx, cancel := v6ExchangeContext(context.Background(), exchangeRenew, false)
		defer cancel()
		_, err = v6SendAndRead(exCtx, client, srvAddr, msg, func(*dhcpv6.Message) bool { return false }, pol)
		if err == nil {
			t.Fatal("expected ErrNoResponse on silent server")
		}
		// Waits for 180s with IRT=10s, rand=0: 10s, 20s, 40s, 80s, 30s (clamped to MRD) = 5 transmissions!
		if len(waits) < 5 {
			t.Fatalf("RENEW waits = %v (count %d), want >= 5 retransmissions across 180s T2 window", waits, len(waits))
		}
		var total time.Duration
		for _, w := range waits {
			total += w
		}
		if total != t2Window {
			t.Fatalf("RENEW total retransmit duration = %v, want %v", total, t2Window)
		}
	})

	// 2. REQUEST reaches full REQ_MAX_RC = 10 transmissions past 30s.
	t.Run("REQUEST reaches REQ_MAX_RC=10 past 30s", func(t *testing.T) {
		drainMsgs()
		now := time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC)
		pol := v6RequestRetransmitPolicy()
		pol.now = func() time.Time { return now }
		pol.randUnit = func() float64 { return 0 }
		var waits []time.Duration
		pol.after = func(d time.Duration) <-chan time.Time {
			waits = append(waits, d)
			now = now.Add(d)
			ch := make(chan time.Time, 1)
			ch <- now
			return ch
		}

		msg, err := dhcpv6.NewMessage()
		if err != nil {
			t.Fatal(err)
		}
		msg.MessageType = dhcpv6.MessageTypeRequest
		msg.AddOption(dhcpv6.OptClientID(&dhcpv6.DUIDLL{HWType: iana.HWTypeEthernet, LinkLayerAddr: net.HardwareAddr{1, 2, 3, 4, 5, 6}}))

		exCtx, cancel := v6ExchangeContext(context.Background(), exchangeRequest, false)
		defer cancel()
		_, err = v6SendAndRead(exCtx, client, srvAddr, msg, func(*dhcpv6.Message) bool { return false }, pol)
		if err == nil {
			t.Fatal("expected ErrNoResponse on silent server")
		}
		if len(waits) != v6RequestMRC {
			t.Fatalf("REQUEST attempts = %d (waits=%v), want REQ_MAX_RC=%d", len(waits), waits, v6RequestMRC)
		}
		var total time.Duration
		for _, w := range waits {
			total += w
		}
		if total <= 30*time.Second {
			t.Fatalf("REQUEST total duration = %v, expected > 30s to reach REQ_MAX_RC=%d", total, v6RequestMRC)
		}
	})
}

func TestV6RenewAndRebindExchangeDeadlinesInfiniteAndShorterPD20383(t *testing.T) {
	now := time.Date(2026, 12, 16, 2, 0, 0, 0, time.UTC)

	t.Run("infinite lifetime REBIND and no-T2 RENEW get finite caps", func(t *testing.T) {
		// !plan.finiteExp (0xffffffff infinite lease) with no deadline on leaseCtx:
		// both REBIND and no-T2 RENEW must get finite deadlines instead of hanging forever.
		lease := &Lease{
			Interface: "wan0",
			Family:    AFInet6,
			Address:   netip.MustParsePrefix("2606:4700::50/128"),
			LeaseTime: infiniteLifetime,
			Obtained:  now.Add(-time.Hour),
			RenewAt:   1800 * time.Second,
			RebindAt:  3150 * time.Second,
		}
		plan := planV6RenewalCycle(lease, nil, now, false, nil)
		if plan.finiteExp {
			t.Fatalf("infinite lease plan.finiteExp = true, want false")
		}

		rebindCtx, cancelRebind := v6RebindExchangeContext(context.Background(), now, false, plan, nil)
		defer cancelRebind()
		dl, ok := rebindCtx.Deadline()
		if !ok {
			t.Fatal("infinite-lease REBIND context has no deadline (would hang forever)")
		}
		if rem := time.Until(dl); rem <= 0 || rem > v6RebindMRT+time.Second {
			t.Fatalf("infinite-lease REBIND remaining deadline = %v, want (0, %v]", rem, v6RebindMRT)
		}

		noT2Plan := plan
		noT2Plan.hasT2 = false
		renewCtx, cancelRenew := v6RenewExchangeContext(context.Background(), now, false, noT2Plan, nil)
		defer cancelRenew()
		rdl, rok := renewCtx.Deadline()
		if !rok {
			t.Fatal("infinite-lease no-T2 RENEW context has no deadline (would hang forever)")
		}
		if rem := time.Until(rdl); rem <= 0 || rem > v6RenewMRT+time.Second {
			t.Fatalf("infinite-lease no-T2 RENEW remaining deadline = %v, want (0, %v]", rem, v6RenewMRT)
		}
	})

	t.Run("mixed long IA_NA and shorter IA_PD bounds REBIND to PD expiry", func(t *testing.T) {
		leaseCtx, cancelLease := context.WithTimeout(context.Background(), 24*time.Hour)
		defer cancelLease()

		shortPD := DelegatedPrefix{
			Interface:     "wan0",
			Prefix:        netip.MustParsePrefix("2606:4700:2000::/56"),
			ValidLifetime: 120 * time.Second,
			Obtained:      now.Add(-90 * time.Second), // 30s remaining
		}
		plan := v6RenewalPlan{ok: true, finiteExp: true}

		rebindCtx, cancelRebind := v6RebindExchangeContext(leaseCtx, now, false, plan, []DelegatedPrefix{shortPD})
		defer cancelRebind()
		dl, ok := rebindCtx.Deadline()
		if !ok {
			t.Fatal("mixed IA_NA + shorter IA_PD REBIND context has no deadline")
		}
		if rem := time.Until(dl); rem <= 0 || rem > 35*time.Second {
			t.Fatalf("mixed IA_NA + shorter IA_PD REBIND deadline remaining = %v, want ~30s (not 24h IA_NA expiry)", rem)
		}
	})

	t.Run("finite IA_NA without shorter PD keeps leaseCtx deadline", func(t *testing.T) {
		wantDL := time.Now().Add(4 * time.Minute)
		leaseCtx, cancelLease := context.WithDeadline(context.Background(), wantDL)
		defer cancelLease()

		longPD := DelegatedPrefix{
			Interface:     "wan0",
			Prefix:        netip.MustParsePrefix("2606:4700:2001::/56"),
			ValidLifetime: 2 * time.Hour,
			Obtained:      now,
		}
		plan := v6RenewalPlan{ok: true, finiteExp: true}

		rebindCtx, cancelRebind := v6RebindExchangeContext(leaseCtx, now, false, plan, []DelegatedPrefix{longPD})
		defer cancelRebind()
		dl, ok := rebindCtx.Deadline()
		if !ok || !dl.Equal(wantDL) {
			t.Fatalf("finite IA_NA REBIND deadline = (%v, %v), want leaseCtx deadline %v", dl, ok, wantDL)
		}
	})
}
