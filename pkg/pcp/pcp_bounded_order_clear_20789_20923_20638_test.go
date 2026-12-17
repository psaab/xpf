package pcp

import (
	"bytes"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestLeasesDisplayBoundedOverLargeTable20789(t *testing.T) {
	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	srv := New(DefaultConfig(), nil, now)

	const total = 160000
	srv.mu.Lock()
	for i := 0; i < total; i++ {
		// Deterministic descending insertion so selection must actually compare
		// and replace heap entries rather than taking the first 100 entries.
		idx := total - 1 - i
		ip := netip.AddrFrom4([4]byte{10, byte(idx >> 16), byte(idx >> 8), byte(idx)})
		port := uint16(1024 + (idx % 50000))
		extIP := netip.AddrFrom4([4]byte{198, 51, 100, byte(idx % 250)})
		extPort := uint16(20000 + (idx % 40000))
		k := leaseKey{vrf: 0, proto: 17, inAddr: ip, inPort: port}
		srv.leases[k] = &lease{
			key:         k,
			opcode:      OpMap,
			pool:        "cgnat",
			nonce:       Nonce{byte(idx), byte(idx >> 8)},
			client:      ip,
			filters:     []Filter{{PrefixLen: 24, RemotePort: 443, RemoteIP: netip.MustParseAddr("203.0.113.0")}},
			grant:       PinGrant{ExtAddr: extIP, ExtPort: extPort, Pool: "cgnat"},
			lifetimeSec: 600,
			created:     now,
			expires:     now.Add(600 * time.Second),
			heapIdx:     -1,
		}
	}
	srv.mu.Unlock()

	snap := srv.LeasesDisplayAt(now, 100)
	if snap.Total != total {
		t.Fatalf("snap.Total = %d, want %d", snap.Total, total)
	}
	if len(snap.Rows) != 100 {
		t.Fatalf("len(snap.Rows) = %d, want 100", len(snap.Rows))
	}
	dispConv, fullConv := srv.DisplaySnapshotCounts()
	if dispConv != 100 {
		t.Fatalf("display conversions = %d, want 100", dispConv)
	}
	if fullConv != 0 {
		t.Fatalf("full LeaseInfo conversions = %d, want 0", fullConv)
	}
	for i := 1; i < len(snap.Rows); i++ {
		if CompareLeaseDisplay(snap.Rows[i-1], snap.Rows[i]) >= 0 {
			t.Fatalf("row %d (%v) not strictly before row %d (%v)", i-1, snap.Rows[i-1].Internal, i, snap.Rows[i].Internal)
		}
	}
	if got := snap.Rows[0].Internal.Addr(); got != netip.MustParseAddr("10.0.0.0") {
		t.Fatalf("smallest row internal addr = %s, want 10.0.0.0", got)
	}
	if got := snap.Rows[0].FilterCount; got != 1 {
		t.Fatalf("smallest row FilterCount = %d, want 1", got)
	}
}

func TestFormatLeasesCanonicalOrderAndPreviewParity20923(t *testing.T) {
	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	leases := []LeaseInfo{
		{
			Opcode:   OpMap,
			Proto:    6,
			VRF:      0,
			Internal: netip.MustParseAddrPort("10.0.0.10:443"),
			External: netip.MustParseAddrPort("198.51.100.1:40010"),
			Client:   netip.MustParseAddr("10.0.0.10"),
			Expires:  now.Add(120 * time.Second),
		},
		{
			Opcode:   OpMap,
			Proto:    6,
			VRF:      0,
			Internal: netip.MustParseAddrPort("10.0.0.2:443"),
			External: netip.MustParseAddrPort("198.51.100.1:40002"),
			Client:   netip.MustParseAddr("10.0.0.2"),
			Expires:  now.Add(120 * time.Second),
		},
		{
			Opcode:   OpMap,
			Proto:    6,
			VRF:      0,
			Internal: netip.MustParseAddrPort("10.0.0.2:80"),
			External: netip.MustParseAddrPort("198.51.100.1:40001"),
			Client:   netip.MustParseAddr("10.0.0.2"),
			Expires:  now.Add(120 * time.Second),
		},
		{
			Opcode:   OpMap,
			Proto:    17,
			VRF:      0,
			Internal: netip.MustParseAddrPort("[2001:db8::10]:5060"),
			External: netip.MustParseAddrPort("[2001:db8:1::1]:50010"),
			Client:   netip.MustParseAddr("2001:db8::10"),
			Expires:  now.Add(120 * time.Second),
		},
		{
			Opcode:   OpMap,
			Proto:    17,
			VRF:      0,
			Internal: netip.MustParseAddrPort("[2001:db8::2]:5060"),
			External: netip.MustParseAddrPort("[2001:db8:1::1]:50002"),
			Client:   netip.MustParseAddr("2001:db8::2"),
			Expires:  now.Add(120 * time.Second),
		},
	}

	var localBuf bytes.Buffer
	FormatLeases(&localBuf, leases, now)
	lines := strings.Split(strings.TrimSuffix(localBuf.String(), "\n"), "\n")
	if len(lines) != 2+len(leases) {
		t.Fatalf("expected %d lines, got %d:\n%s", 2+len(leases), len(lines), localBuf.String())
	}
	wantOrder := []string{
		"10.0.0.2:80",
		"10.0.0.2:443",
		"10.0.0.10:443",
		"[2001:db8::2]:5060",
		"[2001:db8::10]:5060",
	}
	for i, want := range wantOrder {
		if !strings.Contains(lines[2+i], want) {
			t.Fatalf("row %d = %q, want %q\nfull output:\n%s", i, lines[2+i], want, localBuf.String())
		}
	}

	// First-K preview must match the exact first K rows of FormatLeases.
	const k = 3
	preview := SelectSmallestLeaseDisplays(leases, k)
	if preview.Total != len(leases) || len(preview.Rows) != k {
		t.Fatalf("preview = (total=%d, rows=%d), want (%d, %d)", preview.Total, len(preview.Rows), len(leases), k)
	}
	for i := 0; i < k; i++ {
		gotRow := strings.TrimSuffix(FormatLeaseDisplayRow(preview.Rows[i], now), "\n")
		if gotRow != lines[2+i] {
			t.Fatalf("preview row %d mismatch:\n got: %q\nwant: %q", i, gotRow, lines[2+i])
		}
	}
}

type pausableUnpinBackend20638 struct {
	mu          sync.Mutex
	activePins  map[[2]uint32]PinGrant
	nextExtPort uint16
	unpinCount  atomic.Int32
	pauseOnNth  int32
	pausedCh    chan struct{}
	releaseCh   chan struct{}
	pauseOnce   sync.Once
}

func newPausableUnpinBackend20638() *pausableUnpinBackend20638 {
	return &pausableUnpinBackend20638{
		activePins: make(map[[2]uint32]PinGrant),
	}
}

func (b *pausableUnpinBackend20638) IsInside(ifID uint16) bool { return ifID == 1 }
func (b *pausableUnpinBackend20638) IsLocal(netip.Addr) bool   { return false }
func (b *pausableUnpinBackend20638) Subscriber(netip.Addr, uint16) (Subscriber, bool) {
	return Subscriber{Rule: "rs1/r1", Pool: "cgnat", VRF: 0}, true
}
func (b *pausableUnpinBackend20638) Pin(req PinReq) (PinGrant, PinStatus) {
	b.mu.Lock()
	defer b.mu.Unlock()
	port := req.PreferPort
	if port == 0 {
		b.nextExtPort++
		port = 42000 + b.nextExtPort
	}
	ext := req.ExtAddr
	if !ext.IsValid() {
		ext = netip.MustParseAddr("198.51.100.20")
	}
	tok := [2]uint32{uint32(port), uint32(len(b.activePins)+1) + uint32(b.nextExtPort)*100}
	g := PinGrant{
		ExtAddr: ext,
		ExtPort: port,
		Pool:    req.Pool,
		Created: true,
		Token:   tok,
	}
	b.activePins[tok] = g
	return g, PinOK
}
func (b *pausableUnpinBackend20638) Renew(req PinRenewReq) (PinGrant, PinStatus) {
	return req.Grant, PinOK
}
func (b *pausableUnpinBackend20638) Unpin(g PinGrant) {
	n := b.unpinCount.Add(1)
	if b.pauseOnNth > 0 && n == b.pauseOnNth && b.pausedCh != nil && b.releaseCh != nil {
		b.pauseOnce.Do(func() { close(b.pausedCh) })
		<-b.releaseCh
	}
	b.mu.Lock()
	delete(b.activePins, g.Token)
	b.mu.Unlock()
}
func (b *pausableUnpinBackend20638) Filter(uint8, netip.AddrPort, netip.AddrPort) bool { return true }
func (b *pausableUnpinBackend20638) Log(LeaseEvent)                                    {}
func (b *pausableUnpinBackend20638) pinCount() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.activePins)
}

func TestClearDelayedUnpinDoesNotDeleteRecreatedPeerLease20638(t *testing.T) {
	t0 := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	primBE := newPausableUnpinBackend20638()
	stbyBE := newPausableUnpinBackend20638()
	primary := New(DefaultConfig(), primBE, t0)
	standby := New(DefaultConfig(), stbyBE, t0)

	var syncMu sync.Mutex
	var events []SyncEvent
	primary.SetSyncHook(func(ev SyncEvent) {
		syncMu.Lock()
		events = append(events, ev)
		syncMu.Unlock()
		switch ev.Kind {
		case LeaseCreated, LeaseRefreshed:
			standby.ImportSyncLease(t0.Add(time.Second), ev.Lease)
		case LeaseDeleted, LeaseExpired, LeaseCleared:
			standby.DeleteSyncLease(t0.Add(time.Second), ev.Lease)
		}
	})

	client := netip.MustParseAddr("100.64.0.10")
	oldNonce1 := Nonce{1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1}
	oldNonce2 := Nonce{2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2}
	newNonce1 := Nonce{9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9}

	resp1, _, ok := sendReq(t, primary, t0, "100.64.0.10:50000", 1, &Request{
		Version:      Version,
		Opcode:       OpMap,
		Lifetime:     300,
		ClientIP:     client,
		Nonce:        oldNonce1,
		Protocol:     17,
		InternalPort: 5001,
	})
	if !ok || resp1.Result != ResultSuccess {
		t.Fatalf("create lease 1 failed: ok=%v resp=%+v", ok, resp1)
	}
	resp2, _, ok := sendReq(t, primary, t0, "100.64.0.10:50000", 1, &Request{
		Version:      Version,
		Opcode:       OpMap,
		Lifetime:     300,
		ClientIP:     client,
		Nonce:        oldNonce2,
		Protocol:     17,
		InternalPort: 5002,
	})
	if !ok || resp2.Result != ResultSuccess {
		t.Fatalf("create lease 2 failed: ok=%v resp=%+v", ok, resp2)
	}
	if len(standby.LeasesAt(t0)) != 2 || stbyBE.pinCount() != 2 {
		t.Fatalf("standby initial leases=%d pins=%d, want 2 and 2", len(standby.LeasesAt(t0)), stbyBE.pinCount())
	}

	// Pause Clear on the 2nd backend Unpin.
	primBE.pauseOnNth = 2
	primBE.pausedCh = make(chan struct{})
	primBE.releaseCh = make(chan struct{})

	clearDone := make(chan int, 1)
	go func() {
		clearDone <- primary.Clear(netip.Addr{}, t0.Add(time.Second))
	}()

	<-primBE.pausedCh

	// Recreate key 1 while Clear is blocked in its 2nd Unpin.
	recreateResp, _, ok := sendReq(t, primary, t0.Add(2*time.Second), "100.64.0.10:50000", 1, &Request{
		Version:      Version,
		Opcode:       OpMap,
		Lifetime:     600,
		ClientIP:     client,
		Nonce:        newNonce1,
		Protocol:     17,
		InternalPort: 5001,
	})
	if !ok || recreateResp.Result != ResultSuccess {
		close(primBE.releaseCh)
		<-clearDone
		t.Fatalf("recreate lease 1 failed: ok=%v resp=%+v", ok, recreateResp)
	}

	close(primBE.releaseCh)
	if cleared := <-clearDone; cleared != 2 {
		t.Fatalf("Clear() = %d, want 2", cleared)
	}

	primLeases := primary.LeasesAt(t0.Add(2 * time.Second))
	stbyLeases := standby.LeasesAt(t0.Add(2 * time.Second))
	if len(primLeases) != 1 || len(stbyLeases) != 1 {
		t.Fatalf("post-clear leases primary=%d standby=%d, want 1 and 1", len(primLeases), len(stbyLeases))
	}
	if primLeases[0].Nonce != newNonce1 || stbyLeases[0].Nonce != newNonce1 {
		t.Fatalf("nonces primary=%x standby=%x, want %x", primLeases[0].Nonce, stbyLeases[0].Nonce, newNonce1)
	}
	if primLeases[0].External != stbyLeases[0].External {
		t.Fatalf("external mismatch primary=%v standby=%v", primLeases[0].External, stbyLeases[0].External)
	}
	if primBE.pinCount() != 1 || stbyBE.pinCount() != 1 {
		t.Fatalf("pins primary=%d standby=%d, want 1 and 1", primBE.pinCount(), stbyBE.pinCount())
	}

	// Direct receiver guard: an out-of-order DeleteSyncLease carrying the old
	// nonce must be rejected on standby and preserve the new lease + pin.
	obsoleteDel := SyncLease{
		Opcode:   OpMap,
		Proto:    17,
		VRF:      0,
		Nonce:    oldNonce1,
		Internal: netip.MustParseAddrPort("100.64.0.10:5001"),
		External: netip.AddrPortFrom(resp1.ExternalIP, resp1.ExternalPort),
		Client:   client,
		Epoch:    5,
	}
	if standby.DeleteSyncLease(t0.Add(3*time.Second), obsoleteDel) {
		t.Fatalf("DeleteSyncLease accepted obsolete nonce delete")
	}
	if len(standby.LeasesAt(t0.Add(3*time.Second))) != 1 || stbyBE.pinCount() != 1 {
		t.Fatalf("obsolete delete removed recreated lease/pin on standby")
	}

	// Control: a Clear without recreation removes all leases on both nodes.
	primBE.pauseOnNth = 0
	if cleared := primary.Clear(netip.Addr{}, t0.Add(4*time.Second)); cleared != 1 {
		t.Fatalf("control Clear() = %d, want 1", cleared)
	}
	if len(primary.LeasesAt(t0.Add(4*time.Second))) != 0 || len(standby.LeasesAt(t0.Add(4*time.Second))) != 0 {
		t.Fatalf("control clear left leases primary=%d standby=%d",
			len(primary.LeasesAt(t0.Add(4*time.Second))), len(standby.LeasesAt(t0.Add(4*time.Second))))
	}
	if primBE.pinCount() != 0 || stbyBE.pinCount() != 0 {
		t.Fatalf("control clear left pins primary=%d standby=%d", primBE.pinCount(), stbyBE.pinCount())
	}
}
