package pcp

import (
	"encoding/hex"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestFormatAttributionOmitsNonce20418(t *testing.T) {
	nonce := Nonce{0xde, 0xad, 0xbe, 0xef, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88}
	nonceHex := hex.EncodeToString(nonce[:])

	kinds := []LeaseEventKind{
		LeaseCreated,
		LeaseRefreshed,
		LeaseDeleted,
		LeaseExpired,
		LeaseCleared,
		LeaseSynced,
	}
	opcodes := []uint8{OpMap, OpPeer}

	for _, kind := range kinds {
		for _, op := range opcodes {
			ev := LeaseEvent{
				Kind: kind,
				Lease: LeaseInfo{
					Opcode:      op,
					Proto:       17,
					VRF:         42,
					Pool:        "cgn-pool",
					Nonce:       nonce,
					Internal:    netip.MustParseAddrPort("10.0.1.5:5000"),
					External:    netip.MustParseAddrPort("198.51.100.10:41234"),
					Remote:      netip.MustParseAddrPort("203.0.113.9:443"),
					Client:      netip.MustParseAddr("10.0.1.5"),
					LifetimeSec: 600,
				},
			}
			rec := ev.FormatAttribution()
			if strings.Contains(strings.ToLower(rec), nonceHex) {
				t.Fatalf("kind=%s op=%s leaked hex nonce %q in attribution %q", kind, OpcodeName(op), nonceHex, rec)
			}
			if strings.Contains(rec, "nonce=") {
				t.Fatalf("kind=%s op=%s emitted nonce field in attribution %q", kind, OpcodeName(op), rec)
			}
			for _, want := range []string{
				"PCP_NAT_EVENT action=" + kind.String(),
				"opcode=" + OpcodeName(op),
				"client=10.0.1.5",
				"internal=10.0.1.5:5000",
				"external=198.51.100.10:41234",
				"lifetime=600s",
			} {
				if !strings.Contains(rec, want) {
					t.Fatalf("kind=%s op=%s attribution %q missing %q", kind, OpcodeName(op), rec, want)
				}
			}
		}
	}
}

func TestServerLifecycleLogsNeverExposeNonce20418(t *testing.T) {
	now := time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC)
	be := newFakeBackend()
	srv := New(DefaultConfig(), be, now)

	nonce := Nonce{0xaa, 0xbb, 0xcc, 0xdd, 0x01, 0x02, 0x03, 0x04, 0xfe, 0xed, 0xfa, 0xce}
	nonceHex := hex.EncodeToString(nonce[:])
	src := netip.MustParseAddrPort("100.64.0.10:5350")

	// CREATE
	req := Request{
		Version:      Version,
		Opcode:       OpMap,
		Lifetime:     300,
		ClientIP:     src.Addr(),
		Nonce:        nonce,
		Protocol:     17,
		InternalPort: 5000,
	}
	if resp := srv.Handle(now, EncodeRequest(&req), src, 1); len(resp) == 0 {
		t.Fatal("expected CREATE response")
	}
	// RENEW
	if resp := srv.Handle(now.Add(10*time.Second), EncodeRequest(&req), src, 1); len(resp) == 0 {
		t.Fatal("expected RENEW response")
	}
	// DELETE
	delReq := req
	delReq.Lifetime = 0
	if resp := srv.Handle(now.Add(20*time.Second), EncodeRequest(&delReq), src, 1); len(resp) == 0 {
		t.Fatal("expected DELETE response")
	}

	be.mu.Lock()
	events := append([]LeaseEvent(nil), be.events...)
	be.mu.Unlock()
	if len(events) < 3 {
		t.Fatalf("expected >=3 lifecycle events, got %d", len(events))
	}
	for i, ev := range events {
		rec := ev.FormatAttribution()
		if strings.Contains(strings.ToLower(rec), nonceHex) || strings.Contains(rec, "nonce=") {
			t.Fatalf("event[%d] (%s) exposed nonce: %q", i, ev.Kind, rec)
		}
	}
}
