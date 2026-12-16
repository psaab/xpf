package pcp

import (
	"context"
	"encoding/binary"
	"net"
	"sync"
	"testing"
	"time"
)

func TestEncodeAndRateLimitUnsolicitedAnnounce20180(t *testing.T) {
	pkt := EncodeUnsolicitedAnnounce(42)
	if len(pkt) != HeaderLen {
		t.Fatalf("len(EncodeUnsolicitedAnnounce) = %d, want %d", len(pkt), HeaderLen)
	}
	if pkt[0] != Version || pkt[1] != (OpAnnounce|flagResponse) || pkt[3] != ResultSuccess {
		t.Fatalf("unexpected header bytes: %x", pkt[:4])
	}
	if lifetime := binary.BigEndian.Uint32(pkt[4:8]); lifetime != 0 {
		t.Fatalf("lifetime = %d, want 0", lifetime)
	}
	if epoch := binary.BigEndian.Uint32(pkt[8:12]); epoch != 42 {
		t.Fatalf("epoch = %d, want 42", epoch)
	}

	t0 := time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)
	srv := New(Config{}, nil, t0)
	ln, err := NewReconcilingListener(srv, func(b ListenBinding) (*net.UDPConn, error) {
		return net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	})
	if err != nil {
		t.Fatalf("NewReconcilingListener: %v", err)
	}
	ln.Start(context.Background())
	defer ln.Close()

	type sentPkt struct {
		dev string
		dst string
		pkt []byte
	}
	var mu sync.Mutex
	var sent []sentPkt
	ln.SetAnnounceSendFn(func(b ListenBinding, _ *net.UDPConn, dst *net.UDPAddr, p []byte) error {
		mu.Lock()
		sent = append(sent, sentPkt{dev: b.Device, dst: dst.String(), pkt: append([]byte(nil), p...)})
		mu.Unlock()
		return nil
	})

	failed, err := ln.Reconcile([]ListenBinding{
		{Network: "udp", Address: ":5351", Device: "ge-0-0-1", IfID: 10},
		{Network: "udp4", Address: ":5351", Device: "vrf-a", IfID: 11},
	})
	if err != nil || len(failed) != 0 {
		t.Fatalf("Reconcile failed: failed=%v err=%v", failed, err)
	}

	// First emission at t0+5s sends IPv4+IPv6 on dual-stack ge-0-0-1 and IPv4 on vrf-a (3 datagrams).
	n := ln.AnnounceStateLoss(t0.Add(5 * time.Second))
	if n != 3 {
		t.Fatalf("first AnnounceStateLoss = %d, want 3", n)
	}

	// Immediate second emission within 1s RFC 6887 §14.1.3 cooldown is rate-limited to 0.
	if n2 := ln.AnnounceStateLoss(t0.Add(5*time.Second + 500*time.Millisecond)); n2 != 0 {
		t.Fatalf("rate-limited AnnounceStateLoss = %d, want 0", n2)
	}

	// After >= 1s cooldown and Reset, new emission carries the reset epoch (0).
	resetAt := t0.Add(7 * time.Second)
	srv.Reset(resetAt, nil)
	if n3 := ln.AnnounceStateLoss(resetAt); n3 != 3 {
		t.Fatalf("post-reset AnnounceStateLoss = %d, want 3", n3)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(sent) != 6 {
		t.Fatalf("total sent datagrams = %d, want 6", len(sent))
	}
	// First burst carried epoch 5; post-reset burst carried epoch 0.
	if ep := binary.BigEndian.Uint32(sent[0].pkt[8:12]); ep != 5 {
		t.Fatalf("first burst epoch = %d, want 5", ep)
	}
	if ep := binary.BigEndian.Uint32(sent[3].pkt[8:12]); ep != 0 {
		t.Fatalf("post-reset burst epoch = %d, want 0", ep)
	}
	// Verify RFC 6887 multicast client port 5350 destinations.
	if sent[0].dst != "224.0.0.1:5350" || sent[1].dst != "[ff02::1]:5350" || sent[2].dst != "224.0.0.1:5350" {
		t.Fatalf("unexpected multicast destinations: %s, %s, %s", sent[0].dst, sent[1].dst, sent[2].dst)
	}
}
