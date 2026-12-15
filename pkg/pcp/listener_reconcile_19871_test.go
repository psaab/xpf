package pcp

import (
	"context"
	"net"
	"testing"
	"time"
)

// #19871: Replacing a binding on the exact same UDP Address (changing IfID or
// Network) must close the old socket BEFORE opening the replacement so the
// first Reconcile call succeeds without self-inflicted EADDRINUSE.
func TestReconcilingListenerReplacesSameAddressBindingWithoutEADDRINUSE19871(t *testing.T) {
	srv := New(DefaultConfig(), &fakeBackend{}, time.Now())
	ln, err := NewReconcilingListener(srv, nil)
	if err != nil {
		t.Fatalf("NewReconcilingListener: %v", err)
	}
	ln.Start(context.Background())
	defer ln.Close()

	// Pick a free loopback UDP port by binding port 0, grabbing its port, and closing.
	probe, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("probe udp4: %v", err)
	}
	addr := probe.LocalAddr().String()
	_ = probe.Close()

	// 1. Bind (udp4, addr, IfID=10).
	failed, err := ln.Reconcile([]ListenBinding{{
		Network: "udp4",
		Address: addr,
		IfID:    10,
	}})
	if err != nil || len(failed) != 0 {
		t.Fatalf("initial Reconcile: failed=%+v err=%v", failed, err)
	}

	// 2. Replace with (udp4, addr, IfID=20) on the exact same Address: MUST succeed on first call!
	failed, err = ln.Reconcile([]ListenBinding{{
		Network: "udp4",
		Address: addr,
		IfID:    20,
	}})
	if err != nil || len(failed) != 0 {
		t.Fatalf("in-place IfID replacement on same Address failed (EADDRINUSE?): failed=%+v err=%v", failed, err)
	}
	active := ln.ActiveBindings()
	if len(active) != 1 || active[0].IfID != 20 || active[0].Address != addr {
		t.Fatalf("active after IfID replace = %+v, want IfID=20 addr=%s", active, addr)
	}

	// 3. Replace Network ("udp4" -> "udp") on the exact same Address: MUST succeed on first call!
	failed, err = ln.Reconcile([]ListenBinding{{
		Network: "udp",
		Address: addr,
		IfID:    20,
	}})
	if err != nil || len(failed) != 0 {
		t.Fatalf("in-place Network replacement on same Address failed: failed=%+v err=%v", failed, err)
	}
	active = ln.ActiveBindings()
	if len(active) != 1 || active[0].Network != "udp" {
		t.Fatalf("active after Network replace = %+v, want Network=udp", active)
	}
}
