package ipsec

import (
	"errors"
	"fmt"
	"slices"
	"sync"
	"testing"
	"time"
)

// TestOnTrafficFastRejectFailoverAndRejectingBackupRecovery20117 verifies that:
//  1. `swanctl --counters --all --raw` is invoked (strongSwan omits per-conn
//     counters without `--all`), and an empty `counters {}` reply seeds a 0
//     baseline for idle connections;
//  2. A genuinely idle on-traffic multi-address gateway (empty counters /
//     unchanged ike-init-out-req, no SA, no initiate failure) never rotates;
//  3. The very first sub-poll rejected trap dial (counters {} -> gw1
//     ike-init-out-req=1 while --list-sas observes no CONNECTING SA) rotates to
//     the backup peer;
//  4. When that backup also rejects post-rotation initiation (in < 5 s, leaving
//     no SA on the next poll), the gateway does NOT stay permanently pinned to
//     the rejecting backup — after cooldown it rotates to the next peer;
//  5. An explicit InitiateConnection failure triggers failover for on-traffic
//     targets without a sampled CONNECTING SA, while preserving initial dwell
//     for establish-tunnels immediately targets (#20117).
func TestOnTrafficFastRejectFailoverAndRejectingBackupRecovery20117(t *testing.T) {
	dir := t.TempDir()
	m := NewWithConfigDir(dir)

	now := time.Date(2026, 12, 16, 7, 0, 0, 0, time.UTC)
	m.ConfigurePeerFailover(PeerFailoverConfig{
		Timeout:    15 * time.Second,
		MaxBackoff: 60 * time.Second,
		Now:        func() time.Time { return now },
	})

	var mu sync.Mutex
	saOut := ""
	initOutReq := 0
	initErr := error(nil)
	sawCountersAll := false
	m.swanctl = func(args ...string) ([]byte, error) {
		mu.Lock()
		defer mu.Unlock()
		if len(args) == 0 {
			return []byte("ok\n"), nil
		}
		switch args[0] {
		case "--list-sas":
			return []byte(saOut), nil
		case "--counters":
			if !slices.Contains(args, "--all") {
				// Simulate real strongSwan without --all: global counters only,
				// no per-connection section.
				return []byte("get-counters reply { counters { ike-init-out-req=99 } }\n"), nil
			}
			sawCountersAll = true
			if initOutReq == 0 {
				// Before any dial, strongSwan omits untouched connections from counters {}.
				return []byte("get-counters reply { counters {} }\n"), nil
			}
			return []byte(fmt.Sprintf("get-counters reply { counters { gw1 { ike-init-out-req=%d } } }\n", initOutReq)), nil
		case "--load-all":
			return []byte("loaded 1 of 1 connections, 0 failed to load\n"), nil
		case "--initiate":
			if initErr != nil {
				return []byte("initiate failed: NO_PROPOSAL_CHOSEN\n"), initErr
			}
			return []byte("initiate completed\n"), nil
		default:
			return []byte("ok\n"), nil
		}
	}

	cfg := multiAddrTestConfig("198.51.100.1,198.51.100.2,198.51.100.3", "on-traffic")
	if err := m.Apply(cfg); err != nil {
		t.Fatalf("Apply: %v", err)
	}

	// 1. Genuinely idle on-traffic tunnel (`counters {}`) seeds baseline 0 and never rotates.
	for range 5 {
		now = now.Add(5 * time.Second)
		if d, err := m.ReconcilePeerFailover(cfg, UnknownGeneration, ApplyHooks{}); err != nil || len(d) != 0 {
			t.Fatalf("idle on-traffic tick rotated unexpectedly: decisions=%+v err=%v", d, err)
		}
	}
	mu.Lock()
	usedAll := sawCountersAll
	mu.Unlock()
	if !usedAll {
		t.Fatal("listOnTrafficDialCounters must pass --all to swanctl --counters (#20117)")
	}

	// 2. Traffic triggers the very first trap dial to .1 that gets rejected
	//    (NO_PROPOSAL_CHOSEN) in 10 ms between two 5 s polls: --list-sas is
	//    empty, and counters transitions from `counters {}` -> `gw1 { ike-init-out-req=1 }`.
	//    Backup .2 also rejects post-rotation initiation.
	mu.Lock()
	initOutReq = 1
	initErr = errors.New("NO_PROPOSAL_CHOSEN")
	mu.Unlock()
	now = now.Add(5 * time.Second)
	d, err := m.ReconcilePeerFailover(cfg, UnknownGeneration, ApplyHooks{})
	if len(d) != 1 || d[0].FromPeer != "198.51.100.1" || d[0].ToPeer != "198.51.100.2" {
		t.Fatalf("first sub-poll rejected primary must rotate .1 -> .2 (#20117): decisions=%+v err=%v", d, err)
	}
	if err == nil {
		t.Fatal("expected post-rotation initiate error against rejecting backup .2")
	}

	// 3. Rejecting backup .2 returned an initiate error and has no SA on the
	//    next poll. Before cooldown (5s < 15s) it must wait; once cooldown
	//    elapses it must rotate away from rejecting .2 to healthy .3!
	now = now.Add(5 * time.Second)
	if d, err := m.ReconcilePeerFailover(cfg, UnknownGeneration, ApplyHooks{}); err != nil || len(d) != 0 {
		t.Fatalf("pre-cooldown tick rotated too early: decisions=%+v err=%v", d, err)
	}

	mu.Lock()
	initErr = nil // .3 is healthy
	mu.Unlock()
	now = now.Add(10 * time.Second) // 15s since rotation to .2
	d, err = m.ReconcilePeerFailover(cfg, UnknownGeneration, ApplyHooks{})
	if err != nil {
		t.Fatalf("rotation off rejecting backup .2 failed: %v", err)
	}
	if len(d) != 1 || d[0].FromPeer != "198.51.100.2" || d[0].ToPeer != "198.51.100.3" {
		t.Fatalf("rejecting backup .2 remained pinned instead of rotating to .3 (#20117): decisions=%+v", d)
	}
	if got := m.ActiveRemotePeer("gw1"); got != "198.51.100.3" {
		t.Fatalf("persisted active peer = %q, want 198.51.100.3", got)
	}

	// 4. Once .3 establishes, health resets cleanly; if it later idles out with
	//    no new dial attempts, it stays on .3 and does not rotate.
	mu.Lock()
	saOut = sampleEstablishedSA("gw1", "vpn1", "198.51.100.3")
	mu.Unlock()
	now = now.Add(5 * time.Second)
	if d, err := m.ReconcilePeerFailover(cfg, UnknownGeneration, ApplyHooks{}); err != nil || len(d) != 0 {
		t.Fatalf("established tick rotated: decisions=%+v err=%v", d, err)
	}

	// Explicit InitiateConnection failure without counters advance also rotates.
	mu.Lock()
	saOut = ""
	initErr = errors.New("AUTH_FAILED")
	mu.Unlock()
	// Seed counter baseline on idle poll (initOutReq unchanged at 1 -> no rotate).
	now = now.Add(20 * time.Second)
	if d, err := m.ReconcilePeerFailover(cfg, UnknownGeneration, ApplyHooks{}); err != nil || len(d) != 0 {
		t.Fatalf("post-established idle tick rotated without new dial: decisions=%+v err=%v", d, err)
	}
	// Now an explicit InitiateConnection("vpn1") fails against .3.
	if err := m.InitiateConnection("vpn1"); err == nil {
		t.Fatal("expected explicit InitiateConnection failure")
	}
	mu.Lock()
	initErr = nil
	mu.Unlock()
	now = now.Add(5 * time.Second)
	d, err = m.ReconcilePeerFailover(cfg, UnknownGeneration, ApplyHooks{})
	if err != nil {
		t.Fatalf("post-explicit-initiate-failure failover: %v", err)
	}
	if len(d) != 1 || d[0].FromPeer != "198.51.100.3" || d[0].ToPeer != "198.51.100.1" {
		t.Fatalf("explicit initiate failure must rotate .3 -> .1 (#20117): decisions=%+v", d)
	}

	// 5. Immediate target with an explicit InitiateConnection failure must still
	//    respect initial dwell when lastFailoverAt is zero (#20117).
	t.Run("immediate target preserves initial dwell on explicit initiate failure", func(t *testing.T) {
		immDir := t.TempDir()
		im := NewWithConfigDir(immDir)
		immNow := time.Date(2026, 12, 16, 8, 0, 0, 0, time.UTC)
		im.ConfigurePeerFailover(PeerFailoverConfig{
			Timeout:    15 * time.Second,
			MaxBackoff: 60 * time.Second,
			Now:        func() time.Time { return immNow },
		})
		immInitErr := errors.New("transient initiate failure")
		im.swanctl = func(args ...string) ([]byte, error) {
			if len(args) > 0 && args[0] == "--list-sas" {
				return []byte(""), nil
			}
			if len(args) > 0 && args[0] == "--load-all" {
				return []byte("loaded 1 of 1 connections, 0 failed to load\n"), nil
			}
			if len(args) > 0 && args[0] == "--initiate" {
				return []byte("failed\n"), immInitErr
			}
			return []byte("ok\n"), nil
		}
		immCfg := multiAddrTestConfig("198.51.100.1,198.51.100.2", "immediately")
		if err := im.Apply(immCfg); err != nil {
			t.Fatalf("Apply immediate: %v", err)
		}
		// Seed target entry at T=0, then trigger explicit InitiateConnection error.
		if d, err := im.ReconcilePeerFailover(immCfg, UnknownGeneration, ApplyHooks{}); err != nil || len(d) != 0 {
			t.Fatalf("seed immediate tick: d=%+v err=%v", d, err)
		}
		_ = im.InitiateConnection("vpn1")

		// At +5s (< 15s dwell), immediate target must NOT bypass dwell.
		immNow = immNow.Add(5 * time.Second)
		if d, err := im.ReconcilePeerFailover(immCfg, UnknownGeneration, ApplyHooks{}); err != nil || len(d) != 0 {
			t.Fatalf("immediate target bypassed initial dwell after InitiateConnection error: d=%+v err=%v", d, err)
		}
		// At +15s (>= 15s dwell), immediate target rotates normally.
		immInitErr = nil
		immNow = immNow.Add(10 * time.Second)
		d, err := im.ReconcilePeerFailover(immCfg, UnknownGeneration, ApplyHooks{})
		if err != nil {
			t.Fatalf("immediate target post-dwell failover: %v", err)
		}
		if len(d) != 1 || d[0].ToPeer != "198.51.100.2" {
			t.Fatalf("immediate target post-dwell decisions = %+v, want rotate to .2", d)
		}
	})
}
