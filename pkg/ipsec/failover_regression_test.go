package ipsec

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/config"
)

func TestIdleReplacementDoesNotInheritStaleDial19627(t *testing.T) {
	t.Run("remove and recreate same-named idle on-traffic gateway with new peers", func(t *testing.T) {
		dir := t.TempDir()
		m := NewWithConfigDir(dir)
		now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
		m.ConfigurePeerFailover(PeerFailoverConfig{
			Timeout: 10 * time.Second,
			Now:     func() time.Time { return now },
		})

		saOut := sampleConnectingSA("gw1", "198.51.100.1")
		var initiated []string
		m.swanctl = func(args ...string) ([]byte, error) {
			if len(args) > 0 && args[0] == "--list-sas" {
				return []byte(saOut), nil
			}
			if len(args) > 0 && args[0] == "--load-all" {
				return []byte("loaded 1 of 1 connections, 0 failed to load\n"), nil
			}
			if len(args) > 0 && args[0] == "--initiate" {
				initiated = append(initiated, strings.Join(args, " "))
			}
			return []byte("ok\n"), nil
		}

		orig := multiAddrTestConfig("198.51.100.1,198.51.100.2", "on-traffic")
		if err := m.Apply(orig); err != nil {
			t.Fatalf("Apply orig: %v", err)
		}
		// Seed one CONNECTING observation on orig (not enough dwell to rotate yet).
		if decs, err := m.ReconcilePeerFailover(orig, UnknownGeneration, ApplyHooks{}); err != nil || len(decs) != 0 {
			t.Fatalf("seed connecting: decs=%+v err=%v", decs, err)
		}

		// Remove the gateway (empty IPsec config) and apply.
		empty := &config.IPsecConfig{}
		if err := m.Apply(empty); err != nil {
			t.Fatalf("Apply empty: %v", err)
		}

		// Re-add an idle replacement with the same name and new peers, no live SA.
		saOut = ""
		replacement := multiAddrTestConfig("203.0.113.1,203.0.113.2", "on-traffic")
		if err := m.Apply(replacement); err != nil {
			t.Fatalf("Apply replacement: %v", err)
		}

		now = now.Add(5 * time.Second)
		decs, err := m.ReconcilePeerFailover(replacement, UnknownGeneration, ApplyHooks{})
		if err != nil {
			t.Fatalf("ReconcilePeerFailover replacement: %v", err)
		}
		if len(decs) != 0 {
			t.Fatalf("idle replacement must not inherit prior CONNECTING and rotate, got %+v", decs)
		}
		if len(initiated) != 0 {
			t.Fatalf("idle replacement must not initiate children, got %v", initiated)
		}
		if got := m.ActiveRemotePeer("gw1"); got != "" {
			t.Fatalf("idle replacement active peer = %q, want empty", got)
		}
	})

	t.Run("remove and recreate same-named idle gateway with identical peers", func(t *testing.T) {
		dir := t.TempDir()
		m := NewWithConfigDir(dir)
		now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
		m.ConfigurePeerFailover(PeerFailoverConfig{
			Timeout: 10 * time.Second,
			Now:     func() time.Time { return now },
		})

		saOut := sampleConnectingSA("gw1", "198.51.100.1")
		m.swanctl = func(args ...string) ([]byte, error) {
			if len(args) > 0 && args[0] == "--list-sas" {
				return []byte(saOut), nil
			}
			if len(args) > 0 && args[0] == "--load-all" {
				return []byte("loaded 1 of 1 connections, 0 failed to load\n"), nil
			}
			return []byte("ok\n"), nil
		}

		cfg := multiAddrTestConfig("198.51.100.1,198.51.100.2", "on-traffic")
		if err := m.Apply(cfg); err != nil {
			t.Fatalf("Apply: %v", err)
		}
		if decs, err := m.ReconcilePeerFailover(cfg, UnknownGeneration, ApplyHooks{}); err != nil || len(decs) != 0 {
			t.Fatalf("seed connecting: decs=%+v err=%v", decs, err)
		}
		if err := m.Apply(&config.IPsecConfig{}); err != nil {
			t.Fatalf("Apply empty: %v", err)
		}
		saOut = ""
		if err := m.Apply(cfg); err != nil {
			t.Fatalf("re-Apply: %v", err)
		}
		now = now.Add(5 * time.Second)
		if decs, err := m.EvaluatePeerFailover(cfg, nil); err != nil || len(decs) != 0 {
			t.Fatalf("recreated idle gateway with same peers rotated: decs=%+v err=%v", decs, err)
		}
	})

	t.Run("in-place peer identity change resets sawConnecting directly in evaluator", func(t *testing.T) {
		m := NewWithConfigDir(t.TempDir())
		now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
		m.ConfigurePeerFailover(PeerFailoverConfig{
			Timeout: 10 * time.Second,
			Now:     func() time.Time { return now },
		})

		t1 := []MultiAddrTarget{{
			ConnName:   "gw1",
			LocalAddr:  "198.51.100.10",
			Addrs:      []string{"198.51.100.1", "198.51.100.2"},
			ChildNames: []string{"vpn1"},
		}}
		sas := []SAStatus{{ConnectionName: "gw1", Name: "gw1", State: "CONNECTING"}}
		if decs := m.evaluatePeerFailoverWithSAs(now, t1, sas); len(decs) != 0 {
			t.Fatalf("seed connecting rotated early: %+v", decs)
		}

		// Backward clock step (#19401) on same identity must still clamp cleanly without rotating.
		if decs := m.evaluatePeerFailoverWithSAs(now.Add(-5*time.Second), t1, sas); len(decs) != 0 {
			t.Fatalf("backward clock step rotated early: %+v", decs)
		}

		// Replace peer list for same ConnName with no intervening prune and no live SA.
		t2 := []MultiAddrTarget{{
			ConnName:   "gw1",
			LocalAddr:  "198.51.100.10",
			Addrs:      []string{"203.0.113.1", "203.0.113.2"},
			ChildNames: []string{"vpn1"},
		}}
		if decs := m.evaluatePeerFailoverWithSAs(now.Add(5*time.Second), t2, nil); len(decs) != 0 {
			t.Fatalf("changed target identity inherited stale sawConnecting: %+v", decs)
		}

		// A fresh dial attempt on t2 that vanishes still rotates normally.
		if decs := m.evaluatePeerFailoverWithSAs(now.Add(10*time.Second), t2, sas); len(decs) != 0 {
			t.Fatalf("fresh connecting on t2 rotated early: %+v", decs)
		}
		decs := m.evaluatePeerFailoverWithSAs(now.Add(15*time.Second), t2, nil)
		if len(decs) != 1 || decs[0].FromPeer != "203.0.113.1" || decs[0].ToPeer != "203.0.113.2" || !slices.Equal(decs[0].InitiateChildren, []string{"vpn1"}) {
			t.Fatalf("expected fresh vanished dial on t2 to rotate .1 -> .2, got %+v", decs)
		}
	})
}

func TestMixedFamilyInitialRenderAndFailoverOrder19628(t *testing.T) {
	t.Run("incompatible-first [IPv6, A, B] renders A first, retains IPv6, and rotates A -> B", func(t *testing.T) {
		dir := t.TempDir()
		m := NewWithConfigDir(dir)
		now := time.Date(2026, 12, 14, 13, 0, 0, 0, time.UTC)
		m.ConfigurePeerFailover(PeerFailoverConfig{
			Timeout: 10 * time.Second,
			Now:     func() time.Time { return now },
		})
		m.swanctl = func(args ...string) ([]byte, error) {
			if len(args) > 0 && args[0] == "--list-sas" {
				return nil, nil
			}
			if len(args) > 0 && args[0] == "--load-all" {
				return []byte("loaded 1 of 1 connections, 0 failed to load\n"), nil
			}
			return []byte("ok\n"), nil
		}

		cfg := multiAddrTestConfig("2001:db8::1,198.51.100.1,198.51.100.2", "immediately")
		cfg.Gateways["gw1"].RemoteIDType = "hostname"
		cfg.Gateways["gw1"].RemoteIDValue = "peer.example.com"

		rendered, _, _, _, targets, _, err := m.renderConfigDetailed(cfg, true, nil, nil, nil)
		if err != nil {
			t.Fatalf("renderConfigDetailed: %v", err)
		}
		if !strings.Contains(rendered, "remote_addrs = 198.51.100.1,198.51.100.2,2001:db8::1\n") {
			t.Fatalf("initial render must put first compatible peer A first and keep IPv6 responder:\n%s", rendered)
		}
		if len(targets) != 1 || !slices.Equal(targets[0].Addrs, []string{"198.51.100.1", "198.51.100.2"}) {
			t.Fatalf("targets = %+v", targets)
		}

		if err := m.Apply(cfg); err != nil {
			t.Fatalf("Apply: %v", err)
		}
		// Seed absent immediate dwell and advance past timeout: must rotate A -> B (not skip A).
		if decs, err := m.ReconcilePeerFailover(cfg, UnknownGeneration, ApplyHooks{}); err != nil || len(decs) != 0 {
			t.Fatalf("dwell start: decs=%+v err=%v", decs, err)
		}
		now = now.Add(10 * time.Second)
		decs, err := m.ReconcilePeerFailover(cfg, UnknownGeneration, ApplyHooks{})
		if err != nil {
			t.Fatalf("ReconcilePeerFailover: %v", err)
		}
		if len(decs) != 1 || decs[0].FromPeer != "198.51.100.1" || decs[0].ToPeer != "198.51.100.2" {
			t.Fatalf("first failover decision = %+v, want FromPeer=.1 ToPeer=.2", decs)
		}
		rotated, _, _, _, _, _, err := m.renderConfigDetailed(cfg, true, nil, nil, nil)
		if err != nil {
			t.Fatalf("render rotated: %v", err)
		}
		if !strings.Contains(rotated, "remote_addrs = 198.51.100.2,2001:db8::1,198.51.100.1\n") {
			t.Fatalf("rotated render must dial B first while preserving all responder addrs:\n%s", rotated)
		}
	})

	t.Run("single compatible peer [IPv6, A] dials A while retaining IPv6 responder and zero monitor", func(t *testing.T) {
		m := NewWithConfigDir(t.TempDir())
		cfg := multiAddrTestConfig("2001:db8::1,198.51.100.1", "immediately")
		cfg.Gateways["gw1"].RemoteIDType = "hostname"
		cfg.Gateways["gw1"].RemoteIDValue = "peer.example.com"

		rendered, _, _, _, targets, _, err := m.renderConfigDetailed(cfg, true, nil, nil, nil)
		if err != nil {
			t.Fatalf("renderConfigDetailed: %v", err)
		}
		if !strings.Contains(rendered, "remote_addrs = 198.51.100.1,2001:db8::1\n") {
			t.Fatalf("single-compatible render must put A first and retain IPv6:\n%s", rendered)
		}
		if len(targets) != 0 {
			t.Fatalf("single-compatible list must not arm failover monitor, got %+v", targets)
		}
	})

	t.Run("local-address family change overrides stale opposite-family preference cleanly", func(t *testing.T) {
		dir := t.TempDir()
		m := NewWithConfigDir(dir)
		now := time.Date(2026, 12, 14, 13, 0, 0, 0, time.UTC)
		m.ConfigurePeerFailover(PeerFailoverConfig{
			Timeout: 10 * time.Second,
			Now:     func() time.Time { return now },
		})
		m.swanctl = func(args ...string) ([]byte, error) {
			if len(args) > 0 && args[0] == "--list-sas" {
				return nil, nil
			}
			if len(args) > 0 && args[0] == "--load-all" {
				return []byte("loaded 1 of 1 connections, 0 failed to load\n"), nil
			}
			return []byte("ok\n"), nil
		}

		// Start IPv4 local and fail over to .2.
		v4Cfg := multiAddrTestConfig("2001:db8::1,198.51.100.1,198.51.100.2", "immediately")
		if err := m.Apply(v4Cfg); err != nil {
			t.Fatalf("Apply v4: %v", err)
		}
		_, _ = m.ReconcilePeerFailover(v4Cfg, UnknownGeneration, ApplyHooks{})
		now = now.Add(10 * time.Second)
		if _, err := m.ReconcilePeerFailover(v4Cfg, UnknownGeneration, ApplyHooks{}); err != nil {
			t.Fatalf("failover v4: %v", err)
		}
		if got := m.ActiveRemotePeer("gw1"); got != "198.51.100.2" {
			t.Fatalf("expected active v4 peer .2, got %q", got)
		}

		// Switch local_addrs to IPv6 with [IPv4, IPv6_1, IPv6_2].
		v6Cfg := multiAddrTestConfig("198.51.100.2,2001:db8::1,2001:db8::2", "immediately")
		v6Cfg.Gateways["gw1"].LocalAddress = "2001:db8::10"
		rendered, _, _, _, _, _, err := m.renderConfigDetailed(v6Cfg, true, nil, nil, nil)
		if err != nil {
			t.Fatalf("render v6: %v", err)
		}
		if !strings.Contains(rendered, "remote_addrs = 2001:db8::1,2001:db8::2,198.51.100.2\n") {
			t.Fatalf("local-family switch must ignore stale v4 override and dial first v6 peer:\n%s", rendered)
		}
		if err := m.Apply(v6Cfg); err != nil {
			t.Fatalf("Apply v6: %v", err)
		}
		if got := m.ActiveRemotePeer("gw1"); got != "" {
			t.Fatalf("stale v4 preference must be pruned after v6 apply, got %q", got)
		}
		_, _ = m.ReconcilePeerFailover(v6Cfg, UnknownGeneration, ApplyHooks{})
		now = now.Add(10 * time.Second)
		decs, err := m.ReconcilePeerFailover(v6Cfg, UnknownGeneration, ApplyHooks{})
		if err != nil {
			t.Fatalf("ReconcilePeerFailover v6: %v", err)
		}
		if len(decs) != 1 || decs[0].FromPeer != "2001:db8::1" || decs[0].ToPeer != "2001:db8::2" {
			t.Fatalf("v6 failover decision = %+v, want 2001:db8::1 -> 2001:db8::2", decs)
		}
	})
}
