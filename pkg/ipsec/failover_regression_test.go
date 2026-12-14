package ipsec

import (
	"fmt"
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

func TestSummarizeConnSAStatesMixedAndFallback19629(t *testing.T) {
	sas := []SAStatus{
		{ConnectionName: "gw-est-first", Name: "child1", State: "INSTALLED"},
		{ConnectionName: "gw-est-first", Name: "child2", State: "CONNECTING"},
		{ConnectionName: "gw-conn-first", Name: "child1", State: "CONNECTING"},
		{ConnectionName: "gw-conn-first", Name: "child2", State: "ESTABLISHED"},
		{ConnectionName: "", Name: "gw-name-fallback", State: "CREATED"},
		{ConnectionName: "gw-deleting", Name: "child1", State: "DELETING"},
	}

	got := summarizeConnSAStates(sas)
	if !got["gw-est-first"].hasEstablished || !got["gw-est-first"].hasConnecting {
		t.Fatalf("gw-est-first = %+v, want both flags set", got["gw-est-first"])
	}
	if !got["gw-conn-first"].hasEstablished || !got["gw-conn-first"].hasConnecting {
		t.Fatalf("gw-conn-first = %+v, want both flags set", got["gw-conn-first"])
	}
	if got["gw-name-fallback"].hasEstablished || !got["gw-name-fallback"].hasConnecting {
		t.Fatalf("gw-name-fallback = %+v, want connecting only via Name fallback", got["gw-name-fallback"])
	}
	if _, ok := got["gw-deleting"]; ok {
		t.Fatalf("gw-deleting should not be flagged active or connecting, got %+v", got["gw-deleting"])
	}

	// Verify evaluator preserves established-over-connecting precedence and rotates only connecting-only.
	m := NewWithConfigDir(t.TempDir())
	now := time.Date(2026, 12, 14, 14, 0, 0, 0, time.UTC)
	m.ConfigurePeerFailover(PeerFailoverConfig{
		Timeout: 10 * time.Second,
		Now:     func() time.Time { return now },
	})
	targets := []MultiAddrTarget{
		{ConnName: "gw-est-first", Addrs: []string{"198.51.100.1", "198.51.100.2"}, ChildNames: []string{"c1"}},
		{ConnName: "gw-conn-first", Addrs: []string{"198.51.100.3", "198.51.100.4"}, ChildNames: []string{"c2"}},
		{ConnName: "gw-name-fallback", Addrs: []string{"198.51.100.5", "198.51.100.6"}, ChildNames: []string{"c3"}},
	}
	if decs := m.evaluatePeerFailoverWithSAs(now, targets, sas); len(decs) != 0 {
		t.Fatalf("initial sample rotated early: %+v", decs)
	}
	decs := m.evaluatePeerFailoverWithSAs(now.Add(10*time.Second), targets, sas)
	if len(decs) != 1 || decs[0].ConnName != "gw-name-fallback" || decs[0].ToPeer != "198.51.100.6" {
		t.Fatalf("expected only gw-name-fallback to rotate, got %+v", decs)
	}

	// Verify ReconcilePeerFailover's post-apply missingImmediate path uses the
	// same single-pass SA summary: only the gateway still absent post-apply is initiated.
	t.Run("post-apply missingImmediate honors summary flags and Name fallback", func(t *testing.T) {
		dir := t.TempDir()
		rm := NewWithConfigDir(dir)
		rnow := time.Date(2026, 12, 14, 15, 0, 0, 0, time.UTC)
		rm.ConfigurePeerFailover(PeerFailoverConfig{
			Timeout: 10 * time.Second,
			Now:     func() time.Time { return rnow },
		})

		cfg := multiAddrTestConfig("198.51.100.1,198.51.100.2", "immediately")
		cfg.Gateways["gw2"] = &config.IPsecGateway{
			Name:         "gw2",
			Address:      "198.51.100.3,198.51.100.4",
			Addresses:    config.SplitIPsecEndpointList("198.51.100.3,198.51.100.4"),
			LocalAddress: "198.51.100.10",
			IKEPolicy:    "pol1",
		}
		cfg.VPNs["vpn2"] = &config.IPsecVPN{
			Name:             "vpn2",
			Gateway:          "gw2",
			GatewayRef:       "gw2",
			BindInterface:    "st0.1",
			IPsecPolicy:      "epol1",
			EstablishTunnels: "immediately",
		}
		cfg.Gateways["gw3"] = &config.IPsecGateway{
			Name:         "gw3",
			Address:      "198.51.100.5,198.51.100.6",
			Addresses:    config.SplitIPsecEndpointList("198.51.100.5,198.51.100.6"),
			LocalAddress: "198.51.100.10",
			IKEPolicy:    "pol1",
		}
		cfg.VPNs["vpn3"] = &config.IPsecVPN{
			Name:             "vpn3",
			Gateway:          "gw3",
			GatewayRef:       "gw3",
			BindInterface:    "st0.2",
			IPsecPolicy:      "epol1",
			EstablishTunnels: "immediately",
		}

		listCalls := 0
		var initiated []string
		rm.swanctl = func(args ...string) ([]byte, error) {
			if len(args) > 0 && args[0] == "--list-sas" {
				listCalls++
				// Calls 1-2: dwell start + rotation trigger (empty);
				// Call 3: terminateRemovedConns during rotation apply (empty so ApplyGeneration does not reinitiate);
				// Call 4: post-apply missingImmediate check reports gw1 ESTABLISHED and gw2 CONNECTING, leaving only gw3 absent.
				if listCalls >= 4 {
					return []byte("gw1: #1, ESTABLISHED, IKEv2, a_i* b_r\n  local '198.51.100.10' @ 198.51.100.10[500]\n  remote '198.51.100.2' @ 198.51.100.2[500]\ngw2: #2, CONNECTING, IKEv2, c_i* d_r\n  local '198.51.100.10' @ 198.51.100.10[500]\n  remote '198.51.100.4' @ 198.51.100.4[500]\n"), nil
				}
				return nil, nil
			}
			if len(args) > 0 && args[0] == "--load-all" {
				return []byte("loaded 3 of 3 connections, 0 failed to load\n"), nil
			}
			if len(args) > 0 && args[0] == "--initiate" {
				initiated = append(initiated, strings.Join(args, " "))
			}
			return []byte("ok\n"), nil
		}

		if err := rm.Apply(cfg); err != nil {
			t.Fatalf("Apply: %v", err)
		}
		if _, err := rm.ReconcilePeerFailover(cfg, UnknownGeneration, ApplyHooks{}); err != nil {
			t.Fatalf("dwell start: %v", err)
		}
		rnow = rnow.Add(10 * time.Second)
		gotDecs, err := rm.ReconcilePeerFailover(cfg, UnknownGeneration, ApplyHooks{})
		if err != nil {
			t.Fatalf("ReconcilePeerFailover: %v", err)
		}
		if len(gotDecs) != 3 {
			t.Fatalf("expected all 3 immediate gateways to rotate, got %+v", gotDecs)
		}
		if len(initiated) != 1 || !strings.Contains(initiated[0], "vpn3") {
			t.Fatalf("expected post-apply initiation ONLY for absent gw3/vpn3, got %v", initiated)
		}
	})
}

func BenchmarkEvaluatePeerFailoverScaling19629(b *testing.B) {
	for _, n := range []int{16, 64, 256, 1024} {
		b.Run(fmt.Sprintf("T%d_S%d", n, n), func(b *testing.B) {
			m := NewWithConfigDir(b.TempDir())
			now := time.Date(2026, 12, 14, 14, 0, 0, 0, time.UTC)
			m.ConfigurePeerFailover(PeerFailoverConfig{
				Timeout: 15 * time.Second,
				Now:     func() time.Time { return now },
			})
			targets := make([]MultiAddrTarget, n)
			sas := make([]SAStatus, n)
			for i := 0; i < n; i++ {
				name := fmt.Sprintf("gw-%04d", i)
				targets[i] = MultiAddrTarget{
					ConnName:   name,
					Addrs:      []string{"198.51.100.1", "198.51.100.2"},
					ChildNames: []string{"vpn-" + name},
				}
				sas[i] = SAStatus{
					ConnectionName: name,
					Name:           "vpn-" + name,
					State:          "ESTABLISHED",
				}
			}
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if decs := m.evaluatePeerFailoverWithSAs(now, targets, sas); len(decs) != 0 {
					b.Fatalf("unexpected rotation for established fleet: %d", len(decs))
				}
			}
		})
	}
}
