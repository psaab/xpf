package ipsec

import (
	"errors"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/config"
)

func twoChildEagerCfg19884(remoteTS2, psk string) *config.IPsecConfig {
	return &config.IPsecConfig{
		Gateways: map[string]*config.IPsecGateway{
			"gw": {
				Name:         "gw",
				Address:      "198.51.100.1",
				LocalAddress: "10.0.1.1",
			},
		},
		VPNs: map[string]*config.IPsecVPN{
			"vpn-a": {
				Name:             "vpn-a",
				Gateway:          "gw",
				PSK:              config.NewSecret(psk),
				EstablishTunnels: "immediately",
				TrafficSelectors: map[string]*config.IPsecTrafficSelector{
					"ts1": {Name: "ts1", LocalIP: "10.1.1.0/24", RemoteIP: "10.9.1.0/24"},
					"ts2": {Name: "ts2", LocalIP: "10.1.2.0/24", RemoteIP: remoteTS2},
				},
			},
		},
		Proposals: map[string]*config.IPsecProposal{},
	}
}

// TestFailedEagerChildInitiationRetriedOnUnchangedApplyAndRestart19884 pins #19884:
// when one eager child fails initiation on a proven load while its sibling
// succeeds, only the failed child is persisted in PendingInitiateChildren and
// retried on a subsequent unchanged apply (both in-process and after restart);
// once it succeeds, the retry record clears and further unchanged applies issue
// zero initiate calls.
func TestFailedEagerChildInitiationRetriedOnUnchangedApplyAndRestart19884(t *testing.T) {
	for _, acrossRestart := range []bool{false, true} {
		name := "in-process"
		if acrossRestart {
			name = "across-restart"
		}
		t.Run(name, func(t *testing.T) {
			statePath := filepath.Join(t.TempDir(), "ipsec-conn-state.json")
			confDir := t.TempDir()
			rec := &swanctlRecorder{}
			m := NewWithConfigDir(confDir)
			m.statePath = statePath
			m.swanctl = rec.run

			gen1 := strings.Repeat("1", 64)
			gen2 := strings.Repeat("2", 64)

			if err := m.ApplyGeneration(twoChildEagerCfg19884("10.9.2.0/24", "secret-1"), gen1, ApplyHooks{}); err != nil {
				t.Fatalf("gen1 ApplyGeneration: %v", err)
			}

			// Gen2 changes ts2 while gw SA is live: ts1 initiates cleanly, ts2 fails.
			rec.calls = nil
			rec.listSAs = liveGatewayGroupSA19273("gw", "vpn-a-ts1", "vpn-a-ts2")
			initErr := errors.New("vici transient initiate error")
			failTS2 := true
			m.swanctl = func(args ...string) ([]byte, error) {
				if failTS2 && len(args) >= 3 && args[0] == "--initiate" && args[1] == "--child" && args[2] == "vpn-a-ts2" {
					rec.calls = append(rec.calls, append([]string{}, args...))
					return []byte("initiate failed"), initErr
				}
				return rec.run(args...)
			}

			cfg2 := twoChildEagerCfg19884("10.9.22.0/24", "secret-1")
			err := m.ApplyGeneration(cfg2, gen2, ApplyHooks{})
			if !errors.Is(err, initErr) {
				t.Fatalf("gen2 ApplyGeneration err = %v, want wrapped %v", err, initErr)
			}
			if got := rec.initiateCalls(); !reflect.DeepEqual(got, []string{"vpn-a-ts1", "vpn-a-ts2"}) {
				t.Fatalf("gen2 initiate calls = %v, want [vpn-a-ts1 vpn-a-ts2]", got)
			}
			st := readState9687(t, statePath)
			if len(st.PendingReinitiate) != 0 {
				t.Fatalf("PendingReinitiate should clear after teardown succeeded, got %v", st.PendingReinitiate)
			}
			if !reflect.DeepEqual(st.PendingInitiateChildren, []string{"vpn-a-ts2"}) {
				t.Fatalf("PendingInitiateChildren = %v, want [vpn-a-ts2]", st.PendingInitiateChildren)
			}

			// Next unchanged apply (same manager or fresh post-restart manager):
			// ONLY vpn-a-ts2 must be retried, NEVER vpn-a-ts1.
			rec2 := &swanctlRecorder{listSAs: ""}
			target := m
			if acrossRestart {
				target = NewWithConfigDir(confDir)
				target.statePath = statePath
			}
			failTS2 = false
			target.swanctl = rec2.run

			if err := target.ApplyGeneration(cfg2, gen2, ApplyHooks{}); err != nil {
				t.Fatalf("unchanged retry ApplyGeneration: %v", err)
			}
			if got := rec2.initiateCalls(); !reflect.DeepEqual(got, []string{"vpn-a-ts2"}) {
				t.Fatalf("unchanged retry initiate calls = %v, want ONLY [vpn-a-ts2]", got)
			}
			st = readState9687(t, statePath)
			if len(st.PendingInitiateChildren) != 0 {
				t.Fatalf("PendingInitiateChildren must clear after successful retry, got %v", st.PendingInitiateChildren)
			}

			// Third unchanged apply must issue zero initiate calls.
			rec2.calls = nil
			if err := target.ApplyGeneration(cfg2, gen2, ApplyHooks{}); err != nil {
				t.Fatalf("steady-state unchanged ApplyGeneration: %v", err)
			}
			if got := rec2.initiateCalls(); len(got) != 0 {
				t.Fatalf("steady-state unchanged apply initiated %v, want none", got)
			}
		})
	}
}

// TestPendingChildInitiationClearedOnRemovalAndPassiveTransition19884 verifies
// that persisted child initiation debt clears when the VPN transitions to
// passive HA mode or is removed/cleared, and stays deferred without initiating
// while teardown debt blocks its gateway.
func TestPendingChildInitiationClearedOnRemovalAndPassiveTransition19884(t *testing.T) {
	seedFailedTS2 := func(t *testing.T) (*Manager, *swanctlRecorder, string, *config.IPsecConfig) {
		t.Helper()
		statePath := filepath.Join(t.TempDir(), "ipsec-conn-state.json")
		rec := &swanctlRecorder{}
		m := NewWithConfigDir(t.TempDir())
		m.statePath = statePath
		m.swanctl = rec.run

		if err := m.Apply(twoChildEagerCfg19884("10.9.2.0/24", "secret-1")); err != nil {
			t.Fatalf("gen1 Apply: %v", err)
		}
		rec.calls = nil
		rec.listSAs = liveGatewayGroupSA19273("gw", "vpn-a-ts1", "vpn-a-ts2")
		initErr := errors.New("initiate failed")
		m.swanctl = func(args ...string) ([]byte, error) {
			if len(args) >= 3 && args[0] == "--initiate" && args[1] == "--child" && args[2] == "vpn-a-ts2" {
				rec.calls = append(rec.calls, append([]string{}, args...))
				return nil, initErr
			}
			return rec.run(args...)
		}
		cfg2 := twoChildEagerCfg19884("10.9.22.0/24", "secret-1")
		if err := m.Apply(cfg2); !errors.Is(err, initErr) {
			t.Fatalf("gen2 Apply err = %v, want %v", err, initErr)
		}
		rec.calls = nil
		m.swanctl = rec.run
		return m, rec, statePath, cfg2
	}

	t.Run("transition to passive mode clears pending child without initiating", func(t *testing.T) {
		m, rec, statePath, cfg2 := seedFailedTS2(t)
		rec.listSAs = ""
		if err := m.ApplyWithHooks(cfg2, ApplyHooks{PassiveVPNs: map[string]bool{"vpn-a": true}}); err != nil {
			t.Fatalf("passive apply: %v", err)
		}
		if got := rec.initiateCalls(); len(got) != 0 {
			t.Fatalf("passive transition must not initiate pending child, got %v", got)
		}
		if st := readState9687(t, statePath); len(st.PendingInitiateChildren) != 0 {
			t.Fatalf("PendingInitiateChildren must clear on passive transition, got %v", st.PendingInitiateChildren)
		}
	})

	t.Run("Clear clears pending child", func(t *testing.T) {
		m, rec, statePath, _ := seedFailedTS2(t)
		rec.listSAs = ""
		if err := m.Clear(); err != nil {
			t.Fatalf("Clear: %v", err)
		}
		if got := rec.initiateCalls(); len(got) != 0 {
			t.Fatalf("Clear must not initiate pending child, got %v", got)
		}
		if st := readState9687(t, statePath); len(st.PendingInitiateChildren) != 0 {
			t.Fatalf("PendingInitiateChildren must clear on Clear, got %v", st.PendingInitiateChildren)
		}
	})

	t.Run("removing failed traffic selector clears pending child", func(t *testing.T) {
		m, rec, statePath, _ := seedFailedTS2(t)
		rec.listSAs = ""
		reduced := twoChildEagerCfg19884("10.9.22.0/24", "secret-1")
		delete(reduced.VPNs["vpn-a"].TrafficSelectors, "ts2")
		if err := m.Apply(reduced); err != nil {
			t.Fatalf("reduced apply: %v", err)
		}
		if got := rec.initiateCalls(); len(got) != 0 {
			t.Fatalf("removed child must not initiate, got %v", got)
		}
		if st := readState9687(t, statePath); len(st.PendingInitiateChildren) != 0 {
			t.Fatalf("PendingInitiateChildren must clear when child is removed, got %v", st.PendingInitiateChildren)
		}
	})

	t.Run("failed teardown defers pending child until teardown succeeds", func(t *testing.T) {
		m, rec, statePath, _ := seedFailedTS2(t)
		rec.listSAs = liveGatewayGroupSA19273("gw", "vpn-a-ts1", "vpn-a-ts2")
		rec.terminateErr = map[string]error{"gw": errors.New("vici busy")}
		cfg3 := twoChildEagerCfg19884("10.9.33.0/24", "secret-2")
		if err := m.Apply(cfg3); err == nil {
			t.Fatal("apply with failed teardown must error")
		}
		if got := rec.initiateCalls(); len(got) != 0 {
			t.Fatalf("pending child must not initiate while gateway teardown failed, got %v", got)
		}
		if st := readState9687(t, statePath); !reflect.DeepEqual(st.PendingInitiateChildren, []string{"vpn-a-ts2"}) {
			t.Fatalf("PendingInitiateChildren must survive failed teardown, got %v", st.PendingInitiateChildren)
		}
	})
}
