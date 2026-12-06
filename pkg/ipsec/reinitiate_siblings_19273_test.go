package ipsec

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/config"
)

// #19273: since #15024, VPNs referencing the same defined gateway share one
// swanctl connection keyed by gateway name, and renderedConnectionHashes
// fingerprints the whole gateway connection + secret block. Editing any
// member VPN or shared gateway causes terminateRemovedConns to run
// `swanctl --terminate --ike <gateway> --force`, destroying the entire IKE SA
// and EVERY member VPN's child SAs.
//
// Pre-fix, reinitiateChangedConnections guarded the loop with
// `done[connName] = true` on the FIRST sorted eager member VPN, so every
// subsequent `establish-tunnels immediately` sibling on that gateway was
// skipped and stayed down. The fix deduplicates per child name instead,
// re-initiating every surviving active eager sibling's children once each
// across full-load, partial-load (#15129), and deferred-reinitiate (#17882)
// settlement paths while preserving non-eager (#14140), HA-passive (#19272),
// and render-skipped (#10681/#15989/#19271) exclusions.

func siblingGatewayBaseCfg19273() *config.IPsecConfig {
	return &config.IPsecConfig{
		IKEProposals: map[string]*config.IKEProposal{
			"ike-p1": {
				Name: "ike-p1", AuthMethod: "pre-shared-keys",
				EncryptionAlg: "aes-256-cbc", AuthAlg: "sha-256",
				DHGroup: 14, LifetimeSeconds: 3600,
			},
		},
		IKEPolicies: map[string]*config.IKEPolicy{
			"ike-pol": {
				Name: "ike-pol", Mode: "main",
				Proposals: []string{"ike-p1"},
				PSK:       config.NewSecret("shared-secret"),
			},
		},
		Gateways: map[string]*config.IPsecGateway{
			"gw": {
				Name: "gw", Address: "198.51.100.1",
				LocalAddress: "192.0.2.1",
				IKEPolicy:    "ike-pol",
				Version:      "v2-only",
			},
		},
		Proposals: map[string]*config.IPsecProposal{
			"esp-p2": {
				Name: "esp-p2", Protocol: "esp",
				EncryptionAlg: "aes-256-cbc", AuthAlg: "hmac-sha-256-128",
				DHGroup: 14, LifetimeSeconds: 3600,
			},
		},
		Policies: map[string]*config.IPsecPolicyDef{
			"ipsec-pol": {
				Name: "ipsec-pol", Proposals: []string{"esp-p2"}, PFSGroup: 14,
			},
		},
		VPNs: map[string]*config.IPsecVPN{},
	}
}

func multiImmediateSiblingCfg19273(vpnBTS2Remote, psk string) *config.IPsecConfig {
	cfg := siblingGatewayBaseCfg19273()
	cfg.IKEPolicies["ike-pol"].PSK = config.NewSecret(psk)
	cfg.VPNs = map[string]*config.IPsecVPN{
		"vpn-a": {
			Name: "vpn-a", Gateway: "gw", IPsecPolicy: "ipsec-pol",
			EstablishTunnels: "immediately",
			TrafficSelectors: map[string]*config.IPsecTrafficSelector{
				"ts1": {Name: "ts1", LocalIP: "10.1.1.0/24", RemoteIP: "10.9.1.0/24"},
				"ts2": {Name: "ts2", LocalIP: "10.1.2.0/24", RemoteIP: "10.9.2.0/24"},
			},
		},
		"vpn-b": {
			Name: "vpn-b", Gateway: "gw", IPsecPolicy: "ipsec-pol",
			EstablishTunnels: "immediately",
			TrafficSelectors: map[string]*config.IPsecTrafficSelector{
				"ts1": {Name: "ts1", LocalIP: "10.2.1.0/24", RemoteIP: "10.9.3.0/24"},
				"ts2": {Name: "ts2", LocalIP: "10.2.2.0/24", RemoteIP: vpnBTS2Remote},
			},
		},
		"vpn-c": {
			Name: "vpn-c", Gateway: "gw", IPsecPolicy: "ipsec-pol",
			BindInterface:    "st0.0",
			EstablishTunnels: "immediately",
		},
	}
	return cfg
}

func liveGatewayGroupSA19273(conn string, children ...string) string {
	var b strings.Builder
	b.WriteString(conn)
	b.WriteString(": #1, ESTABLISHED, IKEv2, 8f7c1c8e3a2b1234_i* 4d3c2b1a09876543_r\n")
	b.WriteString("  local  '192.0.2.1' @ 192.0.2.1[500]\n")
	b.WriteString("  remote '198.51.100.1' @ 198.51.100.1[500]\n")
	for i, child := range children {
		b.WriteString("  " + child + ": #")
		b.WriteByte(byte('1' + i))
		b.WriteString(", reqid 1, INSTALLED, TUNNEL, ESP:AES_CBC-256/HMAC_SHA2_256_128\n")
		b.WriteString("    installed 42s ago, rekeying in 3358s, expires in 3918s\n")
	}
	return b.String()
}

func initiateCallsFrom19273(calls [][]string) []string {
	var names []string
	for _, c := range calls {
		if len(c) == 5 && c[0] == "--initiate" && c[1] == "--child" && c[3] == "--timeout" {
			names = append(names, c[2])
		}
	}
	return names
}

func TestGatewayGroupReinitiatesAllImmediateSiblings19273(t *testing.T) {
	t.Run("member selector edit re-initiates all eager sibling children", func(t *testing.T) {
		rec := &swanctlRecorder{}
		m := newRecordingManager(t, rec)

		if err := m.Apply(multiImmediateSiblingCfg19273("10.9.4.0/24", "shared-secret")); err != nil {
			t.Fatalf("initial Apply: %v", err)
		}
		rec.calls = nil
		rec.listSAs = liveGatewayGroupSA19273("gw", "vpn-a-ts1", "vpn-a-ts2", "vpn-b-ts1", "vpn-b-ts2", "vpn-c")

		if err := m.Apply(multiImmediateSiblingCfg19273("10.9.44.0/24", "shared-secret")); err != nil {
			t.Fatalf("changed Apply: %v", err)
		}
		if got := rec.terminateCalls(); !reflect.DeepEqual(got, []string{"gw"}) {
			t.Fatalf("terminate calls = %v, want [gw]", got)
		}
		wantInit := []string{"vpn-a-ts1", "vpn-a-ts2", "vpn-b-ts1", "vpn-b-ts2", "vpn-c"}
		if got := rec.initiateCalls(); !reflect.DeepEqual(got, wantInit) {
			t.Fatalf("initiate calls = %v, want %v", got, wantInit)
		}
	})

	t.Run("shared gateway PSK rotation re-initiates all eager sibling children", func(t *testing.T) {
		rec := &swanctlRecorder{}
		m := newRecordingManager(t, rec)

		if err := m.Apply(multiImmediateSiblingCfg19273("10.9.4.0/24", "old-secret")); err != nil {
			t.Fatalf("initial Apply: %v", err)
		}
		rec.calls = nil
		rec.listSAs = liveGatewayGroupSA19273("gw", "vpn-a-ts1", "vpn-a-ts2", "vpn-b-ts1", "vpn-b-ts2", "vpn-c")

		if err := m.Apply(multiImmediateSiblingCfg19273("10.9.4.0/24", "rotated-secret")); err != nil {
			t.Fatalf("rotated Apply: %v", err)
		}
		if got := rec.terminateCalls(); !reflect.DeepEqual(got, []string{"gw"}) {
			t.Fatalf("terminate calls = %v, want [gw]", got)
		}
		wantInit := []string{"vpn-a-ts1", "vpn-a-ts2", "vpn-b-ts1", "vpn-b-ts2", "vpn-c"}
		if got := rec.initiateCalls(); !reflect.DeepEqual(got, wantInit) {
			t.Fatalf("initiate calls = %v, want %v", got, wantInit)
		}
	})

	t.Run("deleting one sibling re-initiates all remaining eager siblings", func(t *testing.T) {
		rec := &swanctlRecorder{}
		m := newRecordingManager(t, rec)

		if err := m.Apply(multiImmediateSiblingCfg19273("10.9.4.0/24", "shared-secret")); err != nil {
			t.Fatalf("initial Apply: %v", err)
		}
		rec.calls = nil
		rec.listSAs = liveGatewayGroupSA19273("gw", "vpn-a-ts1", "vpn-a-ts2", "vpn-b-ts1", "vpn-b-ts2", "vpn-c")

		next := multiImmediateSiblingCfg19273("10.9.4.0/24", "shared-secret")
		delete(next.VPNs, "vpn-b")
		if err := m.Apply(next); err != nil {
			t.Fatalf("delete-sibling Apply: %v", err)
		}
		if got := rec.terminateCalls(); !reflect.DeepEqual(got, []string{"gw"}) {
			t.Fatalf("terminate calls = %v, want [gw]", got)
		}
		wantInit := []string{"vpn-a-ts1", "vpn-a-ts2", "vpn-c"}
		if got := rec.initiateCalls(); !reflect.DeepEqual(got, wantInit) {
			t.Fatalf("initiate calls = %v, want %v (deleted vpn-b must not initiate)", got, wantInit)
		}
	})

	t.Run("deduplicates by child name rather than connection name on tolerant collision", func(t *testing.T) {
		mk := func(psk string) *config.IPsecConfig {
			cfg := siblingGatewayBaseCfg19273()
			cfg.IKEPolicies["ike-pol"].PSK = config.NewSecret(psk)
			// Tolerant-load collision: "a" + "b-c" and "a-b" + "c" both produce
			// child name "a-b-c", while their distinct selectors stay separate.
			cfg.VPNs = map[string]*config.IPsecVPN{
				"a": {
					Name: "a", Gateway: "gw", IPsecPolicy: "ipsec-pol",
					EstablishTunnels: "immediately",
					TrafficSelectors: map[string]*config.IPsecTrafficSelector{
						"b-c": {Name: "b-c", LocalIP: "10.1.0.0/24", RemoteIP: "10.9.1.0/24"},
						"d":   {Name: "d", LocalIP: "10.2.0.0/24", RemoteIP: "10.9.2.0/24"},
					},
				},
				"a-b": {
					Name: "a-b", Gateway: "gw", IPsecPolicy: "ipsec-pol",
					EstablishTunnels: "immediately",
					TrafficSelectors: map[string]*config.IPsecTrafficSelector{
						"c": {Name: "c", LocalIP: "10.3.0.0/24", RemoteIP: "10.9.3.0/24"},
						"e": {Name: "e", LocalIP: "10.4.0.0/24", RemoteIP: "10.9.4.0/24"},
					},
				},
			}
			return cfg
		}
		rec := &swanctlRecorder{}
		m := newRecordingManager(t, rec)
		if err := m.Apply(mk("old-secret")); err != nil {
			t.Fatalf("initial Apply: %v", err)
		}
		rec.calls = nil
		rec.listSAs = liveGatewayGroupSA19273("gw", "a-b-c", "a-d", "a-b-e")
		if err := m.Apply(mk("new-secret")); err != nil {
			t.Fatalf("changed Apply: %v", err)
		}
		wantInit := []string{"a-b-c", "a-d", "a-b-e"}
		if got := rec.initiateCalls(); !reflect.DeepEqual(got, wantInit) {
			t.Fatalf("initiate calls = %v, want %v (duplicate child initiated once)", got, wantInit)
		}
	})
}

func TestGatewayGroupReinitiatesMixedIntentAndSkippedSiblings19273(t *testing.T) {
	t.Run("mixed gateway group initiates only immediately siblings", func(t *testing.T) {
		mk := func(remoteD string) *config.IPsecConfig {
			cfg := siblingGatewayBaseCfg19273()
			cfg.VPNs = map[string]*config.IPsecVPN{
				"aaa-ontraffic": {
					Name: "aaa-ontraffic", Gateway: "gw", IPsecPolicy: "ipsec-pol",
					EstablishTunnels: "on-traffic",
					TrafficSelectors: map[string]*config.IPsecTrafficSelector{
						"ts1": {Name: "ts1", LocalIP: "10.1.0.0/24", RemoteIP: "10.9.1.0/24"},
					},
				},
				"bbb-imm-1": {
					Name: "bbb-imm-1", Gateway: "gw", IPsecPolicy: "ipsec-pol",
					EstablishTunnels: "immediately",
					TrafficSelectors: map[string]*config.IPsecTrafficSelector{
						"ts1": {Name: "ts1", LocalIP: "10.2.0.0/24", RemoteIP: "10.9.2.0/24"},
						"ts2": {Name: "ts2", LocalIP: "10.2.1.0/24", RemoteIP: "10.9.21.0/24"},
					},
				},
				"ccc-responder": {
					Name: "ccc-responder", Gateway: "gw", IPsecPolicy: "ipsec-pol",
					EstablishTunnels: "responder-only",
					TrafficSelectors: map[string]*config.IPsecTrafficSelector{
						"ts1": {Name: "ts1", LocalIP: "10.3.0.0/24", RemoteIP: "10.9.3.0/24"},
					},
				},
				"ddd-imm-2": {
					Name: "ddd-imm-2", Gateway: "gw", IPsecPolicy: "ipsec-pol",
					EstablishTunnels: "immediately",
					TrafficSelectors: map[string]*config.IPsecTrafficSelector{
						"ts1": {Name: "ts1", LocalIP: "10.4.0.0/24", RemoteIP: remoteD},
					},
				},
				"eee-unset": {
					Name: "eee-unset", Gateway: "gw", IPsecPolicy: "ipsec-pol",
					EstablishTunnels: "",
					TrafficSelectors: map[string]*config.IPsecTrafficSelector{
						"ts1": {Name: "ts1", LocalIP: "10.5.0.0/24", RemoteIP: "10.9.5.0/24"},
					},
				},
			}
			return cfg
		}

		rec := &swanctlRecorder{}
		m := newRecordingManager(t, rec)
		if err := m.Apply(mk("10.9.4.0/24")); err != nil {
			t.Fatalf("initial Apply: %v", err)
		}
		rec.calls = nil
		rec.listSAs = liveGatewayGroupSA19273("gw", "aaa-ontraffic-ts1", "bbb-imm-1-ts1", "bbb-imm-1-ts2", "ccc-responder-ts1", "ddd-imm-2-ts1", "eee-unset-ts1")

		if err := m.Apply(mk("10.9.44.0/24")); err != nil {
			t.Fatalf("changed Apply: %v", err)
		}
		if got := rec.terminateCalls(); !reflect.DeepEqual(got, []string{"gw"}) {
			t.Fatalf("terminate calls = %v, want [gw]", got)
		}
		wantInit := []string{"bbb-imm-1-ts1", "bbb-imm-1-ts2", "ddd-imm-2-ts1"}
		if got := rec.initiateCalls(); !reflect.DeepEqual(got, wantInit) {
			t.Fatalf("initiate calls = %v, want %v (non-eager siblings must not initiate)", got, wantInit)
		}
	})

	t.Run("responder-only gateway with multiple immediately siblings never initiates", func(t *testing.T) {
		mk := func(psk string) *config.IPsecConfig {
			cfg := multiImmediateSiblingCfg19273("10.9.4.0/24", psk)
			cfg.Gateways["gw"].Address = ""
			cfg.Gateways["gw"].ResponderOnly = true
			cfg.Gateways["gw"].RemoteIDType = "hostname"
			cfg.Gateways["gw"].RemoteIDValue = "branch.example.com"
			return cfg
		}
		rec := &swanctlRecorder{}
		m := newRecordingManager(t, rec)
		if err := m.Apply(mk("old-secret")); err != nil {
			t.Fatalf("initial Apply: %v", err)
		}
		rec.calls = nil
		rec.listSAs = liveGatewayGroupSA19273("gw", "vpn-a-ts1", "vpn-b-ts1", "vpn-c")
		if err := m.Apply(mk("new-secret")); err != nil {
			t.Fatalf("changed Apply: %v", err)
		}
		if got := rec.terminateCalls(); !reflect.DeepEqual(got, []string{"gw"}) {
			t.Fatalf("terminate calls = %v, want [gw]", got)
		}
		if got := rec.initiateCalls(); len(got) != 0 {
			t.Fatalf("responder-only gateway must never initiate, got %v", got)
		}
	})

	t.Run("render-skipped sibling (#10681 invalid bind-interface) is excluded while healthy siblings initiate", func(t *testing.T) {
		rec := &swanctlRecorder{}
		m := newRecordingManager(t, rec)

		if err := m.Apply(multiImmediateSiblingCfg19273("10.9.4.0/24", "shared-secret")); err != nil {
			t.Fatalf("initial Apply: %v", err)
		}
		rec.calls = nil
		rec.listSAs = liveGatewayGroupSA19273("gw", "vpn-a-ts1", "vpn-a-ts2", "vpn-b-ts1", "vpn-b-ts2", "vpn-c")

		// Corrupt vpn-b's bind-interface so #10681 skips vpn-b while gw
		// survives with vpn-a and vpn-c.
		next := multiImmediateSiblingCfg19273("10.9.4.0/24", "shared-secret")
		next.VPNs["vpn-b"].BindInterface = "ge-0/0/0"
		if err := m.Apply(next); err != nil {
			t.Fatalf("changed Apply: %v", err)
		}
		if got := rec.terminateCalls(); !reflect.DeepEqual(got, []string{"gw"}) {
			t.Fatalf("terminate calls = %v, want [gw]", got)
		}
		wantInit := []string{"vpn-a-ts1", "vpn-a-ts2", "vpn-c"}
		if got := rec.initiateCalls(); !reflect.DeepEqual(got, wantInit) {
			t.Fatalf("initiate calls = %v, want %v (skipped vpn-b must not initiate)", got, wantInit)
		}
	})

	t.Run("PSK-mismatch gateway group (#19271) is skipped and never initiated", func(t *testing.T) {
		rec := &swanctlRecorder{}
		m := newRecordingManager(t, rec)

		if err := m.Apply(multiImmediateSiblingCfg19273("10.9.4.0/24", "shared-secret")); err != nil {
			t.Fatalf("initial Apply: %v", err)
		}
		rec.calls = nil
		rec.listSAs = liveGatewayGroupSA19273("gw", "vpn-a-ts1", "vpn-b-ts1", "vpn-c")

		conflict := multiImmediateSiblingCfg19273("10.9.4.0/24", "shared-secret")
		conflict.VPNs["vpn-a"].PSK = config.NewSecret("psk-one")
		conflict.VPNs["vpn-b"].PSK = config.NewSecret("psk-two")
		if err := m.Apply(conflict); err != nil {
			t.Fatalf("conflict Apply: %v", err)
		}
		if got := rec.terminateCalls(); !reflect.DeepEqual(got, []string{"gw"}) {
			t.Fatalf("terminate calls = %v, want [gw]", got)
		}
		if got := rec.initiateCalls(); len(got) != 0 {
			t.Fatalf("PSK-mismatch skipped gateway must not initiate, got %v", got)
		}
	})
}

func TestGatewayGroupReinitiatesPassiveSiblings19273(t *testing.T) {
	gen1 := strings.Repeat("1", 64)
	gen2 := strings.Repeat("2", 64)

	cases := []struct {
		name        string
		passiveVPNs map[string]bool
		wantInit    []string
	}{
		{
			name:        "middle sibling passive leaves first and third active siblings initiated",
			passiveVPNs: map[string]bool{"vpn-b": true},
			wantInit:    []string{"vpn-a-ts1", "vpn-a-ts2", "vpn-c"},
		},
		{
			name:        "first sorted sibling passive still initiates later active siblings",
			passiveVPNs: map[string]bool{"vpn-a": true},
			wantInit:    []string{"vpn-b-ts1", "vpn-b-ts2", "vpn-c"},
		},
		{
			name:        "all siblings passive initiates nothing",
			passiveVPNs: map[string]bool{"vpn-a": true, "vpn-b": true, "vpn-c": true},
			wantInit:    nil,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := &swanctlRecorder{}
			m := newRecordingManager(t, rec)
			hooks := ApplyHooks{PassiveVPNs: tc.passiveVPNs}

			if err := m.ApplyGeneration(multiImmediateSiblingCfg19273("10.9.4.0/24", "old-secret"), gen1, hooks); err != nil {
				t.Fatalf("initial ApplyGeneration: %v", err)
			}
			rec.calls = nil
			rec.listSAs = liveGatewayGroupSA19273("gw", "vpn-a-ts1", "vpn-a-ts2", "vpn-b-ts1", "vpn-b-ts2", "vpn-c")

			if err := m.ApplyGeneration(multiImmediateSiblingCfg19273("10.9.4.0/24", "rotated-secret"), gen2, hooks); err != nil {
				t.Fatalf("changed ApplyGeneration: %v", err)
			}
			if got := rec.terminateCalls(); !reflect.DeepEqual(got, []string{"gw"}) {
				t.Fatalf("terminate calls = %v, want [gw]", got)
			}
			if got := rec.initiateCalls(); !reflect.DeepEqual(got, tc.wantInit) {
				t.Fatalf("initiate calls = %v, want %v", got, tc.wantInit)
			}
		})
	}
}

func TestGatewayGroupReinitiatesAcrossSettlementPaths19273(t *testing.T) {
	// Helper: gateway group gw with two immediately siblings (vpn-a with 2 TS,
	// vpn-b with 1 TS) plus one on-traffic sibling (vpn-c) as negative control.
	mkMixedGroup := func(psk, vpnBRemote string) *config.IPsecConfig {
		cfg := siblingGatewayBaseCfg19273()
		cfg.IKEPolicies["ike-pol"].PSK = config.NewSecret(psk)
		cfg.VPNs = map[string]*config.IPsecVPN{
			"vpn-a": {
				Name: "vpn-a", Gateway: "gw", IPsecPolicy: "ipsec-pol",
				EstablishTunnels: "immediately",
				TrafficSelectors: map[string]*config.IPsecTrafficSelector{
					"ts1": {Name: "ts1", LocalIP: "10.1.1.0/24", RemoteIP: "10.9.1.0/24"},
					"ts2": {Name: "ts2", LocalIP: "10.1.2.0/24", RemoteIP: "10.9.2.0/24"},
				},
			},
			"vpn-b": {
				Name: "vpn-b", Gateway: "gw", IPsecPolicy: "ipsec-pol",
				EstablishTunnels: "immediately",
				TrafficSelectors: map[string]*config.IPsecTrafficSelector{
					"ts1": {Name: "ts1", LocalIP: "10.2.1.0/24", RemoteIP: vpnBRemote},
				},
			},
			"vpn-c": {
				Name: "vpn-c", Gateway: "gw", IPsecPolicy: "ipsec-pol",
				EstablishTunnels: "on-traffic",
				TrafficSelectors: map[string]*config.IPsecTrafficSelector{
					"ts1": {Name: "ts1", LocalIP: "10.3.1.0/24", RemoteIP: "10.9.3.0/24"},
				},
			},
		}
		return cfg
	}

	t.Run("partial load (#15129) re-initiates all eager siblings on surviving gateway", func(t *testing.T) {
		m := NewWithConfigDir(t.TempDir())
		loaded := map[string]bool{}
		partial := false
		live := ""
		var calls [][]string

		m.swanctl = func(args ...string) ([]byte, error) {
			calls = append(calls, append([]string{}, args...))
			if len(args) == 0 {
				return nil, nil
			}
			switch args[0] {
			case "--load-all":
				if partial {
					partial = false
					// Charon loads gw (all its children) and refuses "refused".
					loaded = map[string]bool{"gw": true}
					return []byte("loading connection 'refused' failed: config discarded\nloaded 1 of 2 connections, 1 failed to load, 0 unloaded\n"), errors.New("exit status 22")
				}
				data, err := os.ReadFile(m.configPath)
				if err != nil {
					loaded = map[string]bool{}
				} else {
					loaded = connNamesInFile14589(t, string(data))
				}
				return nil, nil
			case "--list-conns":
				var b strings.Builder
				for name := range loaded {
					b.WriteString("list-conn event {" + name + " {local_addrs=[192.0.2.1] remote_addrs=[198.51.100.1] children {")
					if name == "gw" {
						b.WriteString("vpn-a-ts1 {} vpn-a-ts2 {} vpn-b-ts1 {} vpn-c-ts1 {}")
					} else {
						b.WriteString(name + " {}")
					}
					b.WriteString("}}}\n")
				}
				b.WriteString("list-conns reply {}\n")
				return []byte(b.String()), nil
			case "--list-sas":
				return []byte(live), nil
			}
			return nil, nil
		}

		if err := m.Apply(mkMixedGroup("old-secret", "10.9.4.0/24")); err != nil {
			t.Fatalf("gen1 Apply: %v", err)
		}
		calls = nil
		live = liveGatewayGroupSA19273("gw", "vpn-a-ts1", "vpn-a-ts2", "vpn-b-ts1", "vpn-c-ts1")
		partial = true

		// Candidate edits vpn-b on gw AND adds an unrelated connection "refused".
		cand := mkMixedGroup("old-secret", "10.9.44.0/24")
		cand.VPNs["refused"] = &config.IPsecVPN{
			Name: "refused", LocalAddr: "192.0.2.1", Gateway: "198.51.100.99",
			PSK: config.NewSecret("refused-secret"), EstablishTunnels: "immediately",
		}
		if err := m.Apply(cand); err == nil {
			t.Fatal("partial load must return an error")
		}
		var terms []string
		for _, c := range calls {
			if len(c) == 4 && c[0] == "--terminate" && c[1] == "--ike" && c[3] == "--force" {
				terms = append(terms, c[2])
			}
		}
		if !reflect.DeepEqual(terms, []string{"gw"}) {
			t.Fatalf("partial load terminate calls = %v, want [gw]", terms)
		}
		wantInit := []string{"vpn-a-ts1", "vpn-a-ts2", "vpn-b-ts1"}
		if got := initiateCallsFrom19273(calls); !reflect.DeepEqual(got, wantInit) {
			t.Fatalf("partial load initiate calls = %v, want %v (calls %v)", got, wantInit, calls)
		}
	})

	t.Run("deferred re-initiation debt (#17882) re-initiates all eager siblings on proven retry", func(t *testing.T) {
		statePath := filepath.Join(t.TempDir(), "ipsec-conn-state.json")
		m := NewWithConfigDir(t.TempDir())
		m.statePath = statePath
		gen1 := strings.Repeat("a", 64)
		gen2 := strings.Repeat("b", 64)

		ch := &charonDown16853{}
		m.swanctl = ch.run
		if err := m.ApplyGeneration(mkMixedGroup("old-secret", "10.9.4.0/24"), gen1, ApplyHooks{}); err != nil {
			t.Fatalf("gen1 ApplyGeneration: %v", err)
		}
		prior, err := os.ReadFile(m.configPath)
		if err != nil {
			t.Fatalf("read prior: %v", err)
		}

		reloadErr := errors.New("candidate reload rejected")
		priorConns := strings.TrimSuffix(string(listConnsForRendered17882(t, prior)), "list-conns reply {}\n")
		priorConns += "list-conn event {extra {local_addrs=[%any] remote_addrs=[%any] children {extra {}}}}\n"
		rec := &reloadRecorder{
			failLoadAll: true,
			loadErr:     reloadErr,
			listPools:   poolsForPrior17882(t, prior),
			listConns:   []byte(priorConns + "list-conns reply {}\n"),
			listSAs:     liveGatewayGroupSA19273("gw", "vpn-a-ts1", "vpn-a-ts2", "vpn-b-ts1", "vpn-c-ts1"),
		}
		m.swanctl = func(args ...string) ([]byte, error) {
			out, err := rec.run(args...)
			if len(args) > 0 && args[0] == "--terminate" && err == nil {
				rec.listSAs = ""
			}
			return out, err
		}

		cand := mkMixedGroup("old-secret", "10.9.44.0/24")
		if err := m.ApplyGeneration(cand, gen2, ApplyHooks{}); !errors.Is(err, reloadErr) {
			t.Fatalf("indeterminate ApplyGeneration err = %v, want reloadErr", err)
		}
		if got := rec.terminated(); !reflect.DeepEqual(got, []string{"gw"}) {
			t.Fatalf("indeterminate terminate calls = %v, want [gw]", got)
		}
		if got := initiateCallsFrom19273(rec.calls); len(got) != 0 {
			t.Fatalf("indeterminate reload must not initiate, got %v", got)
		}
		state := readState9687(t, statePath)
		if !reflect.DeepEqual(state.PendingReinitiate, []string{"gw"}) {
			t.Fatalf("PendingReinitiate = %v, want [gw]", state.PendingReinitiate)
		}

		// Fresh Manager (post-restart retry) with no live SA discharges the
		// deferred debt and must initiate ALL eager siblings on gw.
		rec2 := &reloadRecorder{listSAs: ""}
		m2 := NewWithConfigDir(t.TempDir())
		m2.statePath = statePath
		m2.swanctl = rec2.run
		if err := m2.ApplyGeneration(cand, gen2, ApplyHooks{}); err != nil {
			t.Fatalf("proven retry ApplyGeneration: %v", err)
		}
		wantInit := []string{"vpn-a-ts1", "vpn-a-ts2", "vpn-b-ts1"}
		if got := initiateCallsFrom19273(rec2.calls); !reflect.DeepEqual(got, wantInit) {
			t.Fatalf("deferred retry initiate calls = %v, want %v", got, wantInit)
		}
		state = readState9687(t, statePath)
		if len(state.PendingReinitiate) != 0 {
			t.Fatalf("PendingReinitiate must clear after proven retry, got %v", state.PendingReinitiate)
		}
	})

	t.Run("committed-candidate-proven path re-initiates all eager siblings", func(t *testing.T) {
		m := NewWithConfigDir(t.TempDir())
		gen1 := strings.Repeat("c", 64)
		gen2 := strings.Repeat("d", 64)

		ch := &charonDown16853{}
		m.swanctl = ch.run
		if err := m.ApplyGeneration(mkMixedGroup("old-secret", "10.9.4.0/24"), gen1, ApplyHooks{}); err != nil {
			t.Fatalf("gen1 ApplyGeneration: %v", err)
		}

		cand := mkMixedGroup("old-secret", "10.9.44.0/24")
		candRendered, _, err := (&Manager{}).renderConfig(cand)
		if err != nil {
			t.Fatalf("renderConfig(cand): %v", err)
		}
		candText := []byte(candRendered + "\n" + renderGenerationMarker(generationMarkerToken(gen2, candRendered)))
		reloadErr := errors.New("load-all returned spurious error after commit")
		rec := &reloadRecorder{
			failLoadAll: true,
			loadErr:     reloadErr,
			listPools:   poolsForPrior17882(t, candText),
			listConns:   listConnsForRendered17882(t, candText),
			listSAs:     liveGatewayGroupSA19273("gw", "vpn-a-ts1", "vpn-a-ts2", "vpn-b-ts1", "vpn-c-ts1"),
		}
		m.swanctl = rec.run

		if err := m.ApplyGeneration(cand, gen2, ApplyHooks{}); !errors.Is(err, reloadErr) {
			t.Fatalf("committed-candidate ApplyGeneration err = %v, want reloadErr", err)
		}
		if got := rec.terminated(); !reflect.DeepEqual(got, []string{"gw"}) {
			t.Fatalf("committed-candidate terminate calls = %v, want [gw]", got)
		}
		wantInit := []string{"vpn-a-ts1", "vpn-a-ts2", "vpn-b-ts1"}
		if got := initiateCallsFrom19273(rec.calls); !reflect.DeepEqual(got, wantInit) {
			t.Fatalf("committed-candidate initiate calls = %v, want %v", got, wantInit)
		}
	})

	t.Run("teardown retry debt (#6542) re-initiates all eager siblings once teardown succeeds", func(t *testing.T) {
		rec := &swanctlRecorder{}
		m := newRecordingManager(t, rec)

		if err := m.Apply(mkMixedGroup("old-secret", "10.9.4.0/24")); err != nil {
			t.Fatalf("gen1 Apply: %v", err)
		}
		rec.calls = nil
		rec.listSAs = liveGatewayGroupSA19273("gw", "vpn-a-ts1", "vpn-a-ts2", "vpn-b-ts1", "vpn-c-ts1")
		rec.terminateErr = map[string]error{"gw": errors.New("vici busy")}

		cand := mkMixedGroup("old-secret", "10.9.44.0/24")
		if err := m.Apply(cand); err == nil {
			t.Fatal("failed teardown Apply must return error")
		}
		if got := rec.initiateCalls(); len(got) != 0 {
			t.Fatalf("failed teardown must not initiate any sibling, got %v", got)
		}

		// Retry with same config once teardown succeeds: pendingChanged debt
		// terminates gw and re-initiates every eager sibling.
		rec.calls = nil
		rec.terminateErr = nil
		if err := m.Apply(cand); err != nil {
			t.Fatalf("retry Apply: %v", err)
		}
		if got := rec.terminateCalls(); !reflect.DeepEqual(got, []string{"gw"}) {
			t.Fatalf("retry terminate calls = %v, want [gw]", got)
		}
		wantInit := []string{"vpn-a-ts1", "vpn-a-ts2", "vpn-b-ts1"}
		if got := rec.initiateCalls(); !reflect.DeepEqual(got, wantInit) {
			t.Fatalf("retry initiate calls = %v, want %v", got, wantInit)
		}
	})

	t.Run("initiate error on one child does not drop remaining children or sibling VPNs", func(t *testing.T) {
		rec := &swanctlRecorder{}
		m := newRecordingManager(t, rec)

		if err := m.Apply(multiImmediateSiblingCfg19273("10.9.4.0/24", "shared-secret")); err != nil {
			t.Fatalf("gen1 Apply: %v", err)
		}
		rec.calls = nil
		rec.listSAs = liveGatewayGroupSA19273("gw", "vpn-a-ts1", "vpn-a-ts2", "vpn-b-ts1", "vpn-b-ts2", "vpn-c")
		initErr := errors.New("peer timeout")
		m.swanctl = func(args ...string) ([]byte, error) {
			if len(args) >= 3 && args[0] == "--initiate" && args[1] == "--child" && args[2] == "vpn-a-ts1" {
				rec.calls = append(rec.calls, append([]string{}, args...))
				return []byte("initiate failed"), initErr
			}
			return rec.run(args...)
		}

		err := m.Apply(multiImmediateSiblingCfg19273("10.9.44.0/24", "shared-secret"))
		if !errors.Is(err, initErr) {
			t.Fatalf("Apply err = %v, want wrapped %v", err, initErr)
		}
		if !strings.Contains(err.Error(), "vpn-a-ts1") {
			t.Fatalf("Apply err %q must name failed child vpn-a-ts1", err.Error())
		}
		wantInit := []string{"vpn-a-ts1", "vpn-a-ts2", "vpn-b-ts1", "vpn-b-ts2", "vpn-c"}
		if got := rec.initiateCalls(); !reflect.DeepEqual(got, wantInit) {
			t.Fatalf("initiate calls = %v, want %v (failure on one child must not skip remaining siblings)", got, wantInit)
		}
	})
}
