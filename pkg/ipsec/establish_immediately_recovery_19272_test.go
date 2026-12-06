package ipsec

import (
	"reflect"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/config"
)

// #19272: `establish-tunnels immediately` previously rendered bare
// `start_action = start` with no `keyingtries` (strongSwan default 1, one
// ~165s retransmission sequence) and no `close_action` (strongSwan default
// none). One initial peer/WAN outage longer than a single sequence, a
// staggered boot, a peer-side DELETE, or an HA takeover without SA sync
// left an always-on tunnel permanently down with no trap or supervisor to
// revive it.
//
// The fix emits connection-level `keyingtries = 0` plus child-level
// `start_action = trap|start` and `close_action = start` for
// `establish-tunnels immediately` on non-responder-only gateways, while
// keeping `on-traffic`, unset default, `responder-only`, and
// responder-only gateways unchanged.

func immediateRecoveryBaseCfg() *config.IPsecConfig {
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
			"gw1": {
				Name: "gw1", Address: "203.0.113.1",
				LocalAddress: "198.51.100.1",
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
		VPNs: map[string]*config.IPsecVPN{
			"site-a": {
				Name: "site-a", Gateway: "gw1", IPsecPolicy: "ipsec-pol",
				BindInterface: "st0.0", EstablishTunnels: "immediately",
			},
		},
	}
}

func TestEstablishImmediatelyRecoveryRender19272(t *testing.T) {
	m := &Manager{}

	t.Run("fixed gateway without DPD", func(t *testing.T) {
		cfg := immediateRecoveryBaseCfg()
		rendered, conns, err := m.renderConfig(cfg)
		if err != nil {
			t.Fatalf("renderConfig: %v", err)
		}
		if !conns["gw1"] {
			t.Fatalf("expected gw1 rendered, got %v", conns)
		}
		doc := parseSwanctlDoc(t, rendered)
		conn := doc.at(t, "connections", "gw1")
		conn.requireSetting(t, "keyingtries", "0")
		conn.hasNoSetting(t, "start_action")
		conn.hasNoSetting(t, "close_action")
		conn.hasNoSetting(t, "dpd_delay")
		conn.hasNoSetting(t, "dpd_timeout")

		child := conn.at(t, "children", "site-a")
		child.requireSetting(t, "start_action", "trap|start")
		child.requireSetting(t, "close_action", "start")
		child.hasNoSetting(t, "keyingtries")
		child.hasNoSetting(t, "dpd_action")
	})

	t.Run("fixed gateway with DPD modes keeps restart and keyingtries=0", func(t *testing.T) {
		for _, dpdMode := range []string{"", "optimized", "always-send", "probe-idle-tunnel"} {
			t.Run("dpd="+dpdMode, func(t *testing.T) {
				cfg := immediateRecoveryBaseCfg()
				cfg.Gateways["gw1"].DPDEnable = true
				cfg.Gateways["gw1"].DeadPeerDetect = dpdMode
				cfg.Gateways["gw1"].DPDInterval = 10
				cfg.Gateways["gw1"].DPDThreshold = 3

				rendered, _, err := m.renderConfig(cfg)
				if err != nil {
					t.Fatalf("renderConfig: %v", err)
				}
				doc := parseSwanctlDoc(t, rendered)
				conn := doc.at(t, "connections", "gw1")
				conn.requireSetting(t, "keyingtries", "0")
				conn.requireSetting(t, "dpd_delay", "10s")
				conn.requireSetting(t, "dpd_timeout", "30s")
				conn.hasNoSetting(t, "start_action")
				conn.hasNoSetting(t, "close_action")

				child := conn.at(t, "children", "site-a")
				child.requireSetting(t, "start_action", "trap|start")
				child.requireSetting(t, "close_action", "start")
				child.requireSetting(t, "dpd_action", "restart")
				child.hasNoSetting(t, "keyingtries")
			})
		}
	})

	t.Run("multi-selector immediately applies to every child and emits keyingtries once", func(t *testing.T) {
		cfg := immediateRecoveryBaseCfg()
		cfg.VPNs["site-a"].TrafficSelectors = map[string]*config.IPsecTrafficSelector{
			"ts1": {Name: "ts1", LocalIP: "10.1.0.0/24", RemoteIP: "10.2.0.0/24"},
			"ts2": {Name: "ts2", LocalIP: "10.3.0.0/24", RemoteIP: "10.4.0.0/24"},
		}
		rendered, _, err := m.renderConfig(cfg)
		if err != nil {
			t.Fatalf("renderConfig: %v", err)
		}
		doc := parseSwanctlDoc(t, rendered)
		conn := doc.at(t, "connections", "gw1")
		conn.requireSetting(t, "keyingtries", "0")
		conn.hasNoSetting(t, "start_action")
		conn.hasNoSetting(t, "close_action")

		for _, childName := range []string{"site-a-ts1", "site-a-ts2"} {
			child := conn.at(t, "children", childName)
			child.requireSetting(t, "start_action", "trap|start")
			child.requireSetting(t, "close_action", "start")
			child.hasNoSetting(t, "keyingtries")
		}
	})

	t.Run("legacy inline endpoint immediately renders recovery settings", func(t *testing.T) {
		cfg := &config.IPsecConfig{
			Proposals: map[string]*config.IPsecProposal{},
			VPNs: map[string]*config.IPsecVPN{
				"inline-a": {
					Name: "inline-a", Gateway: "203.0.113.9",
					PSK: config.NewSecret("inline-secret"), BindInterface: "st0.1",
					EstablishTunnels: "immediately",
				},
			},
		}
		rendered, conns, err := m.renderConfig(cfg)
		if err != nil {
			t.Fatalf("renderConfig: %v", err)
		}
		if !conns["inline-a"] {
			t.Fatalf("expected inline-a rendered, got %v", conns)
		}
		doc := parseSwanctlDoc(t, rendered)
		conn := doc.at(t, "connections", "inline-a")
		conn.requireSetting(t, "keyingtries", "0")
		conn.hasNoSetting(t, "start_action")
		conn.hasNoSetting(t, "close_action")

		child := conn.at(t, "children", "inline-a")
		child.requireSetting(t, "start_action", "trap|start")
		child.requireSetting(t, "close_action", "start")
		child.hasNoSetting(t, "keyingtries")
	})
}

func TestEstablishImmediatelyResponderAndPassiveIsolation19272(t *testing.T) {
	m := &Manager{}

	t.Run("on-traffic and unset omit keyingtries and close_action", func(t *testing.T) {
		for _, mode := range []string{"on-traffic", ""} {
			t.Run("mode="+mode, func(t *testing.T) {
				cfg := immediateRecoveryBaseCfg()
				cfg.VPNs["site-a"].EstablishTunnels = mode
				rendered, _, err := m.renderConfig(cfg)
				if err != nil {
					t.Fatalf("renderConfig: %v", err)
				}
				doc := parseSwanctlDoc(t, rendered)
				conn := doc.at(t, "connections", "gw1")
				conn.hasNoSetting(t, "keyingtries")
				conn.hasNoSetting(t, "start_action")
				conn.hasNoSetting(t, "close_action")

				child := conn.at(t, "children", "site-a")
				child.requireSetting(t, "start_action", "trap")
				child.hasNoSetting(t, "close_action")
				child.hasNoSetting(t, "keyingtries")
			})
		}
	})

	t.Run("responder-only mode on fixed gateway emits no start/close/keyingtries", func(t *testing.T) {
		cfg := immediateRecoveryBaseCfg()
		cfg.VPNs["site-a"].EstablishTunnels = "responder-only"
		rendered, _, err := m.renderConfig(cfg)
		if err != nil {
			t.Fatalf("renderConfig: %v", err)
		}
		doc := parseSwanctlDoc(t, rendered)
		conn := doc.at(t, "connections", "gw1")
		conn.hasNoSetting(t, "keyingtries")
		conn.hasNoSetting(t, "start_action")
		conn.hasNoSetting(t, "close_action")

		child := conn.at(t, "children", "site-a")
		child.hasNoSetting(t, "start_action")
		child.hasNoSetting(t, "close_action")
		child.hasNoSetting(t, "keyingtries")
	})

	t.Run("responder-only and dynamic-hostname gateways never initiate or emit recovery directives", func(t *testing.T) {
		shapes := []struct {
			name string
			gw   *config.IPsecGateway
		}{
			{
				name: "explicit responder-only",
				gw: &config.IPsecGateway{
					Name: "gw-ro", ResponderOnly: true,
					RemoteIDType: "hostname", RemoteIDValue: "peer.example.com",
					LocalAddress: "198.51.100.1", IKEPolicy: "ike-pol",
					DPDEnable: true, DeadPeerDetect: "always-send",
				},
			},
			{
				name: "dynamic hostname with ResponderOnly",
				gw: &config.IPsecGateway{
					Name: "gw-ro", ResponderOnly: true,
					DynamicHostname: "peer.example.com",
					LocalAddress:    "198.51.100.1", IKEPolicy: "ike-pol",
					DPDEnable: true, DeadPeerDetect: "optimized",
				},
			},
			{
				name: "dynamic hostname without ResponderOnly flag (#14590)",
				gw: &config.IPsecGateway{
					Name: "gw-ro", DynamicHostname: "peer.example.com",
					LocalAddress: "198.51.100.1", IKEPolicy: "ike-pol",
					DPDEnable: true, DeadPeerDetect: "always-send",
				},
			},
		}
		for _, shape := range shapes {
			for _, mode := range []string{"immediately", "on-traffic", "responder-only", ""} {
				t.Run(shape.name+"/mode="+mode, func(t *testing.T) {
					cfg := immediateRecoveryBaseCfg()
					gwCopy := *shape.gw
					cfg.Gateways = map[string]*config.IPsecGateway{"gw-ro": &gwCopy}
					cfg.VPNs["site-a"].Gateway = "gw-ro"
					cfg.VPNs["site-a"].EstablishTunnels = mode

					rendered, conns, err := m.renderConfig(cfg)
					if err != nil {
						t.Fatalf("renderConfig: %v", err)
					}
					if !conns["gw-ro"] {
						t.Fatalf("expected gw-ro rendered, got %v", conns)
					}
					doc := parseSwanctlDoc(t, rendered)
					doc.hasNoSettingAnywhere(t, "keyingtries")
					doc.hasNoSettingAnywhere(t, "start_action")
					doc.hasNoSettingAnywhere(t, "close_action")
					conn := doc.at(t, "connections", "gw-ro")
					conn.requireSetting(t, "remote_addrs", "%any")

					child := conn.at(t, "children", "site-a")
					child.requireSetting(t, "dpd_action", "clear")
				})
			}
		}
	})
}

func TestEstablishImmediatelyGatewayGroupMixedChildren19272(t *testing.T) {
	m := &Manager{}

	t.Run("mixed on-traffic before immediately sets keyingtries=0 and isolates per-child actions", func(t *testing.T) {
		cfg := immediateRecoveryBaseCfg()
		cfg.Gateways["gw1"].DPDEnable = true
		cfg.Gateways["gw1"].DeadPeerDetect = "optimized"
		cfg.VPNs = map[string]*config.IPsecVPN{
			// Sorted FIRST: on-traffic (must not suppress connection keyingtries=0).
			"aaa-ontraffic": {
				Name: "aaa-ontraffic", Gateway: "gw1", IPsecPolicy: "ipsec-pol",
				EstablishTunnels: "on-traffic",
				TrafficSelectors: map[string]*config.IPsecTrafficSelector{
					"ts1": {Name: "ts1", LocalIP: "10.1.0.0/24", RemoteIP: "10.9.1.0/24"},
				},
			},
			// Sorted SECOND: immediately.
			"mmm-immediate": {
				Name: "mmm-immediate", Gateway: "gw1", IPsecPolicy: "ipsec-pol",
				EstablishTunnels: "immediately",
				TrafficSelectors: map[string]*config.IPsecTrafficSelector{
					"ts2": {Name: "ts2", LocalIP: "10.2.0.0/24", RemoteIP: "10.9.2.0/24"},
				},
			},
			// Sorted THIRD: responder-only.
			"zzz-responder": {
				Name: "zzz-responder", Gateway: "gw1", IPsecPolicy: "ipsec-pol",
				EstablishTunnels: "responder-only",
				TrafficSelectors: map[string]*config.IPsecTrafficSelector{
					"ts3": {Name: "ts3", LocalIP: "10.3.0.0/24", RemoteIP: "10.9.3.0/24"},
				},
			},
		}

		rendered, conns, err := m.renderConfig(cfg)
		if err != nil {
			t.Fatalf("renderConfig: %v", err)
		}
		if len(conns) != 1 || !conns["gw1"] {
			t.Fatalf("rendered = %v, want {gw1}", conns)
		}
		doc := parseSwanctlDoc(t, rendered)
		conn := doc.at(t, "connections", "gw1")
		conn.requireSetting(t, "keyingtries", "0")
		conn.hasNoSetting(t, "start_action")
		conn.hasNoSetting(t, "close_action")

		cTraffic := conn.at(t, "children", "aaa-ontraffic-ts1")
		cTraffic.requireSetting(t, "start_action", "trap")
		cTraffic.hasNoSetting(t, "close_action")
		cTraffic.hasNoSetting(t, "keyingtries")
		cTraffic.requireSetting(t, "dpd_action", "clear")

		cImm := conn.at(t, "children", "mmm-immediate-ts2")
		cImm.requireSetting(t, "start_action", "trap|start")
		cImm.requireSetting(t, "close_action", "start")
		cImm.hasNoSetting(t, "keyingtries")
		cImm.requireSetting(t, "dpd_action", "restart")

		cResp := conn.at(t, "children", "zzz-responder-ts3")
		cResp.hasNoSetting(t, "start_action")
		cResp.hasNoSetting(t, "close_action")
		cResp.hasNoSetting(t, "keyingtries")
		cResp.requireSetting(t, "dpd_action", "clear")
	})

	t.Run("grouped gateway with no immediately member omits keyingtries", func(t *testing.T) {
		cfg := immediateRecoveryBaseCfg()
		cfg.VPNs = map[string]*config.IPsecVPN{
			"aaa-ontraffic": {
				Name: "aaa-ontraffic", Gateway: "gw1", IPsecPolicy: "ipsec-pol",
				EstablishTunnels: "on-traffic",
				TrafficSelectors: map[string]*config.IPsecTrafficSelector{
					"ts1": {Name: "ts1", LocalIP: "10.1.0.0/24", RemoteIP: "10.9.1.0/24"},
				},
			},
			"zzz-responder": {
				Name: "zzz-responder", Gateway: "gw1", IPsecPolicy: "ipsec-pol",
				EstablishTunnels: "responder-only",
				TrafficSelectors: map[string]*config.IPsecTrafficSelector{
					"ts2": {Name: "ts2", LocalIP: "10.2.0.0/24", RemoteIP: "10.9.2.0/24"},
				},
			},
		}
		rendered, _, err := m.renderConfig(cfg)
		if err != nil {
			t.Fatalf("renderConfig: %v", err)
		}
		doc := parseSwanctlDoc(t, rendered)
		conn := doc.at(t, "connections", "gw1")
		conn.hasNoSetting(t, "keyingtries")
		conn.at(t, "children", "aaa-ontraffic-ts1").requireSetting(t, "start_action", "trap")
		conn.at(t, "children", "aaa-ontraffic-ts1").hasNoSetting(t, "close_action")
		conn.at(t, "children", "zzz-responder-ts2").hasNoSetting(t, "start_action")
		conn.at(t, "children", "zzz-responder-ts2").hasNoSetting(t, "close_action")
	})

	t.Run("skipped immediately sibling does not leak keyingtries=0 onto surviving on-traffic gateway (both sort orders)", func(t *testing.T) {
		cases := []struct {
			name        string
			skippedName string
			keptName    string
		}{
			{"on-traffic before skipped immediately", "bbb-skipped-imm", "aaa-ontraffic"},
			{"skipped immediately before on-traffic", "aaa-skipped-imm", "zzz-ontraffic"},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				cfg := immediateRecoveryBaseCfg()
				cfg.VPNs = map[string]*config.IPsecVPN{
					tc.keptName: {
						Name: tc.keptName, Gateway: "gw1", IPsecPolicy: "ipsec-pol",
						BindInterface: "st0.0", EstablishTunnels: "on-traffic",
					},
					tc.skippedName: {
						Name: tc.skippedName, Gateway: "gw1", IPsecPolicy: "ipsec-pol",
						// Invalid bind-interface triggers the #10681 skip belt before grouping.
						BindInterface: "ge-0/0/0", EstablishTunnels: "immediately",
					},
				}
				rendered, conns, err := m.renderConfig(cfg)
				if err != nil {
					t.Fatalf("renderConfig: %v", err)
				}
				if len(conns) != 1 || !conns["gw1"] {
					t.Fatalf("rendered = %v, want {gw1}", conns)
				}
				doc := parseSwanctlDoc(t, rendered)
				doc.hasNoSettingAnywhere(t, "keyingtries")
				doc.hasNoSettingAnywhere(t, "close_action")
				conn := doc.at(t, "connections", "gw1")
				if got := conn.at(t, "children").childNames(); !reflect.DeepEqual(got, []string{tc.keptName}) {
					t.Fatalf("children = %v, want [%s]", got, tc.keptName)
				}
				child := conn.at(t, "children", tc.keptName)
				child.requireSetting(t, "start_action", "trap")
			})
		}
	})

	t.Run("PSK-mismatch immediately gateway group is skipped cleanly without affecting unrelated gateways (#19271)", func(t *testing.T) {
		cfg := immediateRecoveryBaseCfg()
		cfg.Gateways["gw-healthy"] = &config.IPsecGateway{
			Name: "gw-healthy", Address: "203.0.113.2", LocalAddress: "198.51.100.1",
			IKEPolicy: "ike-pol", Version: "v2-only",
		}
		cfg.VPNs = map[string]*config.IPsecVPN{
			"bad-a": {
				Name: "bad-a", Gateway: "gw1", IPsecPolicy: "ipsec-pol",
				PSK: config.NewSecret("psk-one"), EstablishTunnels: "immediately",
				TrafficSelectors: map[string]*config.IPsecTrafficSelector{
					"ts1": {Name: "ts1", LocalIP: "10.1.0.0/24", RemoteIP: "10.9.1.0/24"},
				},
			},
			"bad-b": {
				Name: "bad-b", Gateway: "gw1", IPsecPolicy: "ipsec-pol",
				PSK: config.NewSecret("psk-two"), EstablishTunnels: "immediately",
				TrafficSelectors: map[string]*config.IPsecTrafficSelector{
					"ts2": {Name: "ts2", LocalIP: "10.2.0.0/24", RemoteIP: "10.9.2.0/24"},
				},
			},
			"healthy-ontraffic": {
				Name: "healthy-ontraffic", Gateway: "gw-healthy", IPsecPolicy: "ipsec-pol",
				BindInterface: "st0.1", EstablishTunnels: "on-traffic",
			},
		}
		rendered, conns, err := m.renderConfig(cfg)
		if err != nil {
			t.Fatalf("renderConfig: %v", err)
		}
		if len(conns) != 1 || !conns["gw-healthy"] || conns["gw1"] {
			t.Fatalf("rendered = %v, want {gw-healthy} only", conns)
		}
		doc := parseSwanctlDoc(t, rendered)
		doc.at(t, "connections").hasNoChild(t, "gw1")
		doc.hasNoSettingAnywhere(t, "keyingtries")
		doc.hasNoSettingAnywhere(t, "close_action")
		doc.at(t, "connections", "gw-healthy", "children", "healthy-ontraffic").
			requireSetting(t, "start_action", "trap")
	})

	t.Run("responder-only gateway group with mixed children still omits all initiation directives", func(t *testing.T) {
		cfg := immediateRecoveryBaseCfg()
		cfg.Gateways["gw1"].Address = ""
		cfg.Gateways["gw1"].ResponderOnly = true
		cfg.Gateways["gw1"].RemoteIDType = "hostname"
		cfg.Gateways["gw1"].RemoteIDValue = "branch.example.com"
		cfg.VPNs = map[string]*config.IPsecVPN{
			"vpn1": {
				Name: "vpn1", Gateway: "gw1", IPsecPolicy: "ipsec-pol",
				EstablishTunnels: "immediately",
				TrafficSelectors: map[string]*config.IPsecTrafficSelector{
					"ts1": {Name: "ts1", LocalIP: "10.1.0.0/24", RemoteIP: "10.9.1.0/24"},
				},
			},
			"vpn2": {
				Name: "vpn2", Gateway: "gw1", IPsecPolicy: "ipsec-pol",
				EstablishTunnels: "on-traffic",
				TrafficSelectors: map[string]*config.IPsecTrafficSelector{
					"ts2": {Name: "ts2", LocalIP: "10.2.0.0/24", RemoteIP: "10.9.2.0/24"},
				},
			},
		}
		rendered, _, err := m.renderConfig(cfg)
		if err != nil {
			t.Fatalf("renderConfig: %v", err)
		}
		doc := parseSwanctlDoc(t, rendered)
		doc.hasNoSettingAnywhere(t, "keyingtries")
		doc.hasNoSettingAnywhere(t, "start_action")
		doc.hasNoSettingAnywhere(t, "close_action")
		conn := doc.at(t, "connections", "gw1")
		for _, childName := range []string{"vpn1-ts1", "vpn2-ts2"} {
			conn.at(t, "children", childName)
		}
	})
}

func TestEstablishImmediatelyCompileAdvisoryAndExpectedConns19272(t *testing.T) {
	cmds := []string{
		`set security ike proposal ike-p1 authentication-method pre-shared-keys`,
		`set security ike proposal ike-p1 dh-group group14`,
		`set security ike proposal ike-p1 encryption-algorithm aes-256-cbc`,
		`set security ike proposal ike-p1 authentication-algorithm sha-256`,
		`set security ike policy pol1 mode main`,
		`set security ike policy pol1 proposals ike-p1`,
		`set security ike policy pol1 pre-shared-key ascii-text mysecret`,
		`set security ike gateway gw1 ike-policy pol1`,
		`set security ike gateway gw1 address 203.0.113.1`,
		`set security ike gateway gw1 local-address 198.51.100.1`,
		`set security ike gateway gw1 version v2-only`,
		`set security ike gateway gw1 dead-peer-detection optimized`,
		`set security ike gateway gw1 dead-peer-detection interval 10`,
		`set security ike gateway gw1 dead-peer-detection threshold 3`,
		`set security ipsec proposal esp-p2 protocol esp`,
		`set security ipsec proposal esp-p2 encryption-algorithm aes-256-cbc`,
		`set security ipsec proposal esp-p2 authentication-algorithm hmac-sha-256-128`,
		`set security ipsec policy ipsec-pol proposals esp-p2`,
		`set security ipsec vpn tun1 bind-interface st0.0`,
		`set security ipsec vpn tun1 ike gateway gw1`,
		`set security ipsec vpn tun1 ike ipsec-policy ipsec-pol`,
		`set security ipsec vpn tun1 establish-tunnels immediately`,
	}
	tree := &config.ConfigTree{}
	for _, cmd := range cmds {
		path, err := config.ParseSetCommand(cmd)
		if err != nil {
			t.Fatalf("ParseSetCommand(%q): %v", cmd, err)
		}
		if err := tree.SetPath(path); err != nil {
			t.Fatalf("SetPath(%v): %v", path, err)
		}
	}
	cfg, err := config.CompileConfig(tree)
	if err != nil {
		t.Fatalf("CompileConfig: %v", err)
	}

	// #15025 advisory stays intact on IKEv2 explicit threshold alongside #19272.
	saw15025 := false
	for _, w := range cfg.Warnings {
		if strings.Contains(w, "#15025") {
			saw15025 = true
			break
		}
	}
	if !saw15025 {
		t.Errorf("expected #15025 advisory warning for IKEv2 explicit threshold, warnings = %v", cfg.Warnings)
	}

	prepared := PrepareConfig(cfg)
	m := &Manager{}
	rendered, conns, err := m.renderConfig(prepared)
	if err != nil {
		t.Fatalf("renderConfig: %v", err)
	}
	if !conns["gw1"] {
		t.Fatalf("expected gw1 rendered, got %v", conns)
	}

	doc := parseSwanctlDoc(t, rendered)
	conn := doc.at(t, "connections", "gw1")
	conn.requireSetting(t, "keyingtries", "0")
	conn.requireSetting(t, "dpd_delay", "10s")
	conn.requireSetting(t, "dpd_timeout", "30s")
	child := conn.at(t, "children", "tun1")
	child.requireSetting(t, "start_action", "trap|start")
	child.requireSetting(t, "close_action", "start")
	child.requireSetting(t, "dpd_action", "restart")

	// ExpectedLoadedConns remains aligned with the rendered connection and child.
	expected, err := ExpectedLoadedConns(cfg)
	if err != nil {
		t.Fatalf("ExpectedLoadedConns: %v", err)
	}
	lc := expected["gw1"]
	if lc == nil || !reflect.DeepEqual(lc.Children, []string{"tun1"}) {
		t.Fatalf("ExpectedLoadedConns[gw1] = %+v, want children [tun1]", lc)
	}
	if !reflect.DeepEqual(lc.LocalAddrs, []string{"198.51.100.1"}) || !reflect.DeepEqual(lc.RemoteAddrs, []string{"203.0.113.1"}) {
		t.Fatalf("ExpectedLoadedConns[gw1] addrs = local:%v remote:%v, want [198.51.100.1]/[203.0.113.1]",
			lc.LocalAddrs, lc.RemoteAddrs)
	}

	// vpnEagerlyInitiates stays true for the compiled immediately VPN.
	if !vpnEagerlyInitiates(prepared, prepared.VPNs["tun1"]) {
		t.Fatal("vpnEagerlyInitiates(tun1) = false, want true")
	}
}

func TestPassiveVPNRenderAndApplyLifecycle19272(t *testing.T) {
	t.Run("passive VPN renders connection and secrets without keyingtries/start/close and forces dpd clear", func(t *testing.T) {
		cfg := immediateRecoveryBaseCfg()
		cfg.Gateways["gw1"].DPDEnable = true
		cfg.Gateways["gw1"].DeadPeerDetect = "always-send"

		m := &Manager{}
		rendered, conns, passiveConns, err := m.renderConfigWithPassive(cfg, map[string]bool{"site-a": true})
		if err != nil {
			t.Fatalf("renderConfigWithPassive: %v", err)
		}
		if !conns["gw1"] || !passiveConns["gw1"] {
			t.Fatalf("rendered=%v passiveConns=%v, want gw1 in both", conns, passiveConns)
		}
		doc := parseSwanctlDoc(t, rendered)
		doc.hasNoSettingAnywhere(t, "keyingtries")
		doc.hasNoSettingAnywhere(t, "start_action")
		doc.hasNoSettingAnywhere(t, "close_action")
		conn := doc.at(t, "connections", "gw1")
		conn.requireSetting(t, "remote_addrs", "203.0.113.1")
		conn.at(t, "children", "site-a").requireSetting(t, "dpd_action", "clear")
		doc.at(t, "secrets", "ike-gw1").requireSetting(t, "secret", `"shared-secret"`)
	})

	t.Run("passive standby config change never initiates and passive->active same-gen promotion skips teardown", func(t *testing.T) {
		rec := &swanctlRecorder{}
		m := newRecordingManager(t, rec)
		gen1 := strings.Repeat("a", 64)
		gen2 := strings.Repeat("b", 64)

		cfg1 := immediateRecoveryBaseCfg()
		if err := m.ApplyGeneration(cfg1, gen1, ApplyHooks{PassiveVPNs: map[string]bool{"site-a": true}}); err != nil {
			t.Fatalf("initial passive ApplyGeneration: %v", err)
		}

		// Config change on standby (PSK rotated) while a stale SA exists:
		// terminates stale SA if present, NEVER calls swanctl --initiate.
		rec.listSAs = liveSAForVPN("site-a", "gw1")
		cfg2 := immediateRecoveryBaseCfg()
		cfg2.IKEPolicies["ike-pol"].PSK = config.NewSecret("rotated-secret")
		if err := m.ApplyGeneration(cfg2, gen2, ApplyHooks{PassiveVPNs: map[string]bool{"site-a": true}}); err != nil {
			t.Fatalf("standby config-change ApplyGeneration: %v", err)
		}
		if got := rec.initiateCalls(); len(got) != 0 {
			t.Fatalf("passive standby config change must never initiate, got %v", got)
		}

		// Pure passive -> active promotion under the SAME generation (gen2):
		// --load-all starts the fresh SA; Apply must NOT terminate the brand-new
		// SA or stall on --initiate.
		rec.calls = nil
		rec.listSAs = liveSAForVPN("site-a", "gw1")
		if err := m.ApplyGeneration(cfg2, gen2, ApplyHooks{}); err != nil {
			t.Fatalf("passive->active promotion ApplyGeneration: %v", err)
		}
		if got := rec.terminateCalls(); len(got) != 0 {
			t.Fatalf("same-gen passive->active promotion must not terminate fresh SA, got %v", got)
		}
		if got := rec.initiateCalls(); len(got) != 0 {
			t.Fatalf("same-gen passive->active promotion must not block on --initiate, got %v", got)
		}

		// Active -> passive demotion under gen2 MUST terminate the live SA and
		// never re-initiate.
		rec.calls = nil
		rec.listSAs = liveSAForVPN("site-a", "gw1")
		if err := m.ApplyGeneration(cfg2, gen2, ApplyHooks{PassiveVPNs: map[string]bool{"site-a": true}}); err != nil {
			t.Fatalf("active->passive demotion ApplyGeneration: %v", err)
		}
		if got := rec.terminateCalls(); !reflect.DeepEqual(got, []string{"gw1"}) {
			t.Fatalf("active->passive demotion must terminate gw1, got %v", got)
		}
		if got := rec.initiateCalls(); len(got) != 0 {
			t.Fatalf("active->passive demotion must not re-initiate, got %v", got)
		}
	})
}

func TestActiveVsLiveSANamesFilterConnecting19272(t *testing.T) {
	output := `gw-connecting: #1, CONNECTING, IKEv2, 8f7c1c8e3a2b1234_i* 0000000000000000_r
  local  '10.0.1.1' @ 10.0.1.1[500]
  remote '198.51.100.1' @ 198.51.100.1[500]
gw-deleting: #2, DELETING, IKEv2, 1111222233334444_i* 5555666677778888_r
  local  '10.0.1.1' @ 10.0.1.1[500]
  remote '198.51.100.2' @ 198.51.100.2[500]
gw-established-nochild: #3, ESTABLISHED, IKEv2, aaaa1111bbbb2222_i* cccc3333dddd4444_r
  local  '10.0.1.1' @ 10.0.1.1[500]
  remote '198.51.100.3' @ 198.51.100.3[500]
gw-up: #4, ESTABLISHED, IKEv2, 9999888877776666_i* 1111000022223333_r
  local  '10.0.1.1' @ 10.0.1.1[500]
  remote '198.51.100.4' @ 198.51.100.4[500]
  vpn-up: #1, reqid 1, INSTALLED, TUNNEL, ESP:AES_CBC-256/HMAC_SHA2_256_128
    local  10.1.0.0/24
    remote 10.9.1.0/24
  vpn-rekey: #2, reqid 2, REKEYING, TUNNEL, ESP:AES_CBC-256/HMAC_SHA2_256_128
    local  10.2.0.0/24
    remote 10.9.2.0/24
  vpn-routed: #3, reqid 3, ROUTED, TUNNEL, ESP:AES_CBC-256/HMAC_SHA2_256_128
    local  10.3.0.0/24
    remote 10.9.3.0/24
`
	sas := parseSAOutput(output)

	active := activeSANames(sas)
	wantActive := []string{"gw-established-nochild", "vpn-up", "vpn-rekey"}
	if !reflect.DeepEqual(active, wantActive) {
		t.Fatalf("activeSANames = %v, want %v (CONNECTING/DELETING/ROUTED must be excluded)", active, wantActive)
	}

	live := liveSANames(sas)
	wantLive := []string{"gw-connecting", "gw-deleting", "gw-established-nochild", "vpn-up", "vpn-rekey", "vpn-routed"}
	if !reflect.DeepEqual(live, wantLive) {
		t.Fatalf("liveSANames = %v, want %v (all live rows including CONNECTING must stay visible for teardown)", live, wantLive)
	}
}
