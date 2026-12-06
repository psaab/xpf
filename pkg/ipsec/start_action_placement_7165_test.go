package ipsec

import (
	"testing"

	"github.com/psaab/xpf/pkg/config"
)

// #7165 item 2: `start_action` is a CHILD setting in swanctl.conf, never a
// connection setting.
//
// The renderer emitted it in BOTH places, and strongSwan 6.0.5 rejects the
// connection outright rather than ignoring the stray key:
//
//	loading connection 'vpn-a' failed: unknown option: start_action, config discarded
//	loaded 0 of 1 connections, 1 failed to load, 0 unloaded
//
// "config discarded" is the WHOLE connection. So every VPN configured with
// `establish-tunnels immediately` generated a config strongSwan refused
// entirely, and IPsec did not come up. Removing the connection-level line and
// changing nothing else makes the same config load: `loaded connection 'vpn-a',
// successfully loaded 1 connections`, verified against a live charon.
//
// WHY NO TEST CAUGHT IT, which is the part worth keeping. Every renderer test
// asserts on the emitted TEXT, and a text assertion cannot know which keys
// strongSwan accepts — it will happily confirm that a line strongSwan rejects
// was emitted correctly. That is the exact gap #7165 item 2 was filed about
// ("no proof that generated config actually LOADS"), and the first thing the
// proof did was find this.
//
// This test cannot close that gap either — only loading against a real charon
// can, and that needs a lab node (procedure in docs/ipsec-swanctl-load-proof.md).
// What it CAN do is pin the structural rule the load proved, so the specific
// defect cannot come back silently.

func renderImmediateVPN(t *testing.T) string {
	t.Helper()
	m := &Manager{configDir: "/tmp", configPath: "/tmp/xpf.conf"}
	cfg := &config.IPsecConfig{
		IKEProposals: map[string]*config.IKEProposal{
			"ike-prop": {
				Name: "ike-prop", AuthMethod: "pre-shared-keys",
				EncryptionAlg: "aes-256-cbc", AuthAlg: "sha-256",
				DHGroup: 14, LifetimeSeconds: 3600,
			},
		},
		IKEPolicies: map[string]*config.IKEPolicy{
			"ike-pol": {Name: "ike-pol", Mode: "main", Proposals: []string{"ike-prop"}, PSK: config.NewSecret("secret123")},
		},
		Gateways: map[string]*config.IPsecGateway{
			"gw-a": {
				Name: "gw-a", Address: "203.0.113.1", LocalAddress: "198.51.100.7",
				IKEPolicy: "ike-pol", ExternalIface: "ge-0-0-2",
			},
		},
		Proposals: map[string]*config.IPsecProposal{
			"esp-prop": {
				Name: "esp-prop", Protocol: "esp",
				EncryptionAlg: "aes-256-cbc", AuthAlg: "hmac-sha-256",
				DHGroup: 14, LifetimeSeconds: 3600,
			},
		},
		Policies: map[string]*config.IPsecPolicyDef{
			"ipsec-pol": {Name: "ipsec-pol", Proposals: []string{"esp-prop"}, PFSGroup: 14},
		},
		VPNs: map[string]*config.IPsecVPN{
			// `immediately` requests start_action = trap|start, close_action = start,
			// and connection-level keyingtries = 0 (#19272).
			"vpn-a": {PSK: config.NewSecret("fixture-secret"),
				Name: "vpn-a", Gateway: "gw-a", IPsecPolicy: "ipsec-pol",
				BindInterface: "st0.0", EstablishTunnels: "immediately",
			},
		},
	}
	rendered, _, err := m.renderConfig(cfg)
	if err != nil {
		t.Fatalf("renderConfig: %v", err)
	}
	// Parsed, not string-matched. TestNoSwanctlSyntaxInContainmentNeedles_6824
	// forbids a Contains needle spelling swanctl syntax, and it is right for
	// exactly the reason this issue exists: a byte check cannot say which
	// SECTION a setting landed in, which is the entire defect here.
	doc := parseSwanctlDoc(t, rendered)
	// #15024: vpn-a renders as a child of its gateway gw-a.
	if _, ok := doc.at(t, "connections").children["gw-a"]; !ok {
		t.Fatalf("fixture rendered no connection at all, so nothing below is being "+
			"asserted — a skipped VPN passes every check in this file. Got:\n%s", rendered)
	}
	return rendered
}

func TestStartActionIsChildOnly7165(t *testing.T) {
	doc := parseSwanctlDoc(t, renderImmediateVPN(t))

	// The connection section must NOT carry child-only actions (start_action,
	// close_action). This is the defect: strongSwan answers "unknown option:
	// start_action, config discarded" and drops the ENTIRE connection, so
	// IPsec does not come up for a VPN with establish-tunnels immediately
	// (#7165). Connection-level keyingtries = 0 (#19272) belongs here and
	// never inside children.
	conn := doc.at(t, "connections", "gw-a")
	conn.hasNoSetting(t, "start_action")
	conn.hasNoSetting(t, "close_action")
	conn.requireSetting(t, "keyingtries", "0")

	// And the child section MUST carry start_action and close_action (#19272)
	// and MUST NOT carry connection-only keyingtries. Not decoration: a fix
	// that deleted both emits would satisfy the absence checks above while
	// silently dropping the behaviour the operator asked for, leaving a
	// connection that loads and never initiates or recovers.
	child := conn.at(t, "children", "vpn-a")
	child.requireSetting(t, "start_action", "trap|start")
	child.requireSetting(t, "close_action", "start")
	child.hasNoSetting(t, "keyingtries")
}

// #14592 supersedes the #7165 unset control: Junos defaults an absent
// `establish-tunnels` statement to on-traffic ("IKE is activated only
// when data traffic flows"), so an unset mode on a non-responder-only
// gateway must render the same child trap as explicit on-traffic. The
// earlier assertion that unset emits no start_action left two xpf peers
// at the default with no initiator at all: no SA, no error, green commit.
func TestStartActionTrapWhenEstablishTunnelsUnset14592(t *testing.T) {
	m := &Manager{configDir: "/tmp", configPath: "/tmp/xpf.conf"}
	cfg := &config.IPsecConfig{
		IKEProposals: map[string]*config.IKEProposal{
			"ike-prop": {Name: "ike-prop", AuthMethod: "pre-shared-keys",
				EncryptionAlg: "aes-256-cbc", AuthAlg: "sha-256", DHGroup: 14, LifetimeSeconds: 3600},
		},
		IKEPolicies: map[string]*config.IKEPolicy{
			"ike-pol": {Name: "ike-pol", Mode: "main", Proposals: []string{"ike-prop"}, PSK: config.NewSecret("s")},
		},
		Gateways: map[string]*config.IPsecGateway{
			"gw-a": {Name: "gw-a", Address: "203.0.113.1", IKEPolicy: "ike-pol"},
		},
		Proposals: map[string]*config.IPsecProposal{
			"esp-prop": {Name: "esp-prop", Protocol: "esp", EncryptionAlg: "aes-256-cbc",
				AuthAlg: "hmac-sha-256", DHGroup: 14, LifetimeSeconds: 3600},
		},
		Policies: map[string]*config.IPsecPolicyDef{
			"ipsec-pol": {Name: "ipsec-pol", Proposals: []string{"esp-prop"}, PFSGroup: 14},
		},
		VPNs: map[string]*config.IPsecVPN{
			"vpn-a": {PSK: config.NewSecret("fixture-secret"), Name: "vpn-a", Gateway: "gw-a", IPsecPolicy: "ipsec-pol", BindInterface: "st0.0"},
		},
	}
	rendered, _, err := m.renderConfig(cfg)
	if err != nil {
		t.Fatalf("renderConfig: %v", err)
	}
	doc := parseSwanctlDoc(t, rendered)
	conn := doc.at(t, "connections", "gw-a")
	conn.hasNoSetting(t, "start_action")
	conn.at(t, "children", "vpn-a").requireSetting(t, "start_action", "trap")
}

// Control for #14592: an unset mode on a responder-only gateway still
// emits no start_action — there is no fixed peer for a trap to dial.
// The gateway carries a remote-identity so the #14591 gate does not
// skip this PSK VPN (it is about start_action, not identity scoping).
func TestStartActionAbsentWhenUnsetOnResponderOnly14592(t *testing.T) {
	m := &Manager{configDir: "/tmp", configPath: "/tmp/xpf.conf"}
	cfg := &config.IPsecConfig{
		Gateways: map[string]*config.IPsecGateway{
			"dial-in": {Name: "dial-in", ResponderOnly: true, LocalAddress: "203.0.113.5", RemoteIDType: "hostname", RemoteIDValue: "dialin.example.com"},
		},
		VPNs: map[string]*config.IPsecVPN{
			"vpn-a": {PSK: config.NewSecret("fixture-secret"), Name: "vpn-a", Gateway: "dial-in"},
		},
		Proposals: map[string]*config.IPsecProposal{},
	}
	rendered, _, err := m.renderConfig(cfg)
	if err != nil {
		t.Fatalf("renderConfig: %v", err)
	}
	doc := parseSwanctlDoc(t, rendered)
	conn := doc.at(t, "connections", "dial-in")
	conn.hasNoSetting(t, "start_action")
	conn.at(t, "children", "vpn-a").hasNoSetting(t, "start_action")
}
