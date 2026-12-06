package dhcprelay

import (
	"bytes"
	"context"
	"net"
	"testing"
	"time"
	"unsafe"

	"github.com/insomniacslk/dhcp/dhcpv4"
	"github.com/insomniacslk/dhcp/iana"
	"github.com/psaab/xpf/pkg/config"
)

// downstreamOption82 builds a raw Option 82 (Relay Agent Information) value as
// a real DOWNSTREAM relay would emit it: sub-option 1 (circuit-id) plus
// sub-option 2 (remote-id). The two-sub-option shape is deliberate — this
// relay's own addOption82 only ever writes sub-option 1, so if the chained
// path accidentally rebuilt the option the sub-option 2 (remote-id) bytes
// would disappear, making the preservation assertion catch an overwrite.
func downstreamOption82(circuitID, remoteID string) []byte {
	var b []byte
	// sub-option 1: circuit-id.
	b = append(b, suboption1CircuitID, byte(len(circuitID)))
	b = append(b, []byte(circuitID)...)
	// sub-option 2: remote-id (type 2).
	b = append(b, 2, byte(len(remoteID)))
	b = append(b, []byte(remoteID)...)
	return b
}

// runRelayForward pushes a single BOOTREQUEST through the live runRelay loop
// on the DEFAULT (untrusted, client-facing) single-interface config and returns
// the relayed datagram observed on the server conn.
func runRelayForward(t *testing.T, req *dhcpv4.DHCPv4) *dhcpv4.DHCPv4 {
	t.Helper()
	return runRelayForwardCfg(t, req, singleInterfaceConfig())
}

// runRelayForwardCfg pushes a single BOOTREQUEST through the live runRelay loop
// under an explicit relay config (so a test can toggle `overrides
// trust-option-82`, #5414) and returns the relayed datagram observed on the
// server conn. It fails the test if nothing is relayed within the deadline.
func runRelayForwardCfg(t *testing.T, req *dhcpv4.DHCPv4,
	cfg *config.DHCPRelayConfig) *dhcpv4.DHCPv4 {
	t.Helper()
	client := newFakeConn()
	client.pending = [][]byte{req.ToBytes()}
	server := newFakeConn()
	factory, _ := recordingFactory(client, server)
	m := testManager(factory)
	m.Apply(context.Background(), cfg)
	defer m.Stop()

	deadline := time.Now().Add(2 * time.Second)
	for server.writeCount() == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if server.writeCount() == 0 {
		t.Fatal("request was not relayed to the server within 2s")
	}
	relayed, err := dhcpv4.FromBytes(server.firstWrite(t))
	if err != nil {
		t.Fatalf("relayed datagram does not parse: %v", err)
	}
	return relayed
}

// TestRunRelay_FirstHopStampsGiaddrAndOption82 pins the first-hop path
// (inbound giaddr == 0): the relay stamps its own interface giaddr
// (10.0.0.254, from testManager's resolver) and inserts its circuit-id
// Option 82 (sub-option 1 == the interface name "ge-0-0-0"). This is the
// existing behavior and MUST NOT regress when the #5071 chained-preserve
// branch is added.
func TestRunRelay_FirstHopStampsGiaddrAndOption82(t *testing.T) {
	req, err := dhcpv4.New()
	if err != nil {
		t.Fatalf("dhcpv4.New: %v", err)
	}
	req.OpCode = dhcpv4.OpcodeBootRequest
	req.ClientHWAddr = net.HardwareAddr{0x02, 0, 0, 0, 0, 1}
	req.HopCount = 0
	// No giaddr, no Option 82: this relay is the first hop.
	req.UpdateOption(dhcpv4.OptMessageType(dhcpv4.MessageTypeDiscover))

	relayed := runRelayForward(t, req)

	if !relayed.GatewayIPAddr.Equal(net.IPv4(10, 0, 0, 254)) {
		t.Errorf("first-hop giaddr = %v, want 10.0.0.254 (relay stamps its own)",
			relayed.GatewayIPAddr)
	}
	if relayed.HopCount != 1 {
		t.Errorf("first-hop HopCount = %d, want 1", relayed.HopCount)
	}
	opt := relayed.Options.Get(option82)
	if opt == nil {
		t.Fatal("first-hop relay did not insert Option 82")
	}
	if opt[0] != suboption1CircuitID {
		t.Fatalf("Option 82 sub-option type = %d, want %d (circuit-id)",
			opt[0], suboption1CircuitID)
	}
	if circuitID := string(opt[2:]); circuitID != "ge-0-0-0" {
		t.Errorf("first-hop circuit-id = %q, want %q (interface name)",
			circuitID, "ge-0-0-0")
	}
}

// TestRunRelay_ChainedPreservesGiaddrAndOption82 is the #5071 RED-on-revert
// proof. A BOOTREQUEST that arrives with a NONZERO giaddr (203.0.113.9,
// stamped by a downstream relay) and a downstream relay-agent Option 82 must
// be forwarded with BOTH preserved untouched — the relay only increments the
// BOOTP hops field (RFC 1542 §4.1.1 / RFC 3046). Reverting the conditional
// preserve makes the relay stamp its own giaddr (10.0.0.254) and overwrite
// Option 82 with its own circuit-id, so both assertions go RED.
//
// #5414: preservation now requires the interface to be a TRUSTED relay uplink
// (`overrides trust-option-82`, RFC 3046 §2.1). On the default UNTRUSTED
// interface a nonzero giaddr is treated as client-forged and overwritten — that
// is asserted separately by TestRunRelay_UntrustedForgedGiaddrOverwritten. This
// test therefore drives the preserve path with a trusted config.
func TestRunRelay_ChainedPreservesGiaddrAndOption82(t *testing.T) {
	const downstreamGiaddr = "203.0.113.9"
	inbound82 := downstreamOption82("down-ckt-42", "aabbccddeeff")

	req, err := dhcpv4.New()
	if err != nil {
		t.Fatalf("dhcpv4.New: %v", err)
	}
	req.OpCode = dhcpv4.OpcodeBootRequest
	req.ClientHWAddr = net.HardwareAddr{0x02, 0, 0, 0, 0, 2}
	req.HopCount = 1 // one downstream relay already handled it
	req.GatewayIPAddr = net.ParseIP(downstreamGiaddr)
	req.UpdateOption(dhcpv4.OptMessageType(dhcpv4.MessageTypeDiscover))
	req.UpdateOption(dhcpv4.OptGeneric(option82, inbound82))

	relayed := runRelayForwardCfg(t, req, trustedSingleInterfaceConfig())

	// giaddr preserved: equals the downstream relay's address, NOT this
	// relay's own giaddr (10.0.0.254).
	if !relayed.GatewayIPAddr.Equal(net.ParseIP(downstreamGiaddr)) {
		t.Errorf("chained giaddr = %v, want %s (downstream giaddr preserved); "+
			"if this is 10.0.0.254 the relay overwrote it (#5071 regression)",
			relayed.GatewayIPAddr, downstreamGiaddr)
	}

	// Option 82 preserved byte-for-byte: the downstream circuit-id AND
	// remote-id sub-options survive untouched.
	got := relayed.Options.Get(option82)
	if !bytes.Equal(got, inbound82) {
		t.Errorf("chained Option 82 = %v, want %v (downstream option preserved); "+
			"a mismatch means the relay Del/overwrote it (#5071 regression)",
			got, inbound82)
	}

	// hops incremented (the one field an intermediate relay may touch).
	if relayed.HopCount != 2 {
		t.Errorf("chained HopCount = %d, want 2 (incremented from 1)",
			relayed.HopCount)
	}
}

// TestRunRelay_ChainedHopLimitDrop proves the RFC 1542 §4.1.1 loop-protection
// hop limit still applies to a chained request (nonzero giaddr). A chained
// request whose hops field has reached the limit is dropped and counted,
// exactly like the first-hop path — the preserve branch must not smuggle a
// looping request past the cap.
func TestRunRelay_ChainedHopLimitDrop(t *testing.T) {
	req, err := dhcpv4.New()
	if err != nil {
		t.Fatalf("dhcpv4.New: %v", err)
	}
	req.OpCode = dhcpv4.OpcodeBootRequest
	req.ClientHWAddr = net.HardwareAddr{0x02, 0, 0, 0, 0, 3}
	req.HopCount = defaultMaxHopCount // at the default limit (16)
	req.GatewayIPAddr = net.ParseIP("203.0.113.9")
	req.UpdateOption(dhcpv4.OptMessageType(dhcpv4.MessageTypeDiscover))
	req.UpdateOption(dhcpv4.OptGeneric(option82,
		downstreamOption82("down-ckt", "aabbcc")))

	client := newFakeConn()
	client.pending = [][]byte{req.ToBytes()}
	server := newFakeConn()
	factory, _ := recordingFactory(client, server)
	m := testManager(factory)
	m.Apply(context.Background(), singleInterfaceConfig())
	defer m.Stop()

	// Wait for the loop to consume the datagram (second ReadFrom = post-drop).
	deadline := time.Now().Add(1 * time.Second)
	for client.readCalls.Load() < 2 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}

	if got := server.writeCount(); got != 0 {
		t.Fatalf("chained request at hop limit was relayed (%d datagram(s)), "+
			"want drop", got)
	}
	var dropped uint64
	for _, s := range m.Stats() {
		dropped += s.RequestsDroppedMaxHops
	}
	if dropped == 0 {
		t.Error("chained request dropped but RequestsDroppedMaxHops stayed 0")
	}
}

// trustedSingleInterfaceConfig is singleInterfaceConfig with the group marked
// as a TRUSTED relay uplink (`overrides trust-option-82`, #5414). A nonzero
// inbound giaddr + Option 82 is then treated as an upstream relay's stamp and
// preserved (the RFC 1542 §4.1 intermediate-relay behavior), instead of being
// overwritten as client-forged.
func trustedSingleInterfaceConfig() *config.DHCPRelayConfig {
	return &config.DHCPRelayConfig{
		ServerGroups: map[string]*config.DHCPRelayServerGroup{
			"sg": {Name: "sg", Servers: []string{"192.0.2.1"}},
		},
		Groups: map[string]*config.DHCPRelayGroup{
			"g": {
				Name:              "g",
				Interfaces:        []string{"ge-0-0-0"},
				ActiveServerGroup: "sg",
				TrustOption82:     true,
			},
		},
	}
}

// TestRunRelay_UntrustedForgedGiaddrOverwritten is the #5414 RED-on-revert
// proof for the RFC 3046 §2.1 anti-spoofing fix. A host on the relay's CLIENT
// segment forges a nonzero giaddr (203.0.113.9) and a crafted Option 82 to
// impersonate a downstream relay. On the DEFAULT (untrusted, no
// trust-option-82) interface the relay MUST NOT trust that giaddr: it overwrites
// it with its own address (10.0.0.254) and re-stamps Option 82 with its own
// circuit-id, and it counts the event.
//
// Reverting the fix (making `chained` trust any nonzero giaddr regardless of
// trust-option-82) makes the relay PRESERVE the forged giaddr + Option 82, so
// every assertion below goes RED.
func TestRunRelay_UntrustedForgedGiaddrOverwritten(t *testing.T) {
	const forgedGiaddr = "203.0.113.9"
	forged82 := downstreamOption82("attacker-ckt", "deadbeefcafe")

	req, err := dhcpv4.New()
	if err != nil {
		t.Fatalf("dhcpv4.New: %v", err)
	}
	req.OpCode = dhcpv4.OpcodeBootRequest
	req.ClientHWAddr = net.HardwareAddr{0x02, 0, 0, 0, 0, 9}
	req.HopCount = 0
	req.GatewayIPAddr = net.ParseIP(forgedGiaddr) // client forges a relay giaddr
	req.UpdateOption(dhcpv4.OptMessageType(dhcpv4.MessageTypeDiscover))
	req.UpdateOption(dhcpv4.OptGeneric(option82, forged82)) // client forges Option 82

	// Default single-interface config = UNTRUSTED client-facing interface.
	relayed := runRelayForwardCfg(t, req, singleInterfaceConfig())

	// giaddr overwritten with THIS relay's own address, NOT the forged value.
	if !relayed.GatewayIPAddr.Equal(net.IPv4(10, 0, 0, 254)) {
		t.Errorf("untrusted giaddr = %v, want 10.0.0.254 (relay overwrites a "+
			"client-forged giaddr); if this is %s the relay trusted the forged "+
			"giaddr (#5414 regression / RFC 3046 §2.1 anti-spoofing bypass)",
			relayed.GatewayIPAddr, forgedGiaddr)
	}

	// Option 82 replaced with the relay's own circuit-id (sub-option 1 ==
	// interface name), NOT the forged remote-id/circuit-id.
	got := relayed.Options.Get(option82)
	if bytes.Equal(got, forged82) {
		t.Errorf("untrusted Option 82 preserved forged value %v — the relay must "+
			"strip+replace a client-forged Option 82 (#5414 regression)", got)
	}
	if len(got) < 2 || got[0] != suboption1CircuitID {
		t.Fatalf("untrusted Option 82 = %v, want relay's own sub-option 1 "+
			"circuit-id", got)
	}
	if circuitID := string(got[2:]); circuitID != "ge-0-0-0" {
		t.Errorf("untrusted circuit-id = %q, want %q (relay's interface name)",
			circuitID, "ge-0-0-0")
	}
	// The anti-spoofing reset is also counted for observability — asserted in
	// TestRunRelay_UntrustedForgedGiaddrResetCounted, which owns the manager.
}

// TestRunRelay_UntrustedForgedGiaddrResetCounted asserts the #5414 observability
// counter: a client-forged nonzero giaddr on an untrusted interface increments
// RequestsUntrustedGiaddrReset. It owns the manager so it can read Stats() after
// the relay processes the datagram.
func TestRunRelay_UntrustedForgedGiaddrResetCounted(t *testing.T) {
	req, err := dhcpv4.New()
	if err != nil {
		t.Fatalf("dhcpv4.New: %v", err)
	}
	req.OpCode = dhcpv4.OpcodeBootRequest
	req.ClientHWAddr = net.HardwareAddr{0x02, 0, 0, 0, 0, 10}
	req.HopCount = 0
	req.GatewayIPAddr = net.ParseIP("203.0.113.9")
	req.UpdateOption(dhcpv4.OptMessageType(dhcpv4.MessageTypeDiscover))
	req.UpdateOption(dhcpv4.OptGeneric(option82,
		downstreamOption82("attacker-ckt", "deadbeef")))

	client := newFakeConn()
	client.pending = [][]byte{req.ToBytes()}
	server := newFakeConn()
	factory, _ := recordingFactory(client, server)
	m := testManager(factory)
	m.Apply(context.Background(), singleInterfaceConfig())
	defer m.Stop()

	deadline := time.Now().Add(2 * time.Second)
	for server.writeCount() == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if server.writeCount() == 0 {
		t.Fatal("forged-giaddr request was not relayed within 2s")
	}

	var reset uint64
	for _, s := range m.Stats() {
		reset += s.RequestsUntrustedGiaddrReset
	}
	if reset == 0 {
		t.Error("client-forged giaddr overwritten but RequestsUntrustedGiaddrReset " +
			"stayed 0 (#5414 counter regression)")
	}
}

// TestRunRelay_TrustedL2Option82GiaddrZeroPreserved_19516 is the #19516
// RED-on-base regression proof for the RFC 3046 §2.1 / Junos
// `overrides trust-option-82` trusted-circuit case: a downstream L2
// DHCP-snooping bridge inserts Option 82 (circuit-id + remote-id) while
// leaving giaddr == 0.0.0.0. On a trusted interface this relay MUST:
//  1. stamp its own giaddr (10.0.0.254) on the request,
//  2. preserve the downstream Option 82 byte-for-byte (NOT overwrite it with
//     sub-option 1 = ifaceName), and
//  3. retain the server-echoed downstream Option 82 on the reply (RFC 3046
//     §2.2: strip only locally-authored Option 82) while clearing giaddr.
func TestRunRelay_TrustedL2Option82GiaddrZeroPreserved_19516(t *testing.T) {
	inbound82 := downstreamOption82("sw1-port-7", "001122334455")

	req, err := dhcpv4.New()
	if err != nil {
		t.Fatalf("dhcpv4.New: %v", err)
	}
	req.OpCode = dhcpv4.OpcodeBootRequest
	req.TransactionID = dhcpv4.TransactionID{0x19, 0x51, 0x60, 0x01}
	req.ClientHWAddr = net.HardwareAddr{0x02, 0x00, 0x00, 0x19, 0x51, 0x06}
	req.HopCount = 0
	req.GatewayIPAddr = net.IPv4zero
	req.SetBroadcast()
	req.UpdateOption(dhcpv4.OptMessageType(dhcpv4.MessageTypeDiscover))
	req.UpdateOption(dhcpv4.OptGeneric(option82, inbound82))

	client := newFakeConn()
	client.pending = [][]byte{req.ToBytes()}
	server := newFakeConn()
	server.srcAddr = &net.UDPAddr{IP: net.ParseIP("192.0.2.1"), Port: relayPort}
	factory, _ := recordingFactory(client, server)
	m := testManager(factory)
	m.Apply(context.Background(), trustedSingleInterfaceConfig())
	defer m.Stop()

	deadline := time.Now().Add(2 * time.Second)
	for server.writeCount() == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if server.writeCount() == 0 {
		t.Fatal("trusted L2 Option 82 request was not relayed to the server within 2s")
	}

	relayed, err := dhcpv4.FromBytes(server.firstWrite(t))
	if err != nil {
		t.Fatalf("relayed request does not parse: %v", err)
	}
	if !relayed.GatewayIPAddr.Equal(net.IPv4(10, 0, 0, 254)) {
		t.Errorf("request giaddr = %v, want 10.0.0.254 (relay stamps its own giaddr)",
			relayed.GatewayIPAddr)
	}
	if relayed.HopCount != 1 {
		t.Errorf("request HopCount = %d, want 1", relayed.HopCount)
	}
	if got := relayed.Options.Get(option82); !bytes.Equal(got, inbound82) {
		t.Errorf("request Option 82 = %x, want %x (downstream L2 Option 82 preserved)",
			got, inbound82)
	}

	// Simulate the DHCP server echoing Option 82 back in DHCPOFFER (RFC 3046 §3.0).
	reply, err := dhcpv4.New()
	if err != nil {
		t.Fatalf("dhcpv4.New reply: %v", err)
	}
	reply.OpCode = dhcpv4.OpcodeBootReply
	reply.TransactionID = req.TransactionID
	reply.ClientHWAddr = req.ClientHWAddr
	reply.GatewayIPAddr = net.IPv4(10, 0, 0, 254)
	reply.YourIPAddr = net.IPv4(10, 0, 0, 50)
	reply.SetBroadcast()
	reply.UpdateOption(dhcpv4.OptMessageType(dhcpv4.MessageTypeOffer))
	reply.UpdateOption(dhcpv4.OptGeneric(option82, inbound82))
	server.push(reply.ToBytes())

	deadline = time.Now().Add(2 * time.Second)
	for client.writeCount() == 0 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if client.writeCount() == 0 {
		t.Fatal("server DHCPOFFER was not delivered to client segment within 2s")
	}

	delivered, err := dhcpv4.FromBytes(client.firstWrite(t))
	if err != nil {
		t.Fatalf("delivered reply does not parse: %v", err)
	}
	if !delivered.GatewayIPAddr.Equal(net.IPv4zero) {
		t.Errorf("reply giaddr = %v, want 0.0.0.0 (cleared by L3 relay)",
			delivered.GatewayIPAddr)
	}
	if got := delivered.Options.Get(option82); !bytes.Equal(got, inbound82) {
		t.Errorf("reply Option 82 = %x, want %x (downstream L2 Option 82 retained per RFC 3046 §2.2)",
			got, inbound82)
	}
}

// relayOwnOption82 returns the exact Option 82 bytes addOption82 produces for
// ifaceName (sub-option 1 circuit-id only).
func relayOwnOption82(ifaceName string) []byte {
	b := make([]byte, 0, 2+len(ifaceName))
	b = append(b, suboption1CircuitID, byte(len(ifaceName)))
	b = append(b, []byte(ifaceName)...)
	return b
}

// TestRunRelay_Option82TrustMatrix_19516 exercises all 8 combinations of
// (trustOption82 × giaddr zero/non-zero × incoming Option 82 absent/present)
// across both request forwarding and server reply round-trip.
func TestRunRelay_Option82TrustMatrix_19516(t *testing.T) {
	const (
		relayGIAddr = "10.0.0.254"
		downGIAddr  = "203.0.113.9"
	)
	// Include sub-option 1 (circuit-id), sub-option 2 (remote-id), and
	// sub-option 5 (RFC 3527 link-selection) to verify opaque byte-for-byte
	// preservation of arbitrary Option 82 sub-options.
	downOpt82 := append(
		downstreamOption82("sw-edge-01:ge-0/0/12", "aa:bb:cc:dd:ee:ff"),
		5, 4, 198, 51, 100, 0,
	)
	ownOpt82 := relayOwnOption82("ge-0-0-0")

	cases := []struct {
		name           string
		trustOption82  bool
		inGiaddr       net.IP
		inOpt82        []byte
		wantReqGiaddr  string
		wantReqOpt82   []byte // nil means Option 82 must be absent
		wantResetCount uint64
		replyEchoOpt82 []byte // Option 82 placed on server reply
		wantReplyOpt82 []byte // nil means Option 82 must be stripped
	}{
		{
			name:           "untrusted_giaddr0_noOpt82",
			trustOption82:  false,
			inGiaddr:       net.IPv4zero,
			inOpt82:        nil,
			wantReqGiaddr:  relayGIAddr,
			wantReqOpt82:   ownOpt82,
			wantResetCount: 0,
			replyEchoOpt82: ownOpt82,
			wantReplyOpt82: nil,
		},
		{
			name:           "untrusted_giaddr0_spoofedOpt82_replaced",
			trustOption82:  false,
			inGiaddr:       net.IPv4zero,
			inOpt82:        downOpt82,
			wantReqGiaddr:  relayGIAddr,
			wantReqOpt82:   ownOpt82,
			wantResetCount: 0,
			replyEchoOpt82: ownOpt82,
			wantReplyOpt82: nil,
		},
		{
			name:           "untrusted_forgedGiaddr_noOpt82_reset",
			trustOption82:  false,
			inGiaddr:       net.ParseIP(downGIAddr),
			inOpt82:        nil,
			wantReqGiaddr:  relayGIAddr,
			wantReqOpt82:   ownOpt82,
			wantResetCount: 1,
			replyEchoOpt82: ownOpt82,
			wantReplyOpt82: nil,
		},
		{
			name:           "untrusted_forgedGiaddr_spoofedOpt82_reset",
			trustOption82:  false,
			inGiaddr:       net.ParseIP(downGIAddr),
			inOpt82:        downOpt82,
			wantReqGiaddr:  relayGIAddr,
			wantReqOpt82:   ownOpt82,
			wantResetCount: 1,
			replyEchoOpt82: ownOpt82,
			wantReplyOpt82: nil,
		},
		{
			name:           "trusted_giaddr0_noOpt82_localAuthored",
			trustOption82:  true,
			inGiaddr:       net.IPv4zero,
			inOpt82:        nil,
			wantReqGiaddr:  relayGIAddr,
			wantReqOpt82:   ownOpt82,
			wantResetCount: 0,
			replyEchoOpt82: ownOpt82,
			wantReplyOpt82: nil,
		},
		{
			name:           "trusted_giaddr0_downstreamL2Opt82_preserved",
			trustOption82:  true,
			inGiaddr:       net.IPv4zero,
			inOpt82:        downOpt82,
			wantReqGiaddr:  relayGIAddr,
			wantReqOpt82:   downOpt82,
			wantResetCount: 0,
			replyEchoOpt82: downOpt82,
			wantReplyOpt82: downOpt82,
		},
		{
			name:           "trusted_nonzeroGiaddr_noOpt82_chained",
			trustOption82:  true,
			inGiaddr:       net.ParseIP(downGIAddr),
			inOpt82:        nil,
			wantReqGiaddr:  downGIAddr,
			wantReqOpt82:   nil,
			wantResetCount: 0,
			replyEchoOpt82: downOpt82,
			wantReplyOpt82: downOpt82,
		},
		{
			name:           "trusted_nonzeroGiaddr_withOpt82_chained",
			trustOption82:  true,
			inGiaddr:       net.ParseIP(downGIAddr),
			inOpt82:        downOpt82,
			wantReqGiaddr:  downGIAddr,
			wantReqOpt82:   downOpt82,
			wantResetCount: 0,
			replyEchoOpt82: downOpt82,
			wantReplyOpt82: downOpt82,
		},
	}

	for idx, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := singleInterfaceConfig()
			cfg.Groups["g"].TrustOption82 = tc.trustOption82

			req, err := dhcpv4.New()
			if err != nil {
				t.Fatalf("dhcpv4.New: %v", err)
			}
			req.OpCode = dhcpv4.OpcodeBootRequest
			req.TransactionID = dhcpv4.TransactionID{0x19, 0x51, 0x61, byte(idx + 1)}
			req.ClientHWAddr = net.HardwareAddr{0x02, 0x00, 0x19, 0x51, 0x00, byte(idx + 1)}
			req.HopCount = 0
			req.GatewayIPAddr = tc.inGiaddr
			req.SetBroadcast()
			req.UpdateOption(dhcpv4.OptMessageType(dhcpv4.MessageTypeDiscover))
			if tc.inOpt82 != nil {
				req.UpdateOption(dhcpv4.OptGeneric(option82, tc.inOpt82))
			}

			client := newFakeConn()
			client.pending = [][]byte{req.ToBytes()}
			server := newFakeConn()
			server.srcAddr = &net.UDPAddr{IP: net.ParseIP("192.0.2.1"), Port: relayPort}
			factory, _ := recordingFactory(client, server)
			m := testManager(factory)
			m.Apply(context.Background(), cfg)
			defer m.Stop()

			deadline := time.Now().Add(2 * time.Second)
			for server.writeCount() == 0 && time.Now().Before(deadline) {
				time.Sleep(time.Millisecond)
			}
			if server.writeCount() == 0 {
				t.Fatal("request not relayed within 2s")
			}

			relayed, err := dhcpv4.FromBytes(server.firstWrite(t))
			if err != nil {
				t.Fatalf("parse relayed request: %v", err)
			}
			if !relayed.GatewayIPAddr.Equal(net.ParseIP(tc.wantReqGiaddr)) {
				t.Errorf("request giaddr = %v, want %s", relayed.GatewayIPAddr, tc.wantReqGiaddr)
			}
			if relayed.HopCount != 1 {
				t.Errorf("request HopCount = %d, want 1", relayed.HopCount)
			}
			gotReqOpt := relayed.Options.Get(option82)
			if tc.wantReqOpt82 == nil {
				if gotReqOpt != nil {
					t.Errorf("request Option 82 = %x, want nil", gotReqOpt)
				}
			} else if !bytes.Equal(gotReqOpt, tc.wantReqOpt82) {
				t.Errorf("request Option 82 = %x, want %x", gotReqOpt, tc.wantReqOpt82)
			}

			var resets uint64
			for _, st := range m.Stats() {
				resets += st.RequestsUntrustedGiaddrReset
			}
			if resets != tc.wantResetCount {
				t.Errorf("RequestsUntrustedGiaddrReset = %d, want %d", resets, tc.wantResetCount)
			}

			// Push a matching server DHCPOFFER echoing Option 82.
			reply, err := dhcpv4.New()
			if err != nil {
				t.Fatalf("dhcpv4.New reply: %v", err)
			}
			reply.OpCode = dhcpv4.OpcodeBootReply
			reply.TransactionID = req.TransactionID
			reply.ClientHWAddr = req.ClientHWAddr
			reply.GatewayIPAddr = net.ParseIP(relayGIAddr)
			reply.YourIPAddr = net.IPv4(10, 0, 0, byte(50+idx))
			reply.SetBroadcast()
			reply.UpdateOption(dhcpv4.OptMessageType(dhcpv4.MessageTypeOffer))
			if tc.replyEchoOpt82 != nil {
				reply.UpdateOption(dhcpv4.OptGeneric(option82, tc.replyEchoOpt82))
			}
			server.push(reply.ToBytes())

			deadline = time.Now().Add(2 * time.Second)
			for client.writeCount() == 0 && time.Now().Before(deadline) {
				time.Sleep(time.Millisecond)
			}
			if client.writeCount() == 0 {
				t.Fatal("server reply not delivered within 2s")
			}

			delivered, err := dhcpv4.FromBytes(client.firstWrite(t))
			if err != nil {
				t.Fatalf("parse delivered reply: %v", err)
			}
			if !delivered.GatewayIPAddr.Equal(net.IPv4zero) {
				t.Errorf("reply giaddr = %v, want 0.0.0.0", delivered.GatewayIPAddr)
			}
			gotReplyOpt := delivered.Options.Get(option82)
			if tc.wantReplyOpt82 == nil {
				if gotReplyOpt != nil {
					t.Errorf("reply Option 82 = %x, want nil (stripped)", gotReplyOpt)
				}
			} else if !bytes.Equal(gotReplyOpt, tc.wantReplyOpt82) {
				t.Errorf("reply Option 82 = %x, want %x (preserved)", gotReplyOpt, tc.wantReplyOpt82)
			}
		})
	}
}

// TestRunRelay_TrustedMixedClientsOption82Authorship_19516 proves that on a
// single trust-option-82 interface, Option 82 authorship is tracked per
// pending transaction: Client A (arriving with downstream L2 Option 82)
// retains Option 82 on its reply while Client B (arriving without Option 82)
// has the relay's locally-authored Option 82 stripped on its reply.
func TestRunRelay_TrustedMixedClientsOption82Authorship_19516(t *testing.T) {
	downOpt82 := downstreamOption82("sw2-port-3", "112233445566")
	ownOpt82 := relayOwnOption82("ge-0-0-0")

	mkDiscover := func(xid dhcpv4.TransactionID, mac net.HardwareAddr, opt82 []byte) *dhcpv4.DHCPv4 {
		p, err := dhcpv4.New()
		if err != nil {
			t.Fatalf("dhcpv4.New: %v", err)
		}
		p.OpCode = dhcpv4.OpcodeBootRequest
		p.TransactionID = xid
		p.ClientHWAddr = mac
		p.GatewayIPAddr = net.IPv4zero
		p.SetBroadcast()
		p.UpdateOption(dhcpv4.OptMessageType(dhcpv4.MessageTypeDiscover))
		if opt82 != nil {
			p.UpdateOption(dhcpv4.OptGeneric(option82, opt82))
		}
		return p
	}

	xidA := dhcpv4.TransactionID{0xaa, 0x00, 0x00, 0x01}
	macA := net.HardwareAddr{0x02, 0xaa, 0x00, 0x00, 0x00, 0x01}
	xidB := dhcpv4.TransactionID{0xbb, 0x00, 0x00, 0x02}
	macB := net.HardwareAddr{0x02, 0xbb, 0x00, 0x00, 0x00, 0x02}

	reqA := mkDiscover(xidA, macA, downOpt82)
	reqB := mkDiscover(xidB, macB, nil)

	client := newFakeConn()
	client.pending = [][]byte{reqA.ToBytes(), reqB.ToBytes()}
	server := newFakeConn()
	server.srcAddr = &net.UDPAddr{IP: net.ParseIP("192.0.2.1"), Port: relayPort}
	factory, _ := recordingFactory(client, server)
	m := testManager(factory)
	m.Apply(context.Background(), trustedSingleInterfaceConfig())
	defer m.Stop()

	deadline := time.Now().Add(2 * time.Second)
	for server.writeCount() < 2 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if server.writeCount() < 2 {
		t.Fatalf("server writes = %d, want 2", server.writeCount())
	}

	server.mu.Lock()
	rawReq0 := append([]byte(nil), server.writes[0].data...)
	rawReq1 := append([]byte(nil), server.writes[1].data...)
	server.mu.Unlock()

	for _, raw := range [][]byte{rawReq0, rawReq1} {
		p, err := dhcpv4.FromBytes(raw)
		if err != nil {
			t.Fatalf("parse relayed req: %v", err)
		}
		switch p.TransactionID {
		case xidA:
			if !bytes.Equal(p.Options.Get(option82), downOpt82) {
				t.Errorf("Client A req Option 82 = %x, want %x", p.Options.Get(option82), downOpt82)
			}
		case xidB:
			if !bytes.Equal(p.Options.Get(option82), ownOpt82) {
				t.Errorf("Client B req Option 82 = %x, want %x", p.Options.Get(option82), ownOpt82)
			}
		default:
			t.Fatalf("unexpected xid %v", p.TransactionID)
		}
	}

	mkOffer := func(xid dhcpv4.TransactionID, mac net.HardwareAddr, yiaddr net.IP, opt82 []byte) []byte {
		p, err := dhcpv4.New()
		if err != nil {
			t.Fatalf("dhcpv4.New offer: %v", err)
		}
		p.OpCode = dhcpv4.OpcodeBootReply
		p.TransactionID = xid
		p.ClientHWAddr = mac
		p.GatewayIPAddr = net.IPv4(10, 0, 0, 254)
		p.YourIPAddr = yiaddr
		p.SetBroadcast()
		p.UpdateOption(dhcpv4.OptMessageType(dhcpv4.MessageTypeOffer))
		p.UpdateOption(dhcpv4.OptGeneric(option82, opt82))
		return p.ToBytes()
	}

	server.push(mkOffer(xidA, macA, net.IPv4(10, 0, 0, 51), downOpt82))
	server.push(mkOffer(xidB, macB, net.IPv4(10, 0, 0, 52), ownOpt82))

	deadline = time.Now().Add(2 * time.Second)
	for client.writeCount() < 2 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if client.writeCount() < 2 {
		t.Fatalf("client writes = %d, want 2", client.writeCount())
	}

	client.mu.Lock()
	rawRep0 := append([]byte(nil), client.writes[0].data...)
	rawRep1 := append([]byte(nil), client.writes[1].data...)
	client.mu.Unlock()

	for _, raw := range [][]byte{rawRep0, rawRep1} {
		p, err := dhcpv4.FromBytes(raw)
		if err != nil {
			t.Fatalf("parse delivered reply: %v", err)
		}
		switch p.TransactionID {
		case xidA:
			if !bytes.Equal(p.Options.Get(option82), downOpt82) {
				t.Errorf("Client A reply Option 82 = %x, want %x preserved", p.Options.Get(option82), downOpt82)
			}
		case xidB:
			if got := p.Options.Get(option82); got != nil {
				t.Errorf("Client B reply Option 82 = %x, want nil stripped", got)
			}
		default:
			t.Fatalf("unexpected reply xid %v", p.TransactionID)
		}
	}
}

// TestRunRelay_TrustedL2Option82EdgeCases_19516 covers DORA full round-trip,
// raw-L2 unicast delivery, DHCPINFORM ciaddr unicast, DHCPNAK retention,
// empty (0-byte) Option 82 replacement, hop-limit enforcement, and
// RelayAgentOption + TrustOption82 config interaction.
func TestRunRelay_TrustedL2Option82EdgeCases_19516(t *testing.T) {
	downOpt82 := downstreamOption82("sw3-port-9", "a1b2c3d4e5f6")
	ownOpt82 := relayOwnOption82("ge-0-0-0")

	t.Run("raw_l2_unicast_and_dora_and_nak_retain_option82", func(t *testing.T) {
		cfg := trustedSingleInterfaceConfig()
		cfg.Groups["g"].RelayAgentOption = true // verify RelayAgentOption + TrustOption82 interaction

		xid := dhcpv4.TransactionID{0x19, 0x51, 0x62, 0x01}
		mac := net.HardwareAddr{0x02, 0x00, 0x00, 0x19, 0x51, 0x62}

		mkReq := func(mt dhcpv4.MessageType) []byte {
			p, err := dhcpv4.New()
			if err != nil {
				t.Fatalf("dhcpv4.New: %v", err)
			}
			p.OpCode = dhcpv4.OpcodeBootRequest
			p.HWType = iana.HWTypeEthernet
			p.TransactionID = xid
			p.ClientHWAddr = mac
			p.GatewayIPAddr = net.IPv4zero
			// Broadcast flag CLEAR -> server reply with yiaddr routes through raw-L2 unicast.
			p.UpdateOption(dhcpv4.OptMessageType(mt))
			p.UpdateOption(dhcpv4.OptGeneric(option82, downOpt82))
			return p.ToBytes()
		}

		client := newFakeConn()
		server := newFakeConn()
		server.srcAddr = &net.UDPAddr{IP: net.ParseIP("192.0.2.1"), Port: relayPort}
		l2 := &fakeL2{}
		factory, _ := recordingFactory(client, server)
		m := testManager(factory)
		m.newL2 = func(string) (l2Replier, error) { return l2, nil }
		m.Apply(context.Background(), cfg)
		defer m.Stop()

		// 1. DISCOVER -> OFFER (raw-L2 unicast)
		client.push(mkReq(dhcpv4.MessageTypeDiscover))
		deadline := time.Now().Add(2 * time.Second)
		for server.writeCount() < 1 && time.Now().Before(deadline) {
			time.Sleep(time.Millisecond)
		}
		if server.writeCount() < 1 {
			t.Fatal("DISCOVER not relayed")
		}
		discOut, err := dhcpv4.FromBytes(server.firstWrite(t))
		if err != nil {
			t.Fatalf("parse DISCOVER: %v", err)
		}
		if !bytes.Equal(discOut.Options.Get(option82), downOpt82) {
			t.Fatalf("DISCOVER Option 82 = %x, want %x", discOut.Options.Get(option82), downOpt82)
		}

		offer, _ := dhcpv4.New()
		offer.OpCode = dhcpv4.OpcodeBootReply
		offer.HWType = iana.HWTypeEthernet
		offer.TransactionID = xid
		offer.ClientHWAddr = mac
		offer.GatewayIPAddr = net.IPv4(10, 0, 0, 254)
		offer.YourIPAddr = net.IPv4(10, 0, 0, 77)
		offer.UpdateOption(dhcpv4.OptMessageType(dhcpv4.MessageTypeOffer))
		offer.UpdateOption(dhcpv4.OptGeneric(option82, downOpt82))
		server.push(offer.ToBytes())

		deadline = time.Now().Add(2 * time.Second)
		for l2.callCount() < 1 && time.Now().Before(deadline) {
			time.Sleep(time.Millisecond)
		}
		if l2.callCount() < 1 {
			t.Fatal("OFFER not delivered via raw-L2 unicast")
		}
		l2.mu.Lock()
		offerL2Bytes := append([]byte(nil), l2.calls[0].payload...)
		l2.mu.Unlock()
		offerOut, err := dhcpv4.FromBytes(offerL2Bytes)
		if err != nil {
			t.Fatalf("parse L2 OFFER: %v", err)
		}
		if !bytes.Equal(offerOut.Options.Get(option82), downOpt82) {
			t.Errorf("L2 OFFER Option 82 = %x, want %x retained", offerOut.Options.Get(option82), downOpt82)
		}

		// 2. REQUEST -> ACK (raw-L2 unicast) + NAK (broadcast)
		client.push(mkReq(dhcpv4.MessageTypeRequest))
		deadline = time.Now().Add(2 * time.Second)
		for server.writeCount() < 2 && time.Now().Before(deadline) {
			time.Sleep(time.Millisecond)
		}
		if server.writeCount() < 2 {
			t.Fatal("REQUEST not relayed")
		}
		server.mu.Lock()
		reqOutBytes := append([]byte(nil), server.writes[1].data...)
		server.mu.Unlock()
		reqOut, err := dhcpv4.FromBytes(reqOutBytes)
		if err != nil {
			t.Fatalf("parse REQUEST: %v", err)
		}
		if !bytes.Equal(reqOut.Options.Get(option82), downOpt82) {
			t.Fatalf("REQUEST Option 82 = %x, want %x", reqOut.Options.Get(option82), downOpt82)
		}

		ack, _ := dhcpv4.New()
		ack.OpCode = dhcpv4.OpcodeBootReply
		ack.HWType = iana.HWTypeEthernet
		ack.TransactionID = xid
		ack.ClientHWAddr = mac
		ack.GatewayIPAddr = net.IPv4(10, 0, 0, 254)
		ack.YourIPAddr = net.IPv4(10, 0, 0, 77)
		ack.UpdateOption(dhcpv4.OptMessageType(dhcpv4.MessageTypeAck))
		ack.UpdateOption(dhcpv4.OptGeneric(option82, downOpt82))
		server.push(ack.ToBytes())

		deadline = time.Now().Add(2 * time.Second)
		for l2.callCount() < 2 && time.Now().Before(deadline) {
			time.Sleep(time.Millisecond)
		}
		if l2.callCount() < 2 {
			t.Fatal("ACK not delivered via raw-L2 unicast")
		}
		l2.mu.Lock()
		ackL2Bytes := append([]byte(nil), l2.calls[1].payload...)
		l2.mu.Unlock()
		ackOut, err := dhcpv4.FromBytes(ackL2Bytes)
		if err != nil {
			t.Fatalf("parse L2 ACK: %v", err)
		}
		if !bytes.Equal(ackOut.Options.Get(option82), downOpt82) {
			t.Errorf("L2 ACK Option 82 = %x, want %x retained", ackOut.Options.Get(option82), downOpt82)
		}

		nak, _ := dhcpv4.New()
		nak.OpCode = dhcpv4.OpcodeBootReply
		nak.HWType = iana.HWTypeEthernet
		nak.TransactionID = xid
		nak.ClientHWAddr = mac
		nak.GatewayIPAddr = net.IPv4(10, 0, 0, 254)
		nak.UpdateOption(dhcpv4.OptMessageType(dhcpv4.MessageTypeNak))
		nak.UpdateOption(dhcpv4.OptGeneric(option82, downOpt82))
		server.push(nak.ToBytes())

		deadline = time.Now().Add(2 * time.Second)
		for client.writeCount() < 1 && time.Now().Before(deadline) {
			time.Sleep(time.Millisecond)
		}
		if client.writeCount() < 1 {
			t.Fatal("NAK not broadcast to client segment")
		}
		nakOut, err := dhcpv4.FromBytes(client.firstWrite(t))
		if err != nil {
			t.Fatalf("parse NAK: %v", err)
		}
		if !bytes.Equal(nakOut.Options.Get(option82), downOpt82) {
			t.Errorf("NAK Option 82 = %x, want %x retained", nakOut.Options.Get(option82), downOpt82)
		}
	})

	t.Run("inform_ciaddr_unicast_retains_option82", func(t *testing.T) {
		xid := dhcpv4.TransactionID{0x19, 0x51, 0x62, 0x02}
		mac := net.HardwareAddr{0x02, 0x00, 0x00, 0x19, 0x51, 0x63}
		ciaddr := net.IPv4(10, 0, 0, 88)

		req, _ := dhcpv4.New()
		req.OpCode = dhcpv4.OpcodeBootRequest
		req.TransactionID = xid
		req.ClientHWAddr = mac
		req.ClientIPAddr = ciaddr
		req.GatewayIPAddr = net.IPv4zero
		req.UpdateOption(dhcpv4.OptMessageType(dhcpv4.MessageTypeInform))
		req.UpdateOption(dhcpv4.OptGeneric(option82, downOpt82))

		client := newFakeConn()
		client.pending = [][]byte{req.ToBytes()}
		server := newFakeConn()
		server.srcAddr = &net.UDPAddr{IP: net.ParseIP("192.0.2.1"), Port: relayPort}
		factory, _ := recordingFactory(client, server)
		m := testManager(factory)
		m.Apply(context.Background(), trustedSingleInterfaceConfig())
		defer m.Stop()

		deadline := time.Now().Add(2 * time.Second)
		for server.writeCount() < 1 && time.Now().Before(deadline) {
			time.Sleep(time.Millisecond)
		}
		if server.writeCount() < 1 {
			t.Fatal("INFORM not relayed")
		}

		ack, _ := dhcpv4.New()
		ack.OpCode = dhcpv4.OpcodeBootReply
		ack.TransactionID = xid
		ack.ClientHWAddr = mac
		ack.ClientIPAddr = ciaddr
		ack.YourIPAddr = net.IPv4zero
		ack.GatewayIPAddr = net.IPv4(10, 0, 0, 254)
		ack.UpdateOption(dhcpv4.OptMessageType(dhcpv4.MessageTypeAck))
		ack.UpdateOption(dhcpv4.OptGeneric(option82, downOpt82))
		server.push(ack.ToBytes())

		deadline = time.Now().Add(2 * time.Second)
		for client.writeCount() < 1 && time.Now().Before(deadline) {
			time.Sleep(time.Millisecond)
		}
		if client.writeCount() < 1 {
			t.Fatal("INFORM ACK not unicast to ciaddr")
		}
		client.mu.Lock()
		dst := client.writes[0].addr.(*net.UDPAddr)
		raw := append([]byte(nil), client.writes[0].data...)
		client.mu.Unlock()
		if !dst.IP.Equal(ciaddr) || dst.Port != clientPort {
			t.Errorf("INFORM ACK dst = %v, want %v:%d", dst, ciaddr, clientPort)
		}
		ackOut, err := dhcpv4.FromBytes(raw)
		if err != nil {
			t.Fatalf("parse INFORM ACK: %v", err)
		}
		if !bytes.Equal(ackOut.Options.Get(option82), downOpt82) {
			t.Errorf("INFORM ACK Option 82 = %x, want %x retained", ackOut.Options.Get(option82), downOpt82)
		}
	})

	t.Run("empty_option82_on_trusted_giaddr0_replaced_and_stripped", func(t *testing.T) {
		xid := dhcpv4.TransactionID{0x19, 0x51, 0x62, 0x03}
		mac := net.HardwareAddr{0x02, 0x00, 0x00, 0x19, 0x51, 0x64}

		req, _ := dhcpv4.New()
		req.OpCode = dhcpv4.OpcodeBootRequest
		req.TransactionID = xid
		req.ClientHWAddr = mac
		req.GatewayIPAddr = net.IPv4zero
		req.SetBroadcast()
		req.UpdateOption(dhcpv4.OptMessageType(dhcpv4.MessageTypeDiscover))
		req.UpdateOption(dhcpv4.OptGeneric(option82, []byte{})) // 0-length malformed Option 82

		client := newFakeConn()
		client.pending = [][]byte{req.ToBytes()}
		server := newFakeConn()
		server.srcAddr = &net.UDPAddr{IP: net.ParseIP("192.0.2.1"), Port: relayPort}
		factory, _ := recordingFactory(client, server)
		m := testManager(factory)
		m.Apply(context.Background(), trustedSingleInterfaceConfig())
		defer m.Stop()

		deadline := time.Now().Add(2 * time.Second)
		for server.writeCount() < 1 && time.Now().Before(deadline) {
			time.Sleep(time.Millisecond)
		}
		if server.writeCount() < 1 {
			t.Fatal("empty-Option-82 request not relayed")
		}
		relayed, err := dhcpv4.FromBytes(server.firstWrite(t))
		if err != nil {
			t.Fatalf("parse relayed: %v", err)
		}
		if !bytes.Equal(relayed.Options.Get(option82), ownOpt82) {
			t.Errorf("empty Option 82 request got %x, want relay own %x", relayed.Options.Get(option82), ownOpt82)
		}

		offer, _ := dhcpv4.New()
		offer.OpCode = dhcpv4.OpcodeBootReply
		offer.TransactionID = xid
		offer.ClientHWAddr = mac
		offer.GatewayIPAddr = net.IPv4(10, 0, 0, 254)
		offer.YourIPAddr = net.IPv4(10, 0, 0, 89)
		offer.SetBroadcast()
		offer.UpdateOption(dhcpv4.OptMessageType(dhcpv4.MessageTypeOffer))
		offer.UpdateOption(dhcpv4.OptGeneric(option82, ownOpt82))
		server.push(offer.ToBytes())

		deadline = time.Now().Add(2 * time.Second)
		for client.writeCount() < 1 && time.Now().Before(deadline) {
			time.Sleep(time.Millisecond)
		}
		if client.writeCount() < 1 {
			t.Fatal("reply not delivered")
		}
		delivered, err := dhcpv4.FromBytes(client.firstWrite(t))
		if err != nil {
			t.Fatalf("parse reply: %v", err)
		}
		if got := delivered.Options.Get(option82); got != nil {
			t.Errorf("reply Option 82 = %x, want nil (locally authored stripped)", got)
		}
	})

	t.Run("trusted_giaddr0_opt82_still_enforces_hop_limit", func(t *testing.T) {
		req, _ := dhcpv4.New()
		req.OpCode = dhcpv4.OpcodeBootRequest
		req.ClientHWAddr = net.HardwareAddr{0x02, 0x00, 0x00, 0x19, 0x51, 0x65}
		req.HopCount = defaultMaxHopCount
		req.GatewayIPAddr = net.IPv4zero
		req.UpdateOption(dhcpv4.OptMessageType(dhcpv4.MessageTypeDiscover))
		req.UpdateOption(dhcpv4.OptGeneric(option82, downOpt82))

		client := newFakeConn()
		client.pending = [][]byte{req.ToBytes()}
		server := newFakeConn()
		factory, _ := recordingFactory(client, server)
		m := testManager(factory)
		m.Apply(context.Background(), trustedSingleInterfaceConfig())
		defer m.Stop()

		deadline := time.Now().Add(1 * time.Second)
		for client.readCalls.Load() < 2 && time.Now().Before(deadline) {
			time.Sleep(time.Millisecond)
		}
		if got := server.writeCount(); got != 0 {
			t.Fatalf("hop-limit trusted L2 request relayed (%d writes), want 0", got)
		}
		var dropped uint64
		for _, st := range m.Stats() {
			dropped += st.RequestsDroppedMaxHops
		}
		if dropped == 0 {
			t.Error("RequestsDroppedMaxHops stayed 0 for hop-limit trusted L2 request")
		}
	})
}

// TestPending4EntryOption82AuthorshipAndMigration_19516 pins per-transaction
// Option 82 authorship storage, re-insert overwrite semantics, expiry,
// snapshot/adopt migration across config reloads, and the single-cache-line
// (<=64 byte) pendingSlot size invariant.
func TestPending4EntryOption82AuthorshipAndMigration_19516(t *testing.T) {
	if sz := unsafe.Sizeof(pendingSlot{}); sz > 64 {
		t.Errorf("sizeof(pendingSlot) = %d bytes, want <= 64 (single cache line)", sz)
	}

	now := time.Unix(1700000000, 0)
	tbl := newPendingTable(16, pendingTTL, func() time.Time { return now })

	reqA := newRequest(t, dhcpv4.MessageTypeInform, net.HardwareAddr{0x02, 0, 0, 0, 0, 0xa1}, net.IPv4(10, 0, 0, 61))
	reqB := newRequest(t, dhcpv4.MessageTypeDiscover, net.HardwareAddr{0x02, 0, 0, 0, 0, 0xb2}, nil)

	// Insert A with preserveOption82=true + ciaddr; B with default insertPending (false).
	insertPendingWithOption82(tbl, reqA, true)
	insertPending(tbl, reqB)

	eA, okA := lookupPending(tbl, pendingKeyFor(reqA))
	if !okA || !eA.preserveOption82 || !eA.ciaddrIP().Equal(net.IPv4(10, 0, 0, 61)) {
		t.Fatalf("lookup A = (%+v, %v), want preserveOption82=true ciaddr=10.0.0.61", eA, okA)
	}
	eB, okB := lookupPending(tbl, pendingKeyFor(reqB))
	if !okB || eB.preserveOption82 || eB.ciaddrIP() != nil {
		t.Fatalf("lookup B = (%+v, %v), want preserveOption82=false ciaddr=nil", eB, okB)
	}

	// Snapshot/adopt migrates both preserveOption82 and ciaddr.
	dst := newPendingTable(16, pendingTTL, func() time.Time { return now })
	dst.adopt(tbl.snapshot())

	mA, mokA := lookupPending(dst, pendingKeyFor(reqA))
	if !mokA || !mA.preserveOption82 || !mA.ciaddrIP().Equal(net.IPv4(10, 0, 0, 61)) {
		t.Fatalf("adopted A = (%+v, %v), want preserveOption82=true ciaddr=10.0.0.61", mA, mokA)
	}
	mB, mokB := lookupPending(dst, pendingKeyFor(reqB))
	if !mokB || mB.preserveOption82 || mB.ciaddrIP() != nil {
		t.Fatalf("adopted B = (%+v, %v), want preserveOption82=false ciaddr=nil", mB, mokB)
	}

	// Re-inserting A with preserveOption82=false updates the live entry cleanly.
	insertPendingWithOption82(dst, reqA, false)
	uA, uokA := lookupPending(dst, pendingKeyFor(reqA))
	if !uokA || uA.preserveOption82 {
		t.Fatalf("re-inserted A = (%+v, %v), want preserveOption82=false", uA, uokA)
	}

	// Expiry clears both entries.
	now = now.Add(pendingTTL + time.Second)
	if _, ok := lookupPending(dst, pendingKeyFor(reqA)); ok {
		t.Error("expired A still matched")
	}
}
