package format

import (
	"regexp"
	"strings"
	"testing"
	"time"

	userspace "github.com/psaab/xpf/pkg/dataplane/userspace"
)

func wgFmtFixture() userspace.ProcessStatus {
	return userspace.ProcessStatus{
		WgTunnels: []userspace.WgTunnelStatus{{
			Tunnel:           "wg0",
			TunnelEndpointID: 3,
			ListenPort:       51820,
			LocalPubkeyHex:   strings.Repeat("cd", 32),
			Peers: []userspace.WgPeerStatus{{
				PeerPubkeyHex:    strings.Repeat("ab", 32),
				PeerEndpoint:     "192.0.2.10:51820",
				SessionConfirmed: true,
			}},
			LastHandshakeUnixSecs:  1_770_000_000,
			HsCompletionsInitiator: 2,
			HsResponsesCreated:     1,
			HsInitiationsCreated:   4,
			HsSendErrors:           1,
			DecapPackets:           100,
			DecapBytes:             5000,
			EncapPackets:           90,
			EncapBytes:             4500,
			DecapKeepalives:        7,
			DecapDropsReplay:       2,
			EncapMtuDrops:          3,
			HsRxDropsMac1Mismatch:  5,
		}},
	}
}

func TestFormatWireguardStatusSummary(t *testing.T) {
	now := time.Unix(1_770_000_090, 0) // 90s after the handshake
	out := FormatWireguardStatus(wgFmtFixture(), false, now)
	for _, want := range []string{
		"Tunnel: wg0 (endpoint id 3)",
		"Listen port:        51820",
		"Peer public key:    " + strings.Repeat("ab", 32),
		"Peer endpoint:      192.0.2.10:51820",
		"Session:            session confirmed",
		"Latest handshake:   1m30s ago",
		"Handshakes:         2 initiator, 1 responder (initiations created 4, send errors 1)",
		"Transfer:           100 pkts / 5000 bytes received, 90 pkts / 4500 bytes sent (inner IP)",
		"Keepalives:         7 received",
		"Drops:              2 receive, 3 transmit, 5 handshake, 1 I/O errors",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("summary missing %q in:\n%s", want, out)
		}
	}
	if strings.Contains(out, "by reason") {
		t.Errorf("summary must not include the detail reason tables:\n%s", out)
	}
}

func TestFormatWireguardStatusDetailReasonTables(t *testing.T) {
	now := time.Unix(1_770_000_090, 0)
	out := FormatWireguardStatus(wgFmtFixture(), true, now)
	for _, want := range []string{
		"Receive drops by reason:",
		"replay                   2",
		"Transmit drops by reason:",
		"mtu-exceeded             3",
		"Handshake drops by reason:",
		"mac1-mismatch            5",
		"I/O errors:",
		"handshake-send           1",
		"Handshake activity: 4 initiations created, 0 build failures, 0 requests armed",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("detail missing %q in:\n%s", want, out)
		}
	}
}

func TestFormatWireguardStatusNeverAndEmpty(t *testing.T) {
	out := FormatWireguardStatus(userspace.ProcessStatus{}, false, time.Now())
	if !strings.Contains(out, "No WireGuard tunnels configured") {
		t.Errorf("empty status rendering = %q", out)
	}
	// A tunnel with one peer that has no endpoint / no session: renders
	// "never", "no session", and the responder-only placeholder.
	status := userspace.ProcessStatus{WgTunnels: []userspace.WgTunnelStatus{{
		Tunnel: "wg1",
		Peers:  []userspace.WgPeerStatus{{PeerPubkeyHex: strings.Repeat("ab", 32)}},
	}}}
	out = FormatWireguardStatus(status, false, time.Now())
	if !strings.Contains(out, "Latest handshake:   never") {
		t.Errorf("never-handshaked tunnel must render 'never':\n%s", out)
	}
	if !strings.Contains(out, "Session:            no session") {
		t.Errorf("no-session state missing:\n%s", out)
	}
	if !strings.Contains(out, "(responder-only; learned at runtime)") {
		t.Errorf("empty endpoint placeholder missing:\n%s", out)
	}
	// A tunnel with NO peers configured renders the explicit marker.
	noPeers := userspace.ProcessStatus{WgTunnels: []userspace.WgTunnelStatus{{Tunnel: "wg2"}}}
	out = FormatWireguardStatus(noPeers, false, time.Now())
	if !strings.Contains(out, "Peers:              (none configured)") {
		t.Errorf("no-peer tunnel must render the (none configured) marker:\n%s", out)
	}
}

// #1434 Increment 1: `show security wireguard public-key` renders the
// LOCAL public key per tunnel in WireGuard-canonical base64. The wire
// carries it as hex; the formatter must convert to base64 (the form a
// peer pastes). The expected base64 is the canonical encoding of the
// cd-ladder hex key — a tautology-proof fixed value.
func TestFormatWireguardPublicKeys(t *testing.T) {
	// base64.StdEncoding of bytes.fromhex("cd"*32).
	const wantB64 = "zc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc3Nzc0="
	out := FormatWireguardPublicKeys(wgFmtFixture())
	for _, want := range []string{
		"Tunnel: wg0 (endpoint id 3)",
		"Listen port:        51820",
		"Local public key:   " + wantB64,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("public-key view missing %q in:\n%s", want, out)
		}
	}
	// It must NOT render the hex form — base64 is the operator surface.
	if strings.Contains(out, strings.Repeat("cd", 32)) {
		t.Errorf("public-key view must render base64, not hex:\n%s", out)
	}
}

// No tunnels → the same placeholder as the status view.
func TestFormatWireguardPublicKeysEmpty(t *testing.T) {
	out := FormatWireguardPublicKeys(userspace.ProcessStatus{})
	if !strings.Contains(out, "No WireGuard tunnels configured") {
		t.Errorf("empty public-key rendering = %q", out)
	}
}

// A tunnel whose helper has not surfaced a local key (empty hex) renders
// "(unavailable)" rather than an empty line or a panic.
func TestFormatWireguardPublicKeysUnavailable(t *testing.T) {
	status := userspace.ProcessStatus{
		WgTunnels: []userspace.WgTunnelStatus{{Tunnel: "wg1", LocalPubkeyHex: ""}},
	}
	out := FormatWireguardPublicKeys(status)
	if !strings.Contains(out, "Local public key:   (unavailable)") {
		t.Errorf("missing-key tunnel must render (unavailable):\n%s", out)
	}
}

// A future timestamp (clock step between the helper's conversion and
// this render) clamps to "0 seconds ago", never negative.
func TestFormatHandshakeAgeClamps(t *testing.T) {
	if got := formatHandshakeAge(2_000_000_000, time.Unix(1_900_000_000, 0)); got != "0 seconds ago" {
		t.Errorf("future stamp = %q, want clamp to 0 seconds ago", got)
	}
	if got := formatHandshakeAge(0, time.Now()); got != "never" {
		t.Errorf("zero stamp = %q, want never", got)
	}
}

// #7936: the endpoint-resolver line, and the three things that make it a
// diagnosis rather than four numbers.
//
// `family_mismatch` is the outcome this whole change exists for: the name
// resolves, so DNS looks healthy, and the peer simply never initiates — which
// is indistinguishable from a dozen other causes unless something says what the
// condition actually is.
func TestWireguardDetailRendersEndpointResolution7936(t *testing.T) {
	status := userspace.ProcessStatus{WgTunnels: []userspace.WgTunnelStatus{{
		Tunnel:                 "wg0",
		EndpointResolveOk:      9,
		EndpointFamilyMismatch: 3,
		EndpointLastError:      "vpn.example.com: no AAAA for a v6 socket",
	}}}
	out := FormatWireguardStatus(status, true, time.Unix(1_770_000_000, 0))

	for _, want := range []string{
		"Endpoint resolution: 9 ok, 0 failed, 3 family-mismatch, 0 changed",
		"the name resolved, but to no address of",
		"vpn.example.com: no AAAA for a v6 socket",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("detail view is missing %q — the count alone does not tell an operator "+
				"WHICH name resolved to the wrong family, which is the diagnosis:\n%s", want, out)
		}
	}
}

// The complement, and the reason the block is conditional: a tunnel of IP
// literals starts no resolver at all, so four zeros under a heading would read
// as "resolution is failing" when there is nothing to resolve.
func TestWireguardDetailOmitsEndpointResolutionWhenNoResolver7936(t *testing.T) {
	status := userspace.ProcessStatus{WgTunnels: []userspace.WgTunnelStatus{{Tunnel: "wg0"}}}
	out := FormatWireguardStatus(status, true, time.Unix(1_770_000_000, 0))
	if strings.Contains(out, "Endpoint resolution") {
		t.Errorf("a literal-endpoint tunnel runs no resolver; printing zeros would read as "+
			"a failure:\n%s", out)
	}
	// And the non-detail view never carries it at all.
	brief := FormatWireguardStatus(userspace.ProcessStatus{WgTunnels: []userspace.WgTunnelStatus{{
		Tunnel: "wg0", EndpointFamilyMismatch: 3,
	}}}, false, time.Unix(1_770_000_000, 0))
	if strings.Contains(brief, "Endpoint resolution") {
		t.Errorf("the one-glance view must stay one-glance:\n%s", brief)
	}
}

// #9521: an unsteered listen port's kernel-path transport records are dropped
// by the helper instead of being written to the wgN TUN, and this is the
// operator's runtime view of that. The drops must be counted in the summary's
// receive total AND named in the detail table: a drop that lands in neither
// reads as a tunnel that simply receives nothing.
func TestFormatWireguardUnsteeredPortDrops9521(t *testing.T) {
	now := time.Unix(1_770_000_090, 0)
	st := wgFmtFixture()
	st.WgTunnels[0].RxUnsteeredTransportDrops = 6
	if out := FormatWireguardStatus(st, false, now); !strings.Contains(out, "Drops:              8 receive,") {
		t.Errorf("summary receive-drop total must include the 6 unsteered-port drops (2 replay + 6):\n%s", out)
	}
	if out := FormatWireguardStatus(st, true, now); !strings.Contains(out, "unsteered-port           6") {
		t.Errorf("detail reason table must name the unsteered-port drops:\n%s", out)
	}
}

// #9594: the steered port's degraded-window TRANSIT drops (records that reached
// its control thread through the kernel on an ingress the XDP shim adjudicates)
// are the operator's only runtime evidence that a failover window refused
// tunnel transit instead of forwarding it. Same rule as #9521: counted in the
// summary's receive total AND named in the detail table.
func TestFormatWireguardDegradedTransitDrops9594(t *testing.T) {
	now := time.Unix(1_770_000_090, 0)
	st := wgFmtFixture()
	st.WgTunnels[0].RxDegradedTransitDrops = 7
	if out := FormatWireguardStatus(st, false, now); !strings.Contains(out, "Drops:              9 receive,") {
		t.Errorf("summary receive-drop total must include the 7 degraded-transit drops (2 replay + 7):\n%s", out)
	}
	out := FormatWireguardStatus(st, true, now)
	if !regexp.MustCompile(`(?m)^\s*degraded-transit\s+7\s*$`).MatchString(out) {
		t.Errorf("detail reason table must name the degraded-transit drops:\n%s", out)
	}
}

// #9908: valid-MAC2 initiations refused by the per-source pre-Noise
// admission bucket must be visible in the operator status, not just JSON
// and Prometheus. A replay flood that drops 95 pre-Noise shows only the 4
// post-DH replayed-init drops in the summary while hiding the 95 admission
// drops — and a legitimate rekey rejected by the source limit is invisible
// in the detail table. Same rule as #9521/#9594: counted in the summary's
// handshake total AND named in the detail table.
func TestFormatWireguardUnderLoadAdmissionDrops9908(t *testing.T) {
	now := time.Unix(1_770_000_090, 0)
	st := wgFmtFixture()
	st.WgTunnels[0].HsRxDropsMac1Mismatch = 0
	st.WgTunnels[0].HsRxDropsReplayedInit = 4
	st.WgTunnels[0].HsRxUnderLoadAdmissionDrops = 95
	if out := FormatWireguardStatus(st, false, now); !strings.Contains(out, "2 receive, 3 transmit, 99 handshake, 1 I/O errors") {
		t.Errorf("summary handshake total must include the 95 admission drops (4 replayed-init + 95):\n%s", out)
	}
	out := FormatWireguardStatus(st, true, now)
	if !regexp.MustCompile(`(?m)^\s*under-load-admission\s+95\s*$`).MatchString(out) {
		t.Errorf("detail reason table must name the under-load admission drops:\n%s", out)
	}
}

// #20262: LastHandshakeUnixSecs is a tunnel-wide historical timestamp stamped
// by any peer and never reset on session expiry. An unconfirmed peer (whether
// never handshaken alongside a confirmed sibling peer, or after its former
// session expired) must render "no session", never "handshake completed,
// unconfirmed".
func TestFormatWireguardPeerSessionDoesNotInheritTunnelHandshake20262(t *testing.T) {
	now := time.Unix(1_770_000_090, 0)

	t.Run("mixed two-peer tunnel", func(t *testing.T) {
		st := userspace.ProcessStatus{WgTunnels: []userspace.WgTunnelStatus{{
			Tunnel:                "wg0",
			TunnelEndpointID:      3,
			ListenPort:            51820,
			LastHandshakeUnixSecs: 1_770_000_000,
			Peers: []userspace.WgPeerStatus{
				{
					PeerPubkeyHex:    strings.Repeat("aa", 32),
					PeerEndpoint:     "192.0.2.10:51820",
					SessionConfirmed: true,
				},
				{
					PeerPubkeyHex:    strings.Repeat("bb", 32),
					PeerEndpoint:     "192.0.2.20:51820",
					SessionConfirmed: false,
				},
			},
		}}}
		out := FormatWireguardStatus(st, false, now)
		if strings.Contains(out, "handshake completed, unconfirmed") {
			t.Fatalf("never-handshaken peer inherited tunnel handshake timestamp:\n%s", out)
		}
		peer2Idx := strings.Index(out, "Peer 2:")
		if peer2Idx < 0 {
			t.Fatalf("missing Peer 2 block:\n%s", out)
		}
		peer1Block := out[:peer2Idx]
		peer2Block := out[peer2Idx:]
		if !strings.Contains(peer1Block, "Session:            session confirmed") {
			t.Errorf("Peer 1 missing confirmed session:\n%s", peer1Block)
		}
		if !strings.Contains(peer2Block, "Session:            no session") {
			t.Errorf("Peer 2 must render 'no session':\n%s", peer2Block)
		}
		if !strings.Contains(out, "Latest handshake:   1m30s ago") {
			t.Errorf("tunnel-wide Latest handshake line missing:\n%s", out)
		}
	})

	t.Run("expired session retains tunnel timestamp", func(t *testing.T) {
		st := userspace.ProcessStatus{WgTunnels: []userspace.WgTunnelStatus{{
			Tunnel:                "wg0",
			TunnelEndpointID:      3,
			ListenPort:            51820,
			LastHandshakeUnixSecs: 1_770_000_000,
			SessionsExpired:       2,
			Peers: []userspace.WgPeerStatus{{
				PeerPubkeyHex:    strings.Repeat("aa", 32),
				PeerEndpoint:     "192.0.2.10:51820",
				SessionConfirmed: false,
			}},
		}}}
		out := FormatWireguardStatus(st, false, now)
		if strings.Contains(out, "handshake completed, unconfirmed") {
			t.Fatalf("expired session rendered false completed-handshake state:\n%s", out)
		}
		if !strings.Contains(out, "Session:            no session") {
			t.Errorf("expired peer must render 'no session':\n%s", out)
		}
		if !strings.Contains(out, "Latest handshake:   1m30s ago") {
			t.Errorf("tunnel-wide Latest handshake line missing:\n%s", out)
		}
	})
}

// #20263: CLI drop totals and detail tables must account for every drop
// counter Prometheus exports — including DecapDropsExpired, EncapDropsExpired,
// HsRxUnderLoadNoMac2, and HsCookieReplyBudgetDrops — with exact agreement
// between summary totals and detail row sums.
func TestFormatWireguardAllDropCountersMatchSummaryAndDetail20263(t *testing.T) {
	now := time.Unix(1_770_000_090, 0)
	tun := userspace.WgTunnelStatus{
		Tunnel:           "wg0",
		TunnelEndpointID: 3,
		ListenPort:       51820,
		// Receive drops (11 fields, sum = 1+2+3+4+5+6+7+8+9+10+11 = 66)
		DecapDropsMalformedHeader: 1,
		DecapDropsUnknownSession:  2,
		DecapDropsCounterCeiling:  3,
		DecapDropsCrypto:          4,
		DecapDropsReplay:          5,
		DecapDropsAllowedIPs:      6,
		DecapDropsMalformedInner:  7,
		DecapDropsBuffer:          8,
		RxUnsteeredTransportDrops: 9,
		RxDegradedTransitDrops:    10,
		DecapDropsExpired:         11,
		// Transmit drops (6 fields, sum = 12+13+14+15+16+17 = 87)
		EncapDropsNoSession:     12,
		EncapDropsUnconfirmed:   13,
		EncapDropsRekeyRequired: 14,
		EncapMtuDrops:           15,
		EncapDropsOther:         16,
		EncapDropsExpired:       17,
		// Handshake drops (12 fields, sum = 18..29 = 282)
		HsRxDropsMac1Mismatch:       18,
		HsRxDropsMalformed:          19,
		HsRxDropsCrypto:             20,
		HsRxDropsUnknownPeer:        21,
		HsRxDropsStaleResponse:      22,
		HsRxDropsIndexExhausted:     23,
		HsRxDropsReplayedInit:       24,
		HsRxUnderLoadNoMac2:         25,
		HsRxUnderLoadAdmissionDrops: 26,
		HsCookieReplyBudgetDrops:    27,
		HsRxCookieUnsupported:       28,
		RxUnknownType:               29,
		// I/O errors (4 fields, sum = 30+31+32+33 = 126)
		HsSendErrors:         30,
		TransportSendErrors:  31,
		TunWriteErrors:       32,
		TunRxDropsNoEndpoint: 33,
	}
	st := userspace.ProcessStatus{WgTunnels: []userspace.WgTunnelStatus{tun}}

	wantSummary := "Drops:              66 receive, 87 transmit, 282 handshake, 126 I/O errors"
	if out := FormatWireguardStatus(st, false, now); !strings.Contains(out, wantSummary) {
		t.Fatalf("summary drops mismatch:\nwant: %s\ngot:\n%s", wantSummary, out)
	}

	detail := FormatWireguardStatus(st, true, now)
	if !strings.Contains(detail, wantSummary) {
		t.Fatalf("detail drops summary mismatch:\nwant: %s\ngot:\n%s", wantSummary, detail)
	}

	rxIdx := strings.Index(detail, "Receive drops by reason:")
	txIdx := strings.Index(detail, "Transmit drops by reason:")
	hsIdx := strings.Index(detail, "Handshake drops by reason:")
	ioIdx := strings.Index(detail, "I/O errors:")
	if rxIdx < 0 || txIdx <= rxIdx || hsIdx <= txIdx || ioIdx <= hsIdx {
		t.Fatalf("detail section ordering broken:\n%s", detail)
	}
	rxSec := detail[rxIdx:txIdx]
	txSec := detail[txIdx:hsIdx]
	hsSec := detail[hsIdx:ioIdx]

	for _, check := range []struct {
		name    string
		section string
		pattern string
	}{
		{"decap expired", rxSec, `(?m)^\s*expired\s+11\s*$`},
		{"encap expired", txSec, `(?m)^\s*expired\s+17\s*$`},
		{"under-load-no-mac2", hsSec, `(?m)^\s*under-load-no-mac2\s+25\s*$`},
		{"cookie-reply-budget", hsSec, `(?m)^\s*cookie-reply-budget\s+27\s*$`},
	} {
		if !regexp.MustCompile(check.pattern).MatchString(check.section) {
			t.Errorf("%s row missing in detail section:\n%s", check.name, check.section)
		}
	}
}
