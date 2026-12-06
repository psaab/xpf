package cli

import (
	"encoding/base64"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/config"
	userspace "github.com/psaab/xpf/pkg/dataplane/userspace"
	"github.com/psaab/xpf/pkg/dataplane/userspace/format"
)

// TestHandleRequestSecurityWireguardGenerateKey verifies the local CLI
// routes `request security wireguard generate-private-key` to the
// pure-Go key generator and prints a valid base64 key pair. #1434
// Increment 1. The keygen correctness itself is pinned in pkg/wgkey;
// this guards the CLI dispatch wiring (a routing regression would fall
// through to "unknown request security target").
func TestHandleRequestSecurityWireguardGenerateKey(t *testing.T) {
	c := &CLI{}

	out := captureStdout(t, func() {
		if err := c.handleRequestSecurity([]string{"wireguard", "generate-private-key"}); err != nil {
			t.Fatalf("handleRequestSecurity wireguard generate-private-key: %v", err)
		}
	})

	priv := cliExtractKey(t, out, "Private key:")
	pub := cliExtractKey(t, out, "Public key:")
	for label, key := range map[string]string{"private": priv, "public": pub} {
		b, err := base64.StdEncoding.DecodeString(key)
		if err != nil || len(b) != 32 {
			t.Fatalf("%s key not 32-byte base64: %q (err=%v len=%d)", label, key, err, len(b))
		}
	}
	if priv == pub {
		t.Fatalf("private and public key identical: %q", priv)
	}
}

// TestRequestSecurityWireguardGenerateKeyRoundTripsIntoConfig pins #19563:
// the base64 private key printed by `request security wireguard
// generate-private-key` and the base64 public key printed by `show security
// wireguard public-key` must paste directly into config `private-key` and
// `peer` leaves and commit cleanly to the expected 64-char hex wire keys.
func TestRequestSecurityWireguardGenerateKeyRoundTripsIntoConfig(t *testing.T) {
	c := &CLI{}

	genOut := captureStdout(t, func() {
		if err := c.handleRequestSecurity([]string{"wireguard", "generate-private-key"}); err != nil {
			t.Fatalf("handleRequestSecurity wireguard generate-private-key: %v", err)
		}
	})
	privB64 := cliExtractKey(t, genOut, "Private key:")

	// Also generate a second keypair to represent the remote peer and format
	// its public key through `show security wireguard public-key`.
	peerOut := captureStdout(t, func() {
		if err := c.handleRequestSecurity([]string{"wireguard", "generate-private-key"}); err != nil {
			t.Fatalf("handleRequestSecurity peer generate-private-key: %v", err)
		}
	})
	peerPubB64 := cliExtractKey(t, peerOut, "Public key:")
	peerPubRaw, err := base64.StdEncoding.DecodeString(peerPubB64)
	if err != nil || len(peerPubRaw) != 32 {
		t.Fatalf("decode peer pubkey: err=%v len=%d", err, len(peerPubRaw))
	}
	showOut := format.FormatWireguardPublicKeys(userspace.ProcessStatus{
		WgTunnels: []userspace.WgTunnelStatus{{
			Tunnel:         "wg0",
			ListenPort:     51820,
			LocalPubkeyHex: hex.EncodeToString(peerPubRaw),
		}},
	})
	shownPeerB64 := cliExtractKey(t, showOut, "  Local public key:")

	quoteIfComment := func(s string) string {
		if strings.HasPrefix(s, "//") {
			return `"` + s + `"`
		}
		return s
	}

	tree := &config.ConfigTree{}
	for _, cmd := range []string{
		"set interfaces wg0 tunnel mode wireguard",
		"set interfaces wg0 tunnel wireguard listen-port 51820",
		"set interfaces wg0 tunnel wireguard private-key " + quoteIfComment(privB64),
		"set interfaces wg0 tunnel wireguard peer " + quoteIfComment(shownPeerB64) + " allowed-ips 10.78.0.0/24",
	} {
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
		t.Fatalf("CompileConfig rejected generated/shown base64 keys: %v", err)
	}
	privRaw, err := base64.StdEncoding.DecodeString(privB64)
	if err != nil {
		t.Fatalf("decode privB64: %v", err)
	}
	tc := cfg.Interfaces.Interfaces["wg0"].Tunnel
	if got, want := tc.WgLocalPrivkeyHex.Reveal(), hex.EncodeToString(privRaw); got != want {
		t.Fatalf("compiled WgLocalPrivkeyHex = %q, want %q", got, want)
	}
	if len(tc.WgPeers) != 1 || tc.WgPeers[0].PublicKeyHex != hex.EncodeToString(peerPubRaw) {
		t.Fatalf("compiled WgPeers = %+v, want pubkey %q", tc.WgPeers, hex.EncodeToString(peerPubRaw))
	}
}

func cliExtractKey(t *testing.T, out, label string) string {
	t.Helper()
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(line, label) {
			return strings.TrimSpace(strings.TrimPrefix(line, label))
		}
	}
	t.Fatalf("output missing %q line:\n%s", label, out)
	return ""
}
