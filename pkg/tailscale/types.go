package tailscale

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"strings"
	"time"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/termsafe"
	"golang.org/x/crypto/blake2s"
	"golang.org/x/crypto/curve25519"
)

var (
	// TailnetV4 is Tailscale's CGNAT IPv4 range (RFC 6598).
	TailnetV4 = netip.MustParsePrefix("100.64.0.0/10")
	// TailnetV6 is Tailscale's ULA IPv6 range.
	TailnetV6 = netip.MustParsePrefix("fd7a:115c:a1e0::/48")

	// errURLPattern matches embedded HTTP(S) URLs inside error strings so
	// credentials in login-server error paths are redacted before display.
	errURLPattern = regexp.MustCompile(`https?://[^\s"'<>]+`)
)

// Key is a 32-byte X25519 / WireGuard / DISCO key.
type Key [32]byte

// IsZero reports whether the key is all zeros.
func (k Key) IsZero() bool {
	return k == (Key{})
}

// Zero overwrites the key bytes in-place.
func (k *Key) Zero() {
	if k != nil {
		clear(k[:])
	}
}

// ClampPrivateKey applies RFC 7748 X25519 scalar clamping to a private key.
func ClampPrivateKey(priv Key) Key {
	priv[0] &= 248
	priv[31] &= 127
	priv[31] |= 64
	return priv
}

// Hex returns the lowercase 64-character hex representation.
func (k Key) Hex() string {
	return hex.EncodeToString(k[:])
}

// Short returns a compact prefix for CLI display.
func (k Key) Short() string {
	h := k.Hex()
	if len(h) > 12 {
		return h[:12] + "..."
	}
	return h
}

// ParseKeyHex parses a 64-character hex string into a Key.
func ParseKeyHex(s string) (Key, error) {
	var k Key
	b, err := hex.DecodeString(strings.TrimSpace(s))
	if err != nil {
		return k, err
	}
	if len(b) != 32 {
		return k, fmt.Errorf("tailscale: key hex length %d, want 32 bytes", len(b))
	}
	copy(k[:], b)
	clear(b)
	return k, nil
}

// GenerateKeypair generates a clamped X25519 private/public keypair.
func GenerateKeypair() (priv Key, pub Key, err error) {
	if _, err = rand.Read(priv[:]); err != nil {
		return priv, pub, err
	}
	priv = ClampPrivateKey(priv)
	out, err := curve25519.X25519(priv[:], curve25519.Basepoint)
	if err != nil {
		priv.Zero()
		return Key{}, Key{}, err
	}
	copy(pub[:], out)
	clear(out)
	return priv, pub, nil
}

// PublicFromPrivate derives the X25519 public key from a private key,
// rejecting all-zero keys and clamping the scalar per RFC 7748.
func PublicFromPrivate(priv Key) (Key, error) {
	if priv.IsZero() {
		return Key{}, errors.New("tailscale: zero X25519 private key")
	}
	clamped := ClampPrivateKey(priv)
	defer clamped.Zero()
	var pub Key
	out, err := curve25519.X25519(clamped[:], curve25519.Basepoint)
	if err != nil {
		return Key{}, err
	}
	copy(pub[:], out)
	clear(out)
	if pub.IsZero() {
		return Key{}, errors.New("tailscale: derived zero X25519 public key")
	}
	return pub, nil
}

// DeriveSharedSecret computes a validated X25519 ECDH shared secret, rejecting
// all-zero keys and self-DH (`localPub == peerPub`).
func DeriveSharedSecret(localPriv, peerPub Key) (Key, error) {
	var out Key
	if localPriv.IsZero() || peerPub.IsZero() {
		return out, errors.New("tailscale: zero X25519 key in ECDH")
	}
	localPub, err := PublicFromPrivate(localPriv)
	if err != nil {
		return out, err
	}
	if localPub == peerPub {
		return out, errors.New("tailscale: peer public key matches local public key")
	}
	clamped := ClampPrivateKey(localPriv)
	defer clamped.Zero()
	shared, err := curve25519.X25519(clamped[:], peerPub[:])
	if err != nil {
		return out, err
	}
	defer clear(shared)
	copy(out[:], shared)
	if out.IsZero() {
		return Key{}, errors.New("tailscale: low-order X25519 shared secret")
	}
	return out, nil
}

// DerivePairSessionKeysWithSalt derives directional symmetric WireGuard
// transport keys using X25519 ECDH + BLAKE2s-256 KDF bound to an ephemeral
// 32-byte per-session salt (preventing static-static nonce reuse across
// restarts, failovers, and rekeys) and caller-chosen non-zero localIndex.
func DerivePairSessionKeysWithSalt(localPriv, localPub, peerPub Key, salt [32]byte, localIndex uint32) (sendKey, recvKey Key, localIdx, peerIdx uint32, initiator bool, err error) {
	if localPriv.IsZero() || localPub.IsZero() || peerPub.IsZero() {
		return sendKey, recvKey, 0, 0, false, errors.New("tailscale: zero X25519 key")
	}
	if localPub == peerPub {
		return sendKey, recvKey, 0, 0, false, errors.New("tailscale: peer key equals local key")
	}
	shared, err := DeriveSharedSecret(localPriv, peerPub)
	if err != nil {
		return sendKey, recvKey, 0, 0, false, err
	}
	defer shared.Zero()

	// Canonical ordering by public key so both sides agree on direction.
	cmp := strings.Compare(localPub.Hex(), peerPub.Hex())
	initiator = cmp < 0

	var lo, hi Key
	if initiator {
		lo, hi = localPub, peerPub
	} else {
		lo, hi = peerPub, localPub
	}

	kLowToHigh := kdfKey(shared[:], salt[:], lo, hi, "xpf-ts-lo-to-hi-v2")
	kHighToLow := kdfKey(shared[:], salt[:], lo, hi, "xpf-ts-hi-to-lo-v2")
	idxLow := kdfIndex(shared[:], salt[:], lo, "xpf-ts-idx-lo-v2")
	idxHigh := kdfIndex(shared[:], salt[:], hi, "xpf-ts-idx-hi-v2")

	if initiator {
		localIdx, peerIdx = idxLow, idxHigh
		if localIndex != 0 {
			localIdx = localIndex
		}
		return kLowToHigh, kHighToLow, localIdx, peerIdx, true, nil
	}
	localIdx, peerIdx = idxHigh, idxLow
	if localIndex != 0 {
		localIdx = localIndex
	}
	return kHighToLow, kLowToHigh, localIdx, peerIdx, false, nil
}

// DerivePairSessionKeys derives directional symmetric WireGuard transport keys
// with a zero salt (primarily for deterministic peer-pair benchmarks/tests).
// Production sessions MUST use DerivePairSessionKeysWithSalt with a fresh
// crypto/rand salt and unique localIndex per session epoch.
func DerivePairSessionKeys(localPriv, localPub, peerPub Key) (sendKey, recvKey Key, localIdx, peerIdx uint32, initiator bool, err error) {
	var zeroSalt [32]byte
	return DerivePairSessionKeysWithSalt(localPriv, localPub, peerPub, zeroSalt, 0)
}

func kdfKey(shared, salt []byte, lo, hi Key, label string) Key {
	h, _ := blake2s.New256(shared)
	_, _ = h.Write([]byte(label))
	_, _ = h.Write(salt)
	_, _ = h.Write(lo[:])
	_, _ = h.Write(hi[:])
	var out Key
	copy(out[:], h.Sum(nil))
	return out
}

func kdfIndex(shared, salt []byte, pub Key, label string) uint32 {
	h, _ := blake2s.New256(shared)
	_, _ = h.Write([]byte(label))
	_, _ = h.Write(salt)
	_, _ = h.Write(pub[:])
	sum := h.Sum(nil)
	idx := uint32(sum[0]) | uint32(sum[1])<<8 | uint32(sum[2])<<16 | uint32(sum[3])<<24
	if idx == 0 {
		idx = 1
	}
	return idx
}

// DERPRegion describes one DERP relay region in a tailnet map.
type DERPRegion struct {
	RegionID   uint16 `json:"region_id"`
	RegionCode string `json:"region_code"`
	RegionName string `json:"region_name"`
	HostName   string `json:"host_name,omitempty"`
	IPv4       string `json:"ipv4,omitempty"`
	IPv6       string `json:"ipv6,omitempty"`
	DERPPort   uint16 `json:"derp_port,omitempty"`
	STUNPort   uint16 `json:"stun_port,omitempty"`
	Avoid      bool   `json:"avoid,omitempty"`
}

// PeerInfo describes a tailnet peer learned from coordination.
type PeerInfo struct {
	NodeID           uint64           `json:"node_id"`
	Hostname         string           `json:"hostname"`
	PublicKeyHex     string           `json:"public_key_hex"`
	DiscoKeyHex      string           `json:"disco_key_hex,omitempty"`
	TailnetIPs       []netip.Addr     `json:"tailnet_ips,omitempty"`
	Endpoints        []netip.AddrPort `json:"endpoints,omitempty"`
	ActiveEndpoint   netip.AddrPort   `json:"active_endpoint,omitempty"`
	DERPRegion       uint16           `json:"derp_region,omitempty"`
	AllowedIPs       []netip.Prefix   `json:"allowed_ips,omitempty"`
	AdvertisedRoutes []netip.Prefix   `json:"advertised_routes,omitempty"`
	Online           bool             `json:"online"`
	Ephemeral        bool             `json:"ephemeral,omitempty"`
	LastSeen         time.Time        `json:"last_seen,omitempty"`
}

// PortRange matches a destination port range [First, Last] in a Tailnet ACL.
type PortRange struct {
	First uint16 `json:"first"`
	Last  uint16 `json:"last"`
}

// NetPortRange matches one destination IP/CIDR/range and port range in a Tailnet ACL.
type NetPortRange struct {
	IP    string    `json:"ip"`
	Ports PortRange `json:"ports"`
}

// FilterRule is one destination-side Tailnet ACL PacketFilter rule (#19966).
type FilterRule struct {
	SrcIPs   []string       `json:"src_ips,omitempty"`
	DstPorts []NetPortRange `json:"dst_ports,omitempty"`
	IPProto  []uint8        `json:"ip_proto,omitempty"`
}

// MapResponse is returned by a Tailscale/Headscale coordination server.
type MapResponse struct {
	Self            PeerInfo     `json:"self"`
	Peers           []PeerInfo   `json:"peers"`
	DERPRegions     []DERPRegion `json:"derp_regions,omitempty"`
	HasPacketFilter bool         `json:"has_packet_filter,omitempty"`
	PacketFilter    []FilterRule `json:"packet_filter,omitempty"`
	MapVersion      uint64       `json:"map_version"`
}

// PeerStatus is the operator-visible status of one Tailscale peer.
type PeerStatus struct {
	Hostname          string   `json:"hostname"`
	PublicKeyHex      string   `json:"public_key_hex"`
	TailnetIPs        []string `json:"tailnet_ips,omitempty"`
	Endpoint          string   `json:"endpoint,omitempty"`
	DERPRegion        uint16   `json:"derp_region,omitempty"`
	Direct            bool     `json:"direct"`
	ConnectivityState string   `json:"connectivity_state,omitempty"`
	Online            bool     `json:"online"`
	HasSession        bool     `json:"has_session"`
	AllowedIPs        []string `json:"allowed_ips,omitempty"`
	RxPackets         uint64   `json:"rx_packets"`
	TxPackets         uint64   `json:"tx_packets"`
}

// Status is the complete control-plane + AF_XDP fast-path status snapshot
// rendered by `show services tailscale status` / `show tailscale status` and
// exported via Prometheus `xpf_tailscale_*` metrics.
type Status struct {
	Enabled                bool         `json:"enabled"`
	State                  string       `json:"state"`
	Interface              string       `json:"interface"`
	Hostname               string       `json:"hostname"`
	LoginServer            string       `json:"login_server,omitempty"`
	ControlProtocol        string       `json:"control_protocol,omitempty"`
	PublicKeyHex           string       `json:"public_key_hex,omitempty"`
	TailnetIPs             []string     `json:"tailnet_ips,omitempty"`
	ListenPort             uint16       `json:"listen_port"`
	Zone                   string       `json:"zone,omitempty"`
	RoutingInstance        string       `json:"routing_instance,omitempty"`
	HARGID                 int          `json:"ha_rg_id"`
	HAActive               bool         `json:"ha_active"`
	TakeoverReady          bool         `json:"takeover_ready,omitempty"`
	TakeoverReadinessError string       `json:"takeover_readiness_error,omitempty"`
	NoTransportChecksum    bool         `json:"no_transport_checksum"`
	AdvertiseExitNode      bool         `json:"advertise_exit_node"`
	AcceptRoutes           bool         `json:"accept_routes"`
	AdvertisedRoutes       []string     `json:"advertised_routes,omitempty"`
	AcceptedRoutes         []string     `json:"accepted_routes,omitempty"`
	PacketFilterEnforced   bool         `json:"packet_filter_enforced,omitempty"`
	PacketFilterRules      int          `json:"packet_filter_rules,omitempty"`
	DataplaneClaimed       bool         `json:"dataplane_claimed"`
	DERPReady              bool         `json:"derp_ready"`
	DERPBulkShed           bool         `json:"derp_bulk_shed"`
	DirectPeers            int          `json:"direct_peers"`
	DERPPeers              int          `json:"derp_peers"`
	UnconfirmedPeers       int          `json:"unconfirmed_peers"`
	OfflinePeers           int          `json:"offline_peers"`
	FastPathRxPackets      uint64       `json:"fastpath_rx_packets"`
	FastPathRxBytes        uint64       `json:"fastpath_rx_bytes"`
	FastPathTxPackets      uint64       `json:"fastpath_tx_packets"`
	FastPathTxBytes        uint64       `json:"fastpath_tx_bytes"`
	FastPathDrops          uint64       `json:"fastpath_drops"`
	DiscoAdmitted          uint64       `json:"disco_admitted"`
	DiscoEvictions         uint64       `json:"disco_evictions"`
	StunPunted             uint64       `json:"stun_punted"`
	HandshakePunted        uint64       `json:"handshake_punted"`
	DERPShed               uint64       `json:"derp_shed"`
	PuntQueueDepth         uint32       `json:"punt_queue_depth"`
	PuntQueueDrops         uint64       `json:"punt_queue_drops"`
	HAStandbyDrops         uint64       `json:"ha_standby_drops"`
	Peers                  []PeerStatus `json:"peers,omitempty"`
	LastError              string       `json:"last_error,omitempty"`
}

// StatusFromConfig builds a consistent redacted configured-only fallback Status
// shared across daemon, CLI, gRPC, and REST surfaces when the live controller
// has not yet started or no callback is wired.
func StatusFromConfig(tc *config.TailscaleConfig, haActive bool) Status {
	if tc == nil {
		return Status{Enabled: false, State: "unconfigured"}
	}
	return Status{
		Enabled:             true,
		State:               "configured",
		Interface:           tc.Interface,
		Hostname:            tc.Hostname,
		LoginServer:         config.RedactURL(tc.LoginServer),
		ListenPort:          uint16(tc.ListenPort),
		Zone:                tc.Zone,
		RoutingInstance:     tc.RoutingInstance,
		HARGID:              tc.RedundancyGroup,
		HAActive:            haActive,
		NoTransportChecksum: tc.NoTransportChecksum,
		AdvertiseExitNode:   tc.AdvertiseExitNode,
		AcceptRoutes:        tc.AcceptRoutes,
		AdvertisedRoutes:    append([]string(nil), tc.AdvertiseRoutes...),
	}
}

// SanitizeError redacts any embedded URL credentials and strips terminal
// control sequences from error text before persisting or displaying it.
func SanitizeError(msg string) string {
	if msg == "" {
		return ""
	}
	redacted := errURLPattern.ReplaceAllStringFunc(msg, func(u string) string {
		return config.RedactURL(u)
	})
	return termsafe.SanitizeForDisplay(redacted)
}

// RenderStatus formats a Status into human-readable CLI/gRPC/REST output,
// redacting URL credentials and sanitizing all operator/peer-controlled strings.
func RenderStatus(st Status) string {
	var b strings.Builder
	if !st.Enabled {
		b.WriteString("Tailscale: not configured\n")
		return b.String()
	}
	fmt.Fprintf(&b, "Tailscale status (%s):\n", termsafe.SanitizeForDisplay(st.Interface))
	fmt.Fprintf(&b, "  State:              %s\n", termsafe.SanitizeForDisplay(st.State))
	if st.Hostname != "" {
		fmt.Fprintf(&b, "  Hostname:           %s\n", termsafe.SanitizeForDisplay(st.Hostname))
	}
	if st.LoginServer != "" {
		fmt.Fprintf(&b, "  Login server:       %s\n", termsafe.SanitizeForDisplay(config.RedactURL(st.LoginServer)))
	} else {
		b.WriteString("  Login server:       https://controlplane.tailscale.com (default)\n")
	}
	if st.ControlProtocol != "" {
		fmt.Fprintf(&b, "  Control protocol:   %s\n", termsafe.SanitizeForDisplay(st.ControlProtocol))
	}
	if st.PublicKeyHex != "" {
		k, err := ParseKeyHex(st.PublicKeyHex)
		if err == nil {
			fmt.Fprintf(&b, "  Node key:           %s\n", k.Short())
		}
	}
	if len(st.TailnetIPs) > 0 {
		fmt.Fprintf(&b, "  Tailnet IPs:        %s\n", termsafe.SanitizeForDisplay(strings.Join(st.TailnetIPs, ", ")))
	}
	fmt.Fprintf(&b, "  AF_XDP UDP claim:   port %d (claimed=%v, no-transport-checksum=%v)\n",
		st.ListenPort, st.DataplaneClaimed, st.NoTransportChecksum)
	if st.Zone != "" || st.RoutingInstance != "" {
		fmt.Fprintf(&b, "  Zone / RI:          zone=%s routing-instance=%s\n",
			emptyDash(termsafe.SanitizeForDisplay(st.Zone)),
			emptyDash(termsafe.SanitizeForDisplay(st.RoutingInstance)))
	}
	fmt.Fprintf(&b, "  HA gating:          rg=%d active=%v standby-drops=%d\n",
		st.HARGID, st.HAActive, st.HAStandbyDrops)
	if !st.HAActive && st.State == "standby" {
		if st.TakeoverReady {
			b.WriteString("  Takeover readiness: ready\n")
		} else {
			fmt.Fprintf(&b, "  Takeover readiness: not-ready (%s)\n", SanitizeError(st.TakeoverReadinessError))
		}
	}
	if st.PacketFilterEnforced {
		fmt.Fprintf(&b, "  Tailnet ACLs:       enforced (%d rules)\n", st.PacketFilterRules)
	}
	fmt.Fprintf(&b, "  Routes:             exit-node=%v accept-routes=%v advertised=%d accepted=%d\n",
		st.AdvertiseExitNode, st.AcceptRoutes, len(st.AdvertisedRoutes), len(st.AcceptedRoutes))
	if len(st.AdvertisedRoutes) > 0 {
		fmt.Fprintf(&b, "    Advertised:       %s\n", termsafe.SanitizeForDisplay(strings.Join(st.AdvertisedRoutes, ", ")))
	}
	if len(st.AcceptedRoutes) > 0 {
		fmt.Fprintf(&b, "    Accepted:         %s\n", termsafe.SanitizeForDisplay(strings.Join(st.AcceptedRoutes, ", ")))
	}
	fmt.Fprintf(&b, "  WG fast path:       rx=%d pkts (%d B) tx=%d pkts (%d B) drops=%d\n",
		st.FastPathRxPackets, st.FastPathRxBytes, st.FastPathTxPackets, st.FastPathTxBytes, st.FastPathDrops)
	fmt.Fprintf(&b, "  Control/DISCO/DERP: disco-admitted=%d disco-evictions=%d stun=%d handshakes=%d derp-shed=%d (bulk-shed=%v) punt-depth=%d punt-drops=%d\n",
		st.DiscoAdmitted, st.DiscoEvictions, st.StunPunted, st.HandshakePunted,
		st.DERPShed, st.DERPBulkShed, st.PuntQueueDepth, st.PuntQueueDrops)
	fmt.Fprintf(&b, "  Peers:              %d total (direct=%d derp=%d unconfirmed=%d offline=%d)\n",
		len(st.Peers), st.DirectPeers, st.DERPPeers, st.UnconfirmedPeers, st.OfflinePeers)
	for _, p := range st.Peers {
		mode := p.ConnectivityState
		if mode == "" {
			mode = "offline"
			if p.Online {
				if p.Direct {
					mode = "direct"
				} else {
					mode = "unconfirmed"
				}
			}
		}
		if mode == "derp" && p.DERPRegion > 0 {
			mode = fmt.Sprintf("derp:%d", p.DERPRegion)
		}
		fmt.Fprintf(&b, "    - %-16s ips=%-18s mode=%-8s ep=%-21s session=%v rx=%d tx=%d\n",
			emptyDash(termsafe.SanitizeForDisplay(p.Hostname)),
			emptyDash(termsafe.SanitizeForDisplay(strings.Join(p.TailnetIPs, ","))),
			mode,
			emptyDash(termsafe.SanitizeForDisplay(p.Endpoint)),
			p.HasSession,
			p.RxPackets,
			p.TxPackets,
		)
	}
	if st.LastError != "" {
		fmt.Fprintf(&b, "  Last error:         %s\n", SanitizeError(st.LastError))
	}
	return b.String()
}

func emptyDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}
