// Package wgkey is a small, stateless WireGuard X25519 key utility used
// by the operational `request security wireguard generate-private-key`
// command (#1434 Increment 1).
//
// It generates a fresh Curve25519/X25519 private key, clamps the scalar
// per the WireGuard/Curve25519 convention (priv[0]&=248, priv[31]&=127,
// priv[31]|=64) so the printed private key is byte-identical to what
// `wg genkey` emits, and derives the matching public key the way
// `wg pubkey` does. Keys are rendered in WireGuard-canonical base64
// (44-char base64 of 32 bytes) — the form an operator pastes into a
// peer's `[Peer] PublicKey =` / `[Interface] PrivateKey =`.
//
// This is intentionally pure-Go and daemon-independent: `request`
// commands print, they do not mutate config, and a key generator must
// work even with no dataplane loaded. It uses the standard library
// crypto/ecdh X25519 primitive (no extra dependency); clamping is
// idempotent under X25519 scalar multiplication, so the derived public
// key is the same whether the scalar is clamped or not — we clamp the
// PRIVATE key only so the printed scalar matches `wg genkey`.
package wgkey

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"fmt"
)

// KeyLen is the byte length of an X25519 key (private scalar or public
// point).
const (
	KeyLen = 32
	// HexKeyLen is the string length of a 32-byte key rendered in hex.
	HexKeyLen = KeyLen * 2
	// Base64KeyLen is the string length of a 32-byte key rendered in
	// WireGuard-canonical RFC 4648 standard base64 with '=' padding.
	Base64KeyLen = 44
)

// KeyPair holds a freshly generated, WireGuard-canonical base64 key
// pair. PrivateKey is the clamped private scalar (as `wg genkey`
// prints); PublicKey is its derived public key (as `wg pubkey` prints).
type KeyPair struct {
	PrivateKey string
	PublicKey  string
}

// clamp applies the Curve25519 clamping convention in place. WireGuard
// stores and prints the clamped scalar; clamping is idempotent under
// X25519 scalar multiplication, so this does not change the derived
// public key — it only canonicalizes the printed private key.
func clamp(k []byte) {
	k[0] &= 248
	k[31] &= 127
	k[31] |= 64
}

// PublicKeyFromPrivate derives the WireGuard-canonical base64 public
// key for a 32-byte private scalar. The scalar is accepted clamped or
// unclamped (clamping is applied internally by X25519); callers that
// hold the snapshot's hex private key should decode it to 32 bytes
// first. Returns an error if priv is not 32 bytes.
func PublicKeyFromPrivate(priv []byte) (string, error) {
	if len(priv) != KeyLen {
		return "", fmt.Errorf("wgkey: private key must be %d bytes, got %d", KeyLen, len(priv))
	}
	pk, err := ecdh.X25519().NewPrivateKey(priv)
	if err != nil {
		return "", fmt.Errorf("wgkey: derive public key: %w", err)
	}
	return base64.StdEncoding.EncodeToString(pk.PublicKey().Bytes()), nil
}

// HexToBase64 converts a 64-char lowercase hex WireGuard key (the form
// carried on xpf's snapshot/status wire, e.g. local_pubkey_hex) to the
// 44-char WireGuard-canonical base64 an operator pastes into a peer
// config. An empty input returns "" (no key surfaced yet); a malformed
// hex string or wrong length is a clean error rather than a panic.
func HexToBase64(hexKey string) (string, error) {
	if hexKey == "" {
		return "", nil
	}
	raw, err := decodeHexKey(hexKey)
	if err != nil {
		return "", err
	}
	defer clear(raw)
	return base64.StdEncoding.EncodeToString(raw), nil
}

// Base64ToHex converts a 44-char WireGuard-canonical RFC 4648 standard
// base64 key (with '=' padding and zero unused trailing bits, as emitted
// by `wg genkey`, `wg pubkey`, `Generate()`, and `HexToBase64()`) to
// 64-char lowercase hex for xpf's internal compiled config and dataplane
// wire format. Non-canonical, unpadded, URL-safe, wrong-length, or
// whitespace-tainted inputs are rejected without echoing key material.
func Base64ToHex(b64Key string) (string, error) {
	if len(b64Key) != Base64KeyLen {
		return "", fmt.Errorf("wgkey: base64 key must be %d chars, got %d", Base64KeyLen, len(b64Key))
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(b64Key)
	defer func() {
		clear(raw[:cap(raw)])
	}()
	if err != nil {
		return "", fmt.Errorf("wgkey: invalid canonical base64 key")
	}
	if len(raw) != KeyLen || base64.StdEncoding.EncodeToString(raw) != b64Key {
		return "", fmt.Errorf("wgkey: key is not canonical %d-char base64 of %d bytes", Base64KeyLen, KeyLen)
	}
	return hex.EncodeToString(raw), nil
}

// NormalizeToHex accepts either a 44-char WireGuard-canonical base64 key
// or a 64-char hex key (any ASCII hex case) and returns the canonical
// 64-char lowercase hex representation. Any other encoding, length, or
// non-canonical padding is rejected without echoing the input.
func NormalizeToHex(key string) (string, error) {
	switch len(key) {
	case Base64KeyLen:
		return Base64ToHex(key)
	case HexKeyLen:
		raw, err := decodeHexKey(key)
		if err != nil {
			return "", err
		}
		defer clear(raw)
		return hex.EncodeToString(raw), nil
	default:
		return "", fmt.Errorf("wgkey: key must be %d-char base64 or %d-char hex, got %d chars",
			Base64KeyLen, HexKeyLen, len(key))
	}
}

func decodeHexKey(hexKey string) ([]byte, error) {
	// Validate the hex STRING length before decoding so a malformed or
	// oversized payload is rejected up front instead of decoding an
	// arbitrarily large buffer first.
	if len(hexKey) != HexKeyLen {
		return nil, fmt.Errorf("wgkey: hex key must be %d hex chars, got %d", HexKeyLen, len(hexKey))
	}
	for i := 0; i < len(hexKey); i++ {
		c := hexKey[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return nil, fmt.Errorf("wgkey: hex key contains non-hex character")
		}
	}
	raw, err := hex.DecodeString(hexKey)
	if err != nil {
		clear(raw[:cap(raw)])
		return nil, fmt.Errorf("wgkey: decode hex key failed")
	}
	if len(raw) != KeyLen {
		clear(raw[:cap(raw)])
		return nil, fmt.Errorf("wgkey: hex key must decode to %d bytes, got %d", KeyLen, len(raw))
	}
	return raw, nil
}

// Generate produces a fresh, clamped WireGuard key pair. The private
// key is read from crypto/rand and clamped so the printed scalar is
// byte-identical to `wg genkey`; the public key is the X25519 scalar
// multiplication of the (clamped) private key against the curve base
// point — identical to `echo <privkey> | wg pubkey`.
func Generate() (KeyPair, error) {
	raw := make([]byte, KeyLen)
	if _, err := rand.Read(raw); err != nil {
		return KeyPair{}, fmt.Errorf("wgkey: read random: %w", err)
	}
	// Wipe the raw scalar once both derived forms exist (#7171). Scope
	// this honestly: it clears the RAW clamped scalar from this buffer, it
	// does NOT make the private key unrecoverable from process memory. The
	// returned PrivateKey is a base64 string, and Go strings are immutable
	// and GC-managed, so that copy cannot be wiped here or by the caller;
	// the runtime may also have copied raw while growing a stack. The value
	// is narrow and real -- one fewer long-lived copy of the scalar in its
	// rawest form -- and it is not a substitute for the caller keeping the
	// returned string out of logs and off disk.
	defer func() {
		for i := range raw {
			raw[i] = 0
		}
	}()
	clamp(raw)
	pub, err := PublicKeyFromPrivate(raw)
	if err != nil {
		return KeyPair{}, err
	}
	return KeyPair{
		PrivateKey: base64.StdEncoding.EncodeToString(raw),
		PublicKey:  pub,
	}, nil
}
