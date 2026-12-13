package pcp

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"testing"
)

func TestWireRoundTripAnnounceMapPeer(t *testing.T) {
	nonce := Nonce{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12}
	clientV4 := netip.MustParseAddr("100.64.0.10")
	clientV6 := netip.MustParseAddr("2001:db8::10")
	extV4 := netip.MustParseAddr("203.0.113.5")
	remoteV4 := netip.MustParseAddr("198.51.100.20")

	t.Run("ANNOUNCE", func(t *testing.T) {
		req := &Request{
			Version:  Version,
			Opcode:   OpAnnounce,
			Lifetime: 0,
			ClientIP: clientV4,
		}
		wire := EncodeRequest(req)
		if len(wire) != HeaderLen {
			t.Fatalf("ANNOUNCE len = %d, want %d", len(wire), HeaderLen)
		}
		dec, err := DecodeRequest(wire)
		if err != nil {
			t.Fatalf("DecodeRequest: %v", err)
		}
		if dec.Version != Version || dec.Opcode != OpAnnounce || dec.ClientIP != clientV4 {
			t.Fatalf("decoded = %+v", dec)
		}
		respWire := Response{Result: ResultSuccess, Epoch: 42}.Encode(&dec)
		resp, respReq, err := DecodeResponse(respWire)
		if err != nil {
			t.Fatalf("DecodeResponse: %v", err)
		}
		if resp.Result != ResultSuccess || resp.Epoch != 42 || respReq.Opcode != OpAnnounce {
			t.Fatalf("resp=%+v req=%+v", resp, respReq)
		}
	})

	t.Run("MAP with options", func(t *testing.T) {
		flt := Filter{PrefixLen: 120, RemotePort: 443, RemoteIP: remoteV4}
		req := &Request{
			Version:       Version,
			Opcode:        OpMap,
			Lifetime:      3600,
			ClientIP:      clientV4,
			Nonce:         nonce,
			Protocol:      6,
			InternalPort:  8080,
			SuggestedPort: 9090,
			SuggestedIP:   extV4,
			Options: []Option{
				EncodeThirdPartyOption(netip.MustParseAddr("100.64.0.20")),
				EncodePreferFailureOption(),
				EncodeFilterOption(flt),
			},
		}
		wire := EncodeRequest(req)
		dec, err := DecodeRequest(wire)
		if err != nil {
			t.Fatalf("DecodeRequest: %v", err)
		}
		if dec.Nonce != nonce || dec.Protocol != 6 || dec.InternalPort != 8080 ||
			dec.SuggestedPort != 9090 || dec.SuggestedIP != extV4 || len(dec.Options) != 3 {
			t.Fatalf("decoded = %+v", dec)
		}
		gotFlt, err := DecodeFilterOption(dec.Options[2].Data)
		if err != nil {
			t.Fatalf("DecodeFilterOption: %v", err)
		}
		if gotFlt != flt {
			t.Fatalf("filter = %+v, want %+v", gotFlt, flt)
		}
		respWire := Response{
			Result:       ResultSuccess,
			Lifetime:     3600,
			Epoch:        99,
			ExternalPort: 9090,
			ExternalIP:   extV4,
			Options:      dec.Options,
		}.Encode(&dec)
		resp, respReq, err := DecodeResponse(respWire)
		if err != nil {
			t.Fatalf("DecodeResponse: %v", err)
		}
		if resp.ExternalPort != 9090 || resp.ExternalIP != extV4 || respReq.Nonce != nonce || len(resp.Options) != 3 {
			t.Fatalf("resp=%+v req=%+v", resp, respReq)
		}
	})

	t.Run("PEER IPv6", func(t *testing.T) {
		remoteV6 := netip.MustParseAddr("2001:db8:2::99")
		req := &Request{
			Version:       Version,
			Opcode:        OpPeer,
			Lifetime:      600,
			ClientIP:      clientV6,
			Nonce:         nonce,
			Protocol:      17,
			InternalPort:  5000,
			SuggestedPort: 5000,
			SuggestedIP:   netip.MustParseAddr("2001:db8:1::5"),
			RemotePort:    53,
			RemoteIP:      remoteV6,
		}
		wire := EncodeRequest(req)
		if len(wire) != HeaderLen+PeerLen {
			t.Fatalf("PEER len = %d, want %d", len(wire), HeaderLen+PeerLen)
		}
		dec, err := DecodeRequest(wire)
		if err != nil {
			t.Fatalf("DecodeRequest: %v", err)
		}
		if dec.ClientIP != clientV6 || dec.RemoteIP != remoteV6 || dec.RemotePort != 53 {
			t.Fatalf("decoded = %+v", dec)
		}
	})
}

func TestDecodeRequestErrors(t *testing.T) {
	// < 2 bytes -> ErrTooShort
	if _, err := DecodeRequest([]byte{2}); err != ErrTooShort {
		t.Fatalf("1 byte err = %v, want ErrTooShort", err)
	}
	// R bit set -> ErrIsResponse
	if _, err := DecodeRequest(make([]byte, HeaderLen)); err != ErrUnsuppVersion {
		t.Fatalf("v0 err = %v, want ErrUnsuppVersion", err)
	}
	respBit := make([]byte, HeaderLen)
	respBit[0] = Version
	respBit[1] = OpMap | flagResponse
	if _, err := DecodeRequest(respBit); err != ErrIsResponse {
		t.Fatalf("R bit err = %v, want ErrIsResponse", err)
	}
	// NAT-PMP v0 2-byte request -> ErrUnsuppVersion and encodes to 24-byte error reply.
	natpmp := []byte{0, 0}
	req, err := DecodeRequest(natpmp)
	if err != ErrUnsuppVersion {
		t.Fatalf("natpmp err = %v, want ErrUnsuppVersion", err)
	}
	errWire := Response{Result: ResultUnsuppVersion, Lifetime: LongErrorLifetime, Epoch: 7}.Encode(&req)
	if len(errWire) != HeaderLen || errWire[0] != Version || errWire[3] != ResultUnsuppVersion {
		t.Fatalf("natpmp errWire = %x", errWire)
	}
	// Version 2 but < 24 bytes -> ErrTooShort.
	shortV2 := make([]byte, 12)
	shortV2[0] = Version
	if _, err := DecodeRequest(shortV2); err != ErrTooShort {
		t.Fatalf("short v2 err = %v, want ErrTooShort", err)
	}
	// Oversized > 1100 bytes -> ErrMalformed.
	big := make([]byte, MaxMessage+4)
	big[0] = Version
	if _, err := DecodeRequest(big); err != ErrMalformed {
		t.Fatalf("oversized err = %v, want ErrMalformed", err)
	}
	// Misaligned length -> ErrMalformed.
	unaligned := make([]byte, HeaderLen+2)
	unaligned[0] = Version
	if _, err := DecodeRequest(unaligned); err != ErrMalformed {
		t.Fatalf("unaligned err = %v, want ErrMalformed", err)
	}
	// Short MAP body -> ErrMalformed.
	shortMap := make([]byte, HeaderLen+16)
	shortMap[0] = Version
	shortMap[1] = OpMap
	if _, err := DecodeRequest(shortMap); err != ErrMalformed {
		t.Fatalf("short map err = %v, want ErrMalformed", err)
	}
	// Truncated option payload -> ErrMalformedOption.
	badOpt := make([]byte, HeaderLen+4)
	badOpt[0] = Version
	badOpt[1] = OpAnnounce
	badOpt[HeaderLen] = OptFilter
	binary.BigEndian.PutUint16(badOpt[HeaderLen+2:], 20) // claims 20 bytes, 0 present
	if _, err := DecodeRequest(badOpt); err != ErrMalformedOption {
		t.Fatalf("bad opt err = %v, want ErrMalformedOption", err)
	}
}

func TestFilterOptionValidationAndMatch(t *testing.T) {
	// Valid IPv4 /24 filter (wire prefix 96+24 = 120), port 443.
	opt := EncodeFilterOption(Filter{
		PrefixLen:  120,
		RemotePort: 443,
		RemoteIP:   netip.MustParseAddr("198.51.100.1"),
	})
	f, err := DecodeFilterOption(opt.Data)
	if err != nil {
		t.Fatalf("DecodeFilterOption valid v4: %v", err)
	}
	if f.NativePrefixLen() != 24 {
		t.Fatalf("NativePrefixLen = %d, want 24", f.NativePrefixLen())
	}
	if !f.Matches(netip.MustParseAddr("198.51.100.99"), 443) {
		t.Fatal("expected match inside /24 on port 443")
	}
	if f.Matches(netip.MustParseAddr("198.51.100.99"), 80) {
		t.Fatal("expected port mismatch")
	}
	if f.Matches(netip.MustParseAddr("198.51.101.1"), 443) {
		t.Fatal("expected subnet mismatch")
	}
	if f.Matches(netip.MustParseAddr("2001:db8::1"), 443) {
		t.Fatal("expected family mismatch")
	}

	// PrefixLen 0 clears all filters.
	clearOpt := EncodeFilterOption(Filter{PrefixLen: 0, RemotePort: 1234, RemoteIP: netip.MustParseAddr("198.51.100.1")})
	cf, err := DecodeFilterOption(clearOpt.Data)
	if err != nil || !cf.IsClearAll() {
		t.Fatalf("clear filter = %+v, err=%v", cf, err)
	}

	// Invalid v4-mapped prefix length (< 96 and != 0).
	badV4 := EncodeFilterOption(Filter{PrefixLen: 64, RemoteIP: netip.MustParseAddr("198.51.100.1")})
	if _, err := DecodeFilterOption(badV4.Data); err != ErrMalformedOption {
		t.Fatalf("bad v4 prefix err = %v, want ErrMalformedOption", err)
	}
	// Invalid prefix length > 128.
	badPfx := EncodeFilterOption(Filter{PrefixLen: 129, RemoteIP: netip.MustParseAddr("2001:db8::1")})
	if _, err := DecodeFilterOption(badPfx.Data); err != ErrMalformedOption {
		t.Fatalf("prefix >128 err = %v, want ErrMalformedOption", err)
	}
	// Invalid option length.
	if _, err := DecodeFilterOption(make([]byte, 16)); err != ErrMalformedOption {
		t.Fatalf("short filter data err = %v, want ErrMalformedOption", err)
	}
}

func TestResultAndOpcodeNames(t *testing.T) {
	if ResultName(ResultSuccess) != "SUCCESS" || ResultName(ResultExcessiveRemotePeers) != "EXCESSIVE_REMOTE_PEERS" {
		t.Fatalf("unexpected ResultName")
	}
	if ResultName(99) != "RESULT_99" {
		t.Fatalf("unknown ResultName = %q", ResultName(99))
	}
	if OpcodeName(OpAnnounce) != "ANNOUNCE" || OpcodeName(OpMap) != "MAP" || OpcodeName(OpPeer) != "PEER" || OpcodeName(7) != "OPCODE_7" {
		t.Fatalf("unexpected OpcodeName")
	}
	if LongLifetimeError(ResultNoResources) || !LongLifetimeError(ResultUnsuppVersion) {
		t.Fatalf("unexpected LongLifetimeError classification")
	}
}

// FuzzPCPWire fuzzes request/response/option parsing and encoding for safety
// and RFC 6887 framing invariants (never panics, aligned responses, round-trip).
func FuzzPCPWire(f *testing.F) {
	nonce := Nonce{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12}
	f.Add(EncodeRequest(&Request{
		Version:  Version,
		Opcode:   OpAnnounce,
		ClientIP: netip.MustParseAddr("10.0.0.1"),
	}))
	f.Add(EncodeRequest(&Request{
		Version:       Version,
		Opcode:        OpMap,
		Lifetime:      300,
		ClientIP:      netip.MustParseAddr("10.0.0.1"),
		Nonce:         nonce,
		Protocol:      17,
		InternalPort:  5060,
		SuggestedPort: 5060,
		SuggestedIP:   netip.MustParseAddr("203.0.113.1"),
		Options: []Option{
			EncodePreferFailureOption(),
			EncodeFilterOption(Filter{PrefixLen: 120, RemotePort: 5060, RemoteIP: netip.MustParseAddr("198.51.100.1")}),
		},
	}))
	f.Add(EncodeRequest(&Request{
		Version:       Version,
		Opcode:        OpPeer,
		Lifetime:      300,
		ClientIP:      netip.MustParseAddr("2001:db8::1"),
		Nonce:         nonce,
		Protocol:      6,
		InternalPort:  443,
		SuggestedPort: 443,
		SuggestedIP:   netip.MustParseAddr("2001:db8:1::1"),
		RemotePort:    55555,
		RemoteIP:      netip.MustParseAddr("2001:db8:2::2"),
	}))
	f.Add([]byte{0, 0})
	f.Add([]byte{2, 0x81, 0, 0})

	f.Fuzz(func(t *testing.T, data []byte) {
		req, err := DecodeRequest(data)
		if err == nil {
			// Re-encode and re-decode must succeed for known opcodes.
			if req.Opcode <= OpPeer {
				re := EncodeRequest(&req)
				if len(re)%4 != 0 {
					t.Fatalf("EncodeRequest misaligned: %d", len(re))
				}
				req2, err2 := DecodeRequest(re)
				if err2 != nil {
					t.Fatalf("round-trip DecodeRequest failed: %v", err2)
				}
				if req2.Version != req.Version || req2.Opcode != req.Opcode || req2.Lifetime != req.Lifetime {
					t.Fatalf("round-trip header mismatch")
				}
			}
			// Encoding a success response must always be 4-byte aligned and decodable.
			respWire := Response{
				Result:       ResultSuccess,
				Lifetime:     req.Lifetime,
				Epoch:        123,
				ExternalPort: 40000,
				ExternalIP:   netip.MustParseAddr("203.0.113.9"),
				Options:      req.Options,
			}.Encode(&req)
			if len(respWire) < HeaderLen || len(respWire)%4 != 0 {
				t.Fatalf("invalid success response len %d", len(respWire))
			}
			if _, _, err := DecodeResponse(respWire); err != nil {
				t.Fatalf("DecodeResponse failed on own success reply: %v", err)
			}
			for _, o := range req.Options {
				if o.Code == OptFilter {
					flt, ferr := DecodeFilterOption(o.Data)
					if ferr == nil && !flt.IsClearAll() {
						reOpt := EncodeFilterOption(flt)
						flt2, ferr2 := DecodeFilterOption(reOpt.Data)
						if ferr2 != nil || flt2 != flt {
							t.Fatalf("FILTER round-trip mismatch: %+v vs %+v (err=%v)", flt, flt2, ferr2)
						}
					}
				}
			}
		} else if err != ErrTooShort && err != ErrIsResponse {
			// Error response encoding must always produce a valid 4-byte aligned reply <= MaxMessage.
			errWire := Response{Result: ResultMalformedRequest, Lifetime: ShortErrorLifetime, Epoch: 1}.Encode(&req)
			if len(errWire) < HeaderLen || len(errWire) > MaxMessage || len(errWire)%4 != 0 {
				t.Fatalf("invalid error response len %d", len(errWire))
			}
			if errWire[1]&flagResponse == 0 {
				t.Fatalf("error response missing R bit")
			}
		}
		// DecodeResponse on arbitrary bytes must never panic.
		resp, decReq, rerr := DecodeResponse(data)
		if rerr == nil && decReq.Opcode == OpAnnounce && resp.Result == ResultSuccess {
			_ = bytes.Equal(data[:1], data[:1])
		}
	})
}
