// Package pcp implements an RFC 6887 Port Control Protocol (PCP v2) server
// and wire codec integrated with xpf's CGNAT/EIM/persistent-NAT dataplane.
package pcp

import (
	"encoding/binary"
	"errors"
	"net/netip"
)

// Protocol constants (RFC 6887 sections 7, 11, 12, 13).
const (
	Port       = 5351 // server UDP port
	ClientPort = 5350 // client-side unsolicited announcement port
	Version    = 2

	OpAnnounce = 0
	OpMap      = 1
	OpPeer     = 2

	// R bit in the opcode octet marks a response.
	flagResponse = 0x80

	OptThirdParty    = 1
	OptPreferFailure = 2
	OptFilter        = 3
	// Options at or above this code are optional-to-process and may be
	// ignored; below it an unknown or disabled option is an error.
	optOptionalBase = 128

	HeaderLen       = 24
	MapLen          = 36 // MAP opcode-specific data
	PeerLen         = 56 // PEER opcode-specific data
	FilterOptionLen = 20 // FILTER option data length (RFC 6887 §13.3)
	MaxMessage      = 1100

	// Error lifetimes recommended by RFC 6887 section 7.4.
	ShortErrorLifetime = 30
	LongErrorLifetime  = 30 * 60
)

// Result codes (RFC 6887 section 7.4).
const (
	ResultSuccess               = 0
	ResultUnsuppVersion         = 1
	ResultNotAuthorized         = 2
	ResultMalformedRequest      = 3
	ResultUnsuppOpcode          = 4
	ResultUnsuppOption          = 5
	ResultMalformedOption       = 6
	ResultNetworkFailure        = 7
	ResultNoResources           = 8
	ResultUnsuppProtocol        = 9
	ResultUserExQuota           = 10
	ResultCannotProvideExternal = 11
	ResultAddressMismatch       = 12
	ResultExcessiveRemotePeers  = 13
)

var resultNames = [...]string{
	"SUCCESS", "UNSUPP_VERSION", "NOT_AUTHORIZED", "MALFORMED_REQUEST",
	"UNSUPP_OPCODE", "UNSUPP_OPTION", "MALFORMED_OPTION", "NETWORK_FAILURE",
	"NO_RESOURCES", "UNSUPP_PROTOCOL", "USER_EX_QUOTA", "CANNOT_PROVIDE_EXTERNAL",
	"ADDRESS_MISMATCH", "EXCESSIVE_REMOTE_PEERS",
}

// ResultName returns the RFC 6887 name of a result code ("SUCCESS", ...), or
// "RESULT_<n>" for an unknown code.
func ResultName(code uint8) string {
	if int(code) < len(resultNames) {
		return resultNames[code]
	}
	return "RESULT_" + itoa(int(code))
}

// OpcodeName returns the RFC 6887 name of an opcode.
func OpcodeName(op uint8) string {
	switch op {
	case OpAnnounce:
		return "ANNOUNCE"
	case OpMap:
		return "MAP"
	case OpPeer:
		return "PEER"
	}
	return "OPCODE_" + itoa(int(op))
}

// LongLifetimeError reports whether a result code is a long-lifetime error
// (30 minutes) rather than a short-lifetime error (30 seconds) per RFC 6887 §7.4.
func LongLifetimeError(code uint8) bool {
	switch code {
	case ResultNetworkFailure, ResultNoResources, ResultUserExQuota, ResultCannotProvideExternal:
		return false
	}
	return true
}

// Nonce is the 96-bit mapping nonce chosen by a PCP client to authenticate
// refreshes and deletions of its own mapping.
type Nonce [12]byte

// Option is one raw TLV option from a PCP message.
type Option struct {
	Code uint8
	Data []byte
}

// Mandatory reports whether the option is mandatory-to-process (code < 128).
func (o Option) Mandatory() bool { return o.Code < optOptionalBase }

// Filter is a parsed RFC 6887 §13.3 FILTER option.
//
// PrefixLen uses the RFC 6887 128-bit wire scale:
//   - 0 means "no filter" (remove all previous filters on the mapping).
//   - For IPv4 remote peers (carried on the wire as IPv4-mapped IPv6
//     ::ffff:a.b.c.d), PrefixLen is in [96, 128] (corresponding to /0../32).
//   - For IPv6 remote peers, PrefixLen is in [1, 128].
//
// RemotePort 0 matches any remote peer port; non-zero matches that exact port.
type Filter struct {
	PrefixLen  uint8
	RemotePort uint16
	RemoteIP   netip.Addr
}

// IsClearAll reports whether this FILTER option carries PrefixLen == 0, which
// removes all existing filters on the mapping per RFC 6887 §13.3.
func (f Filter) IsClearAll() bool {
	return f.PrefixLen == 0
}

// NativePrefixLen returns the prefix length in native address bits (0..32 for
// IPv4, 0..128 for IPv6).
func (f Filter) NativePrefixLen() uint8 {
	if f.PrefixLen == 0 {
		return 0
	}
	if f.RemoteIP.Is4() {
		if f.PrefixLen < 96 {
			return 0
		}
		return f.PrefixLen - 96
	}
	return f.PrefixLen
}

// Matches reports whether an inbound packet from (remoteIP, remotePort) is
// permitted by this filter.
func (f Filter) Matches(remoteIP netip.Addr, remotePort uint16) bool {
	if f.PrefixLen == 0 {
		return true
	}
	if f.RemotePort != 0 && f.RemotePort != remotePort {
		return false
	}
	remoteIP = remoteIP.Unmap()
	filterIP := f.RemoteIP.Unmap()
	if !remoteIP.IsValid() || !filterIP.IsValid() || remoteIP.Is4() != filterIP.Is4() {
		return false
	}
	nativeBits := int(f.NativePrefixLen())
	pfx := netip.PrefixFrom(filterIP, nativeBits).Masked()
	return pfx.Contains(remoteIP)
}

// EncodeFilterOption builds an RFC 6887 §13.3 FILTER Option TLV.
func EncodeFilterOption(f Filter) Option {
	buf := make([]byte, FilterOptionLen)
	buf[0] = 0 // reserved
	buf[1] = f.PrefixLen
	binary.BigEndian.PutUint16(buf[2:4], f.RemotePort)
	put16(buf[4:20], f.RemoteIP)
	return Option{Code: OptFilter, Data: buf}
}

// DecodeFilterOption parses and validates an RFC 6887 §13.3 FILTER option payload.
func DecodeFilterOption(data []byte) (Filter, error) {
	if len(data) != FilterOptionLen {
		return Filter{}, ErrMalformedOption
	}
	pfxLen := data[1]
	if pfxLen > 128 {
		return Filter{}, ErrMalformedOption
	}
	remotePort := binary.BigEndian.Uint16(data[2:4])
	var raw16 [16]byte
	copy(raw16[:], data[4:20])
	rawAddr := netip.AddrFrom16(raw16)
	isV4Mapped := rawAddr.Is4In6()
	unmapped := rawAddr.Unmap()

	// RFC 6887 §13.3: for IPv4 addresses (encoded as IPv4-mapped IPv6),
	// prefix length MUST be 0 (clear all filters) or in 96..128.
	if pfxLen != 0 && isV4Mapped && pfxLen < 96 {
		return Filter{}, ErrMalformedOption
	}
	if pfxLen == 0 {
		// Section 13.3: prefix length 0 removes all previous filters;
		// remote peer port and IP are ignored.
		return Filter{PrefixLen: 0}, nil
	}
	return Filter{
		PrefixLen:  pfxLen,
		RemotePort: remotePort,
		RemoteIP:   unmapped,
	}, nil
}

// EncodeThirdPartyOption builds an RFC 6887 §13.1 THIRD_PARTY Option TLV.
func EncodeThirdPartyOption(addr netip.Addr) Option {
	buf := make([]byte, 16)
	put16(buf, addr)
	return Option{Code: OptThirdParty, Data: buf}
}

// EncodePreferFailureOption builds an RFC 6887 §13.2 PREFER_FAILURE Option TLV.
func EncodePreferFailureOption() Option {
	return Option{Code: OptPreferFailure}
}

// Request is a parsed PCP request. MAP fields are set for MAP and PEER;
// Remote* fields are set only for PEER.
type Request struct {
	Version  uint8
	Opcode   uint8
	Lifetime uint32
	ClientIP netip.Addr // unmapped to IPv4 when carried as v4-mapped IPv6

	// MAP / PEER opcode data.
	Nonce         Nonce
	Protocol      uint8
	InternalPort  uint16
	SuggestedPort uint16
	SuggestedIP   netip.Addr
	// PEER only.
	RemotePort uint16
	RemoteIP   netip.Addr

	Options []Option
	// Raw is the received request (truncated to at most MaxMessage bytes) used
	// to construct RFC 6887 §8.2 error echoes.
	Raw []byte
}

// Decode errors mapped by the server to RFC result codes or silent drops.
var (
	ErrTooShort        = errors.New("pcp: message shorter than a header")
	ErrIsResponse      = errors.New("pcp: R bit set")
	ErrUnsuppVersion   = errors.New("pcp: unsupported version")
	ErrMalformed       = errors.New("pcp: malformed request")
	ErrMalformedOption = errors.New("pcp: malformed option")
)

// DecodeRequest strictly parses an RFC 6887 v2 request packet.
//
// Return semantics:
//   - ErrTooShort or ErrIsResponse: silently drop (no response sent).
//   - ErrUnsuppVersion: respond with UNSUPP_VERSION (even for 2-byte NAT-PMP v0
//     requests per RFC 6887 §9).
//   - ErrMalformed: respond with MALFORMED_REQUEST.
//   - ErrMalformedOption: respond with MALFORMED_OPTION.
//
// For all non-drop errors, the returned Request carries Raw/Version/Opcode so
// Response.Encode produces a spec-compliant error reply.
func DecodeRequest(b []byte) (Request, error) {
	var r Request
	if len(b) < 2 {
		return r, ErrTooShort
	}
	r.Version = b[0]
	r.Opcode = b[1] &^ flagResponse
	if b[1]&flagResponse != 0 {
		return r, ErrIsResponse
	}
	oversized := len(b) > MaxMessage
	raw := b
	if oversized {
		raw = b[:MaxMessage]
	}
	r.Raw = raw
	if r.Version != Version {
		return r, ErrUnsuppVersion
	}
	if len(b) < HeaderLen {
		return r, ErrTooShort
	}
	if oversized {
		return r, ErrMalformed
	}
	r.Lifetime = binary.BigEndian.Uint32(b[4:8])
	r.ClientIP = addrFrom16(b[8:24])
	if len(b)%4 != 0 {
		return r, ErrMalformed
	}
	body := b[HeaderLen:]
	switch r.Opcode {
	case OpAnnounce:
		// ANNOUNCE has no opcode-specific body; options (if any) follow immediately.
	case OpMap, OpPeer:
		need := MapLen
		if r.Opcode == OpPeer {
			need = PeerLen
		}
		if len(body) < need {
			return r, ErrMalformed
		}
		copy(r.Nonce[:], body[0:12])
		r.Protocol = body[12]
		r.InternalPort = binary.BigEndian.Uint16(body[16:18])
		r.SuggestedPort = binary.BigEndian.Uint16(body[18:20])
		r.SuggestedIP = addrFrom16(body[20:36])
		if r.Opcode == OpPeer {
			r.RemotePort = binary.BigEndian.Uint16(body[36:38])
			r.RemoteIP = addrFrom16(body[40:56])
		}
		body = body[need:]
	default:
		// Unknown opcode: let the server respond UNSUPP_OPCODE without
		// interpreting the opcode-specific payload (RFC 6887 §8.2).
		return r, nil
	}
	for len(body) > 0 {
		if len(body) < 4 {
			return r, ErrMalformedOption
		}
		code := body[0]
		n := int(binary.BigEndian.Uint16(body[2:4]))
		padded := (n + 3) &^ 3
		if 4+padded > len(body) {
			return r, ErrMalformedOption
		}
		r.Options = append(r.Options, Option{Code: code, Data: body[4 : 4+n]})
		body = body[4+padded:]
	}
	return r, nil
}

// Response is a PCP server response.
type Response struct {
	Result   uint8
	Lifetime uint32
	Epoch    uint32

	// Assigned external endpoint for successful MAP / PEER responses.
	ExternalPort uint16
	ExternalIP   netip.Addr
	// Processed options echoed in a success response.
	Options []Option
}

// Encode serializes resp answering req per RFC 6887 §8.2.
// Error responses echo the original request (padded to 4-byte alignment and at
// least HeaderLen bytes) with the response header rewritten; success responses
// are constructed from parsed fields.
func (resp Response) Encode(req *Request) []byte {
	if resp.Result != ResultSuccess {
		rawLen := len(req.Raw)
		if rawLen > MaxMessage {
			rawLen = MaxMessage
		}
		outLen := (rawLen + 3) &^ 3
		if outLen > MaxMessage {
			outLen = MaxMessage &^ 3
		}
		if outLen < HeaderLen {
			outLen = HeaderLen
		}
		out := make([]byte, outLen)
		copy(out, req.Raw[:min(rawLen, outLen)])
		out[0] = Version
		out[1] = req.Opcode | flagResponse
		out[2] = 0
		out[3] = resp.Result
		binary.BigEndian.PutUint32(out[4:8], resp.Lifetime)
		binary.BigEndian.PutUint32(out[8:12], resp.Epoch)
		if resp.Result == ResultUnsuppVersion || (req.Version == Version && len(req.Raw) >= HeaderLen) {
			// RFC 6887 §7.2 / §9: clear reserved bytes 12..23 on parsed
			// responses and UNSUPP_VERSION error replies.
			clear(out[12:24])
		}
		return out
	}

	n := HeaderLen
	switch req.Opcode {
	case OpMap:
		n += MapLen
	case OpPeer:
		n += PeerLen
	}
	for _, o := range resp.Options {
		n += 4 + (len(o.Data)+3)&^3
	}
	out := make([]byte, n)
	out[0] = Version
	out[1] = req.Opcode | flagResponse
	out[3] = ResultSuccess
	binary.BigEndian.PutUint32(out[4:8], resp.Lifetime)
	binary.BigEndian.PutUint32(out[8:12], resp.Epoch)
	body := out[HeaderLen:]
	switch req.Opcode {
	case OpMap, OpPeer:
		copy(body[0:12], req.Nonce[:])
		body[12] = req.Protocol
		binary.BigEndian.PutUint16(body[16:18], req.InternalPort)
		binary.BigEndian.PutUint16(body[18:20], resp.ExternalPort)
		put16(body[20:36], resp.ExternalIP)
		if req.Opcode == OpPeer {
			binary.BigEndian.PutUint16(body[36:38], req.RemotePort)
			put16(body[40:56], req.RemoteIP)
			body = body[PeerLen:]
		} else {
			body = body[MapLen:]
		}
	}
	for _, o := range resp.Options {
		body[0] = o.Code
		binary.BigEndian.PutUint16(body[2:4], uint16(len(o.Data)))
		copy(body[4:], o.Data)
		body = body[4+(len(o.Data)+3)&^3:]
	}
	return out
}

// EncodeRequest serializes a PCP request packet (used by clients and tests).
func EncodeRequest(req *Request) []byte {
	n := HeaderLen
	switch req.Opcode {
	case OpMap:
		n += MapLen
	case OpPeer:
		n += PeerLen
	}
	for _, o := range req.Options {
		n += 4 + (len(o.Data)+3)&^3
	}
	out := make([]byte, n)
	out[0] = req.Version
	out[1] = req.Opcode &^ flagResponse
	binary.BigEndian.PutUint32(out[4:8], req.Lifetime)
	put16(out[8:24], req.ClientIP)
	body := out[HeaderLen:]
	switch req.Opcode {
	case OpMap, OpPeer:
		copy(body[0:12], req.Nonce[:])
		body[12] = req.Protocol
		binary.BigEndian.PutUint16(body[16:18], req.InternalPort)
		binary.BigEndian.PutUint16(body[18:20], req.SuggestedPort)
		put16(body[20:36], req.SuggestedIP)
		if req.Opcode == OpPeer {
			binary.BigEndian.PutUint16(body[36:38], req.RemotePort)
			put16(body[40:56], req.RemoteIP)
			body = body[PeerLen:]
		} else {
			body = body[MapLen:]
		}
	}
	for _, o := range req.Options {
		body[0] = o.Code
		binary.BigEndian.PutUint16(body[2:4], uint16(len(o.Data)))
		copy(body[4:], o.Data)
		body = body[4+(len(o.Data)+3)&^3:]
	}
	return out
}

// DecodeResponse parses a PCP response packet.
func DecodeResponse(b []byte) (Response, Request, error) {
	var resp Response
	var req Request
	if len(b) < HeaderLen {
		return resp, req, ErrTooShort
	}
	if b[1]&flagResponse == 0 {
		return resp, req, ErrMalformed
	}
	req.Version = b[0]
	req.Opcode = b[1] &^ flagResponse
	resp.Result = b[3]
	resp.Lifetime = binary.BigEndian.Uint32(b[4:8])
	resp.Epoch = binary.BigEndian.Uint32(b[8:12])
	body := b[HeaderLen:]
	switch req.Opcode {
	case OpMap, OpPeer:
		need := MapLen
		if req.Opcode == OpPeer {
			need = PeerLen
		}
		if len(body) < need {
			return resp, req, nil
		}
		copy(req.Nonce[:], body[0:12])
		req.Protocol = body[12]
		req.InternalPort = binary.BigEndian.Uint16(body[16:18])
		resp.ExternalPort = binary.BigEndian.Uint16(body[18:20])
		resp.ExternalIP = addrFrom16(body[20:36])
		if req.Opcode == OpPeer {
			req.RemotePort = binary.BigEndian.Uint16(body[36:38])
			req.RemoteIP = addrFrom16(body[40:56])
		}
		body = body[need:]
	}
	for len(body) >= 4 {
		code := body[0]
		n := int(binary.BigEndian.Uint16(body[2:4]))
		padded := (n + 3) &^ 3
		if 4+padded > len(body) {
			break
		}
		resp.Options = append(resp.Options, Option{Code: code, Data: body[4 : 4+n]})
		body = body[4+padded:]
	}
	return resp, req, nil
}

// addrFrom16 decodes a 128-bit PCP address field, unmapping ::ffff:a.b.c.d to
// IPv4 when v4-mapped.
func addrFrom16(b []byte) netip.Addr {
	var a [16]byte
	copy(a[:], b)
	return netip.AddrFrom16(a).Unmap()
}

// put16 encodes an address into 16 bytes (IPv4 as ::ffff:a.b.c.d). Invalid
// addresses encode as all zeroes.
func put16(b []byte, a netip.Addr) {
	if !a.IsValid() {
		clear(b[:16])
		return
	}
	v := a.As16()
	copy(b[:16], v[:])
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var buf [20]byte
	i := len(buf)
	neg := n < 0
	if neg {
		n = -n
	}
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		buf[i] = '-'
	}
	return string(buf[i:])
}
