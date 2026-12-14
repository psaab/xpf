package dhcprelay

import (
	"encoding/binary"
	"net"

	"github.com/insomniacslk/dhcp/dhcpv6"
)

// RFC 8415 recommends DUIDs no longer than 128 octets. The fixed-width key
// keeps lookup allocation-free and bounded; a request with a longer DUID is
// not sent upstream because its reply could not be bound safely.
const pending6MaxDUIDSize = 128

// pending6Key binds a DHCPv6 server reply to the client transaction relayed
// upstream. IA type distinguishes IA_NA, IA_TA, and IA_PD even when IAIDs match.
type pending6Key struct {
	xid     dhcpv6.TransactionID
	duid    [pending6MaxDUIDSize]byte
	duidLen uint8
	iaType  uint16
	iaid    [4]byte
}

// pending6MaxSubsetIAs bounds the number of distinct (IA type, IAID) pairs
// retained on a Release or Decline pending entry so multi-IA subset replies
// (RFC 8415 §18.3.7/§18.3.8) can be verified without heap allocation or
// unbounded pending state (#19764).
const pending6MaxSubsetIAs = 16

// pending6IA identifies one IA association (IA_NA, IA_TA, or IA_PD + IAID).
type pending6IA struct {
	iaType uint16
	iaid   [4]byte
}

// pending6IALess defines the canonical total order over (iaType, iaid) pairs.
func pending6IALess(a, b pending6IA) bool {
	if a.iaType != b.iaType {
		return a.iaType < b.iaType
	}
	return pending6IAIDLess(a.iaid, b.iaid)
}

// pending6IASet is a stack-allocated, sorted, deduplicated set of at most
// pending6MaxSubsetIAs lowest IA associations extracted in O(N) time with zero
// heap allocations (#19764).
type pending6IASet struct {
	ias       [pending6MaxSubsetIAs]pending6IA
	count     uint8
	truncated bool
}

// add inserts ia into the bounded sorted set in O(pending6MaxSubsetIAs) time.
func (s *pending6IASet) add(ia pending6IA) {
	n := int(s.count)
	for i := 0; i < n; i++ {
		if s.ias[i] == ia {
			return
		}
		if pending6IALess(ia, s.ias[i]) {
			if n < pending6MaxSubsetIAs {
				copy(s.ias[i+1:n+1], s.ias[i:n])
				s.ias[i] = ia
				s.count++
			} else {
				s.truncated = true
				copy(s.ias[i+1:pending6MaxSubsetIAs], s.ias[i:pending6MaxSubsetIAs-1])
				s.ias[i] = ia
			}
			return
		}
	}
	if n < pending6MaxSubsetIAs {
		s.ias[n] = ia
		s.count++
	} else {
		s.truncated = true
	}
}

// pending6Entry is the payload bound to a pending6Key (#14181, #19387): the
// address of the client (or downstream relay) whose packet the relay forwarded
// upstream, the recorded request message type, and whether a Solicit requested
// RFC 8415 Rapid Commit (Option 14). A Relay-Reply is forwarded only when its
// outer peer-address equals this recorded address, so a forged reply cannot
// redirect a pending transaction to loopback or a third party. Stored as a
// fixed 16-byte array plus scalar flags so the pending ring stays
// allocation-free and carries cleanly across snapshot/adopt reloads; the empty
// payload (unknown client — entries adopted from a pre-#14181 table shape in
// tests, which never happens in production where insert always carries the
// peer) fails closed on the reply path.
type pending6Entry struct {
	clientAddr           [16]byte
	hasClientAddr        bool
	requestType          dhcpv6.MessageType
	hasRequestType       bool
	rapidCommit          bool
	requestedIAs         [pending6MaxSubsetIAs]pending6IA
	requestedIACnt       uint8
	requestedIATruncated bool
}

// hasAllIAs reports whether every IA in replyIAs was recorded in this entry's
// bounded requested-IA set (#19764).
func (e pending6Entry) hasAllIAs(replyIAs []pending6IA) bool {
	if len(replyIAs) == 0 {
		return true
	}
	n := int(e.requestedIACnt)
	if n == 0 || n > pending6MaxSubsetIAs {
		return false
	}
	for _, want := range replyIAs {
		found := false
		for i := 0; i < n; i++ {
			if e.requestedIAs[i] == want {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}

// dhcpv6HasRapidCommit reports whether packet carries a single zero-length
// RFC 8415 §21.14 / Appendix B Rapid Commit option (Option 14). Duplicate or
// non-empty Option 14 TLVs fail closed.
func dhcpv6HasRapidCommit(packet dhcpv6.DHCPv6) bool {
	if packet == nil {
		return false
	}
	msg, err := packet.GetInnerMessage()
	if err != nil || msg == nil {
		return false
	}
	found := false
	for _, opt := range msg.Options.Options {
		if opt == nil || opt.Code() != dhcpv6.OptionRapidCommit {
			continue
		}
		if found || len(opt.ToBytes()) != 0 {
			return false
		}
		found = true
	}
	return found
}

func pending6EntryFor(clientAddr net.IP, requestType dhcpv6.MessageType, rapidCommit bool) pending6Entry {
	entry := pending6Entry{
		requestType:    requestType,
		hasRequestType: requestType != dhcpv6.MessageTypeNone,
		rapidCommit:    rapidCommit && requestType == dhcpv6.MessageTypeSolicit,
	}
	if clientAddr != nil {
		if ip16 := clientAddr.To16(); ip16 != nil {
			copy(entry.clientAddr[:], ip16)
			entry.hasClientAddr = true
		}
	}
	return entry
}

// clientIP returns the recorded soliciting-client address, or nil when the
// entry carries none (which the reply path treats as unbound/fail-closed).
func (e pending6Entry) clientIP() net.IP {
	if !e.hasClientAddr {
		return nil
	}
	return net.IP(e.clientAddr[:])
}

// serverReplyTypeAllowed reports whether innerType (and, for a Rapid-Commit
// Solicit, innerRapidCommit) is a legitimate server-to-client answer to the
// recorded client request type. RFC 8415: Solicit without Option 14 admits
// only Advertise; Solicit carrying Option 14 (Rapid Commit, §18.2.1/§18.3.1)
// admits Advertise (from a non-rapid-commit server) or a Reply that also
// carries Option 14 (§18.2.10.1/§18.3.1); Request/Renew/Rebind/Confirm/
// Decline/Release/Information-request admit Reply. RECONFIGURE (type 10) is
// server-initiated, is never an answer to a relayed request, and must carry
// its own authentication (RFC 8415 sections 20-21); it is therefore never
// allowed through the relay-reply path. A recorded request of any other type
// fails closed. The zero payload (no recorded request type, only the #10198
// fixture shape) uses the transitional floor in dhcpv6ServerReplyTypeAllowed.
func (e pending6Entry) serverReplyTypeAllowed(innerType dhcpv6.MessageType, innerRapidCommit bool) bool {
	if !e.hasRequestType {
		return innerType == dhcpv6.MessageTypeSolicit ||
			innerType == dhcpv6.MessageTypeAdvertise ||
			innerType == dhcpv6.MessageTypeReply
	}
	switch e.requestType {
	case dhcpv6.MessageTypeSolicit:
		if innerType == dhcpv6.MessageTypeAdvertise {
			return true
		}
		return e.rapidCommit && innerType == dhcpv6.MessageTypeReply && innerRapidCommit
	case dhcpv6.MessageTypeRequest, dhcpv6.MessageTypeConfirm,
		dhcpv6.MessageTypeRenew, dhcpv6.MessageTypeRebind,
		dhcpv6.MessageTypeRelease, dhcpv6.MessageTypeDecline,
		dhcpv6.MessageTypeInformationRequest:
		return innerType == dhcpv6.MessageTypeReply
	default:
		return false
	}
}

// dhcpv6ServerReplyTypeAllowed is the request-independent floor. Solicit is
// included only as the transitional inner type of the #10198 dispatcher
// fixtures (NewMessage defaults to Solicit); production bindings always
// carry a recorded request type and the stricter per-request check above
// rejects a Solicit inner for every recorded request. RECONFIGURE and all
// other client-direction types are rejected here for every caller.
func dhcpv6ServerReplyTypeAllowed(innerType dhcpv6.MessageType) bool {
	return innerType == dhcpv6.MessageTypeSolicit ||
		innerType == dhcpv6.MessageTypeAdvertise ||
		innerType == dhcpv6.MessageTypeReply
}

// pending6KeyFor extracts only values the DHCPv6 server is required to echo:
// the transaction ID, Client Identifier, and the first IAID/type in stable
// sorted order. The sorted IA choice avoids binding to option order, which a
// server may change while retaining the same transaction identity. Messages
// with no IA use type 0 and a zero IAID (e.g. Information-request). Runs in
// O(N) time with zero heap allocations.
func pending6KeyFor(packet dhcpv6.DHCPv6) (pending6Key, bool) {
	if packet == nil {
		return pending6Key{}, false
	}
	msg, err := packet.GetInnerMessage()
	if err != nil || msg == nil {
		return pending6Key{}, false
	}
	key := pending6Key{xid: msg.TransactionID}
	if id := msg.Options.ClientID(); id != nil {
		n, ok := copyPending6DUID(&key.duid, id)
		if !ok {
			return pending6Key{}, false
		}
		key.duidLen = n
	}

	haveIA := false
	var minIA pending6IA
	for _, option := range msg.Options.Options {
		ia, ok := pending6IAFromOption(option)
		if !ok {
			continue
		}
		if !haveIA || pending6IALess(ia, minIA) {
			minIA = ia
			haveIA = true
		}
	}
	if haveIA {
		key.iaType = minIA.iaType
		key.iaid = minIA.iaid
	}
	return key, true
}

// pending6IAFromOption extracts a (type, IAID) pair from an IA_NA, IA_TA, or
// IA_PD option.
func pending6IAFromOption(option dhcpv6.Option) (pending6IA, bool) {
	switch opt := option.(type) {
	case *dhcpv6.OptIANA:
		return pending6IA{iaType: uint16(dhcpv6.OptionIANA), iaid: opt.IaId}, true
	case *dhcpv6.OptIATA:
		return pending6IA{iaType: uint16(dhcpv6.OptionIATA), iaid: opt.IaId}, true
	case *dhcpv6.OptIAPD:
		return pending6IA{iaType: uint16(dhcpv6.OptionIAPD), iaid: opt.IaId}, true
	default:
		return pending6IA{}, false
	}
}

// pending6KeyAndIAsFor extracts the primary pending6Key (lowest sorted IA, or
// zero IA when none are present) together with the bounded, deduplicated,
// stack-allocated set of up to pending6MaxSubsetIAs lowest IA associations in
// O(N) time with zero heap allocations (#19764).
func pending6KeyAndIAsFor(packet dhcpv6.DHCPv6) (pending6Key, pending6IASet, bool) {
	if packet == nil {
		return pending6Key{}, pending6IASet{}, false
	}
	msg, err := packet.GetInnerMessage()
	if err != nil || msg == nil {
		return pending6Key{}, pending6IASet{}, false
	}
	key := pending6Key{xid: msg.TransactionID}
	if id := msg.Options.ClientID(); id != nil {
		n, ok := copyPending6DUID(&key.duid, id)
		if !ok {
			return pending6Key{}, pending6IASet{}, false
		}
		key.duidLen = n
	}

	var ias pending6IASet
	for _, option := range msg.Options.Options {
		ia, ok := pending6IAFromOption(option)
		if !ok {
			continue
		}
		ias.add(ia)
	}
	if ias.count > 0 {
		key.iaType = ias.ias[0].iaType
		key.iaid = ias.ias[0].iaid
	}
	return key, ias, true
}

// pending6IASetFor extracts the bounded stack-allocated IA set from packet
// without re-extracting the DUID (#19764).
func pending6IASetFor(packet dhcpv6.DHCPv6) pending6IASet {
	var ias pending6IASet
	if packet == nil {
		return ias
	}
	msg, err := packet.GetInnerMessage()
	if err != nil || msg == nil {
		return ias
	}
	for _, option := range msg.Options.Options {
		ia, ok := pending6IAFromOption(option)
		if !ok {
			continue
		}
		ias.add(ia)
	}
	return ias
}

// pending6MayReplyWithIASubset reports whether RFC 8415 allows a Reply to name
// only a strict subset of the requested IA associations (specifically the
// failed NoBinding associations on Release §18.3.7 and Decline §18.3.8) (#19764).
func pending6MayReplyWithIASubset(requestType dhcpv6.MessageType) bool {
	return requestType == dhcpv6.MessageTypeRelease || requestType == dhcpv6.MessageTypeDecline
}

// pending6MayReplyWithoutIA reports whether a server Reply to a client
// request of this type may legally carry no IA at all, so the request
// needs an IA-less alias binding (below) in addition to its IA-bound
// key. RFC 8415: a Confirm Reply carries Server ID, Client ID, and a
// Status Code with no IA required (§18.3.3, e.g. NotOnLink); a Release
// Reply carries a top-level Success Status Code, with an IA present
// only to carry NoBinding (§18.3.7); a Decline Reply has the same
// shape (§18.3.8). Every other request type's Reply is required to
// carry the IA it answers — Solicit draws Advertise or a Rapid-Commit
// Reply echoing the IA, and Request, Renew, and Rebind draw a Reply
// echoing the IA — so those requests get no alias and an IA-less reply
// to them is still dropped. An
// Information-request carries no IA in the first place, so its
// primary key already is the IA-less key and needs no second entry.
func pending6MayReplyWithoutIA(requestType dhcpv6.MessageType) bool {
	switch requestType {
	case dhcpv6.MessageTypeConfirm, dhcpv6.MessageTypeRelease,
		dhcpv6.MessageTypeDecline:
		return true
	default:
		return false
	}
}

// pending6IALessKey returns the key an IA-less message with the same
// transaction ID and Client ID keys to: IA type 0 and a zero IAID,
// exactly as pending6KeyFor computes it for such a message.
func pending6IALessKey(key pending6Key) pending6Key {
	key.iaType = 0
	key.iaid = [4]byte{}
	return key
}

// fairSenderKeyV6 is the DHCPv6 fairness identity (#16087): the Client-ID
// DUID bytes alone — no xid, no IAID — so transactions from one client share
// one sub-bucket. The wire peek truncates over-limit DUIDs to the fixed key
// width, while the parsed pending-key path refuses those DUIDs, so they can
// consume fairness budget but cannot arm a pending binding. Missing or
// malformed Client IDs report ok=false and use fairUnknownSenderV6; usable
// Client IDs keep distinct fairness identities.
type fairSenderKeyV6 struct {
	duid    [pending6MaxDUIDSize]byte
	duidLen uint8
}

// fairUnknownSenderV6 is the shared fairness identity for DHCPv6
// requests carrying no usable Client ID.
var fairUnknownSenderV6 = fairSenderKeyV6{duidLen: 0xFF}

// v6MsgHeaderLen is the DHCPv6 client-message header (type 1 + xid 3,
// RFC 8415 §8); options follow as code/len/value TLVs.
const v6MsgHeaderLen = 4

// fairSenderKeyV6FromWire peeks the Client-ID DUID from the wire options
// BEFORE dhcpv6.FromBytes (fold 2 on #16322, mirroring the v4 BOOTP
// peek), walking at most the first Client-ID option (code 1, RFC 8415
// §21.2). It never allocates: the DUID bytes are copied into the fixed
// key array. Missing or malformed DUIDs report ok=false. An over-limit DUID is
// truncated in this fairness key; the pending-key path separately refuses it
// and cannot create a pending binding. Such a request can consume fairness
// budget before the pending-key path drops it.
//
// For DUIDs no longer than the bound, the peek copies raw wire bytes. The
// pending key serializes the typed DUID (type + fields); these encodings agree
// for accepted wire forms. Relay messages report ok=false; callers route them
// ahead of the fairness gate.
func fairSenderKeyV6FromWire(buf []byte) (fairSenderKeyV6, bool) {
	if len(buf) <= v6MsgHeaderLen {
		return fairSenderKeyV6{}, false
	}
	opts := buf[v6MsgHeaderLen:]
	for len(opts) >= 4 {
		code := int(opts[0])<<8 | int(opts[1])
		l := int(opts[2])<<8 | int(opts[3])
		if l > len(opts)-4 {
			return fairSenderKeyV6{}, false // TLV runs past the datagram
		}
		if code == int(dhcpv6.OptionClientID) {
			if l == 0 {
				return fairSenderKeyV6{}, false
			}
			n := l
			if n > pending6MaxDUIDSize {
				n = pending6MaxDUIDSize
			}
			k := fairSenderKeyV6{duidLen: uint8(n)}
			copy(k.duid[:], opts[4:4+n])
			return k, true
		}
		opts = opts[4+l:]
	}
	return fairSenderKeyV6{}, false
}

// insertPending6Packet records the binding for a client request the relay is
// about to forward upstream: the primary IA-bound key, plus — for the request
// types in pending6MayReplyWithoutIA whose Reply may legally omit every IA
// (Confirm NotOnLink, Release or Decline Success) — an IA-less alias key
// carrying the same entry (#14599, #14181, #19387). For Release and Decline it
// also captures the bounded requested-IA set without heap allocation so
// multi-IA NoBinding subset replies can be validated safely (#19764). Returns
// false if packet cannot produce a valid pending6Key (e.g. DUID longer than
// pending6MaxDUIDSize).
func insertPending6Packet(table *pendingTableOf[pending6Key, pending6Entry], packet dhcpv6.DHCPv6, peer net.IP) bool {
	if packet == nil {
		return false
	}
	requestType := packet.Type()
	var (
		key pending6Key
		ias pending6IASet
		ok  bool
	)
	if pending6MayReplyWithIASubset(requestType) {
		key, ias, ok = pending6KeyAndIAsFor(packet)
	} else {
		key, ok = pending6KeyFor(packet)
	}
	if !ok {
		return false
	}
	entry := pending6EntryFor(peer, requestType, dhcpv6HasRapidCommit(packet))
	if pending6MayReplyWithIASubset(requestType) && ias.count > 0 {
		entry.requestedIAs = ias.ias
		entry.requestedIACnt = ias.count
		entry.requestedIATruncated = ias.truncated
	}
	insertPending6Entry(table, key, entry)
	return true
}

func insertPending6Entry(table *pendingTableOf[pending6Key, pending6Entry], key pending6Key, entry pending6Entry) {
	table.insertValue(key, entry)
	if pending6MayReplyWithoutIA(entry.requestType) {
		if alias := pending6IALessKey(key); alias != key {
			table.insertValue(alias, entry)
		}
	}
}

// lookupPending6Reply resolves a server Reply's pending binding. For Release
// and Decline requests, RFC 8415 §18.3.7/§18.3.8 allow the Reply to include
// only the failed (NoBinding) subset of requested IAs; when the Reply's lowest
// IA was not the request's lowest IA, the IA-less alias entry is consulted and
// admitted strictly when every IA returned in the Reply was requested (#19764).
func lookupPending6Reply(table *pendingTableOf[pending6Key, pending6Entry], inner dhcpv6.DHCPv6) (pending6Entry, bool) {
	key, ok := pending6KeyFor(inner)
	if !ok {
		return pending6Entry{}, false
	}
	if entry, bound := table.lookup(key); bound {
		if pending6MayReplyWithIASubset(entry.requestType) && entry.requestedIACnt > 0 && !entry.requestedIATruncated {
			replyIAs := pending6IASetFor(inner)
			if replyIAs.truncated || (replyIAs.count > 0 && !entry.hasAllIAs(replyIAs.ias[:replyIAs.count])) {
				return pending6Entry{}, false
			}
		}
		return entry, true
	}
	alias := pending6IALessKey(key)
	if alias == key {
		return pending6Entry{}, false
	}
	entry, bound := table.lookup(alias)
	if !bound || !pending6MayReplyWithIASubset(entry.requestType) {
		return pending6Entry{}, false
	}
	replyIAs := pending6IASetFor(inner)
	if replyIAs.truncated || !entry.hasAllIAs(replyIAs.ias[:replyIAs.count]) {
		return pending6Entry{}, false
	}
	return entry, true
}

func pending6IAIDLess(a, b [4]byte) bool {
	for i := range a {
		if a[i] != b[i] {
			return a[i] < b[i]
		}
	}
	return false
}

// copyPending6DUID serializes the library's parsed DUID types directly into
// fixed key storage, avoiding a temporary slice on every relayed packet.
func copyPending6DUID(dst *[pending6MaxDUIDSize]byte, id dhcpv6.DUID) (uint8, bool) {
	var typ uint16
	var hwType uint16
	var enterprise uint32
	var data []byte
	var timestamp uint32
	switch duid := id.(type) {
	case *dhcpv6.DUIDLLT:
		if duid == nil {
			return 0, false
		}
		typ, hwType, timestamp, data = uint16(duid.DUIDType()), uint16(duid.HWType), duid.Time, duid.LinkLayerAddr
		if 8+len(data) > len(dst) {
			return 0, false
		}
		binary.BigEndian.PutUint16(dst[0:2], typ)
		binary.BigEndian.PutUint16(dst[2:4], hwType)
		binary.BigEndian.PutUint32(dst[4:8], timestamp)
		return uint8(8 + copy(dst[8:], data)), true
	case *dhcpv6.DUIDLL:
		if duid == nil {
			return 0, false
		}
		typ, hwType, data = uint16(duid.DUIDType()), uint16(duid.HWType), duid.LinkLayerAddr
		if 4+len(data) > len(dst) {
			return 0, false
		}
		binary.BigEndian.PutUint16(dst[0:2], typ)
		binary.BigEndian.PutUint16(dst[2:4], hwType)
		return uint8(4 + copy(dst[4:], data)), true
	case *dhcpv6.DUIDEN:
		if duid == nil {
			return 0, false
		}
		typ, enterprise, data = uint16(duid.DUIDType()), duid.EnterpriseNumber, duid.EnterpriseIdentifier
		if 6+len(data) > len(dst) {
			return 0, false
		}
		binary.BigEndian.PutUint16(dst[0:2], typ)
		binary.BigEndian.PutUint32(dst[2:6], enterprise)
		return uint8(6 + copy(dst[6:], data)), true
	case *dhcpv6.DUIDUUID:
		if duid == nil {
			return 0, false
		}
		typ = uint16(duid.DUIDType())
		binary.BigEndian.PutUint16(dst[0:2], typ)
		copy(dst[2:18], duid.UUID[:])
		return 18, true
	case *dhcpv6.DUIDOpaque:
		if duid == nil {
			return 0, false
		}
		typ, data = uint16(duid.DUIDType()), duid.Data
		if 2+len(data) > len(dst) {
			return 0, false
		}
		binary.BigEndian.PutUint16(dst[0:2], typ)
		return uint8(2 + copy(dst[2:], data)), true
	default:
		// Preserve support for custom DUID implementations. The library's
		// parser produces one of the concrete types handled above.
		wire := id.ToBytes()
		if len(wire) > len(dst) {
			return 0, false
		}
		return uint8(copy(dst[:], wire)), true
	}
}
