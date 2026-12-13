// Package logging implements dataplane event reading.
package logging

import (
	"context"
	"encoding/binary"
	"fmt"
	"log/slog"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"github.com/psaab/xpf/pkg/appid"
	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/dataplane"
)

// EventCallback is called for each processed event record.
type EventCallback func(rec EventRecord, raw []byte)

// EventSource reads raw RT_FLOW event records from a runtime source.
type EventSource interface {
	ReadEvent() ([]byte, error)
	Close() error
}

// rawEvent mirrors the fixed 144-byte RT_FLOW event wire shape produced by the
// runtime event sources. The decoder below still reads by offset so that port
// byte order stays explicit.
type rawEvent struct {
	Timestamp      uint64
	SrcIP          [16]byte
	DstIP          [16]byte
	SrcPort        uint16
	DstPort        uint16
	PolicyID       uint32
	IngressZone    uint16
	EgressZone     uint16
	EventType      uint8
	Protocol       uint8
	Action         uint8
	AddrFamily     uint8
	SessionPackets uint64
	SessionBytes   uint64
	NATSrcIP       [16]byte
	NATDstIP       [16]byte
	NATSrcPort     uint16
	NATDstPort     uint16
	Created        uint32
	RevPackets     uint64
	RevBytes       uint64
	IngressIfindex uint32
	AppID          config.AssignedAppID
	CloseReason    uint8
	// #2508: per-policy RT_FLOW SYSLOG log gate (was reserved padding).
	// Carried only on the userspace-dp SESSION_CREATE/SESSION_CLOSE
	// frames: 1 == the admitting policy was configured with
	// `then log session-init`/`session-close`, so emit the per-policy
	// RT_FLOW SYSLOG record; 0 == suppress the SYSLOG record. This gates
	// ONLY the syslog/local-log/slog consumers — the registered callbacks
	// (the global NetFlow/IPFIX session-close exporter, #2460) always run.
	// For all other event types (deny/screen/filter) this byte is 0 and
	// unread (those frames are unconditionally logged).
	LogSyslog uint8
	// #3056: the admitting policy's ID on a SESSION_CLOSE frame, in the
	// trailing [136:140] slot. Every non-close frame carries the policy id in
	// [44:48] (PolicyID above), but #2853 repurposed [44:48] on a close for the
	// created-subsec-nanos, so the close frame uses this slot. The decoders read
	// [136:140] only on a SESSION_CLOSE. PadEvent2 keeps the struct 8-byte
	// aligned at 144 bytes to match the wire payload.
	PolicyIDClose uint32
	PadEvent2     [4]uint8
}

const (
	// #3056: 144 (was 136). The trailing [136:140] u32 carries the admitting
	// policy ID on a SESSION_CLOSE frame; [140:144] is reserved padding (the
	// rawEvent / dataplane.Event mirrors carry uint64 fields, so the struct
	// aligns to 8 and the size must be a multiple of 8).
	rawEventWireSize   = 144
	rawEventStructSize = int(unsafe.Sizeof(rawEvent{}))
	// rawEventLogSyslogOffset is the wire offset of the #2508 per-policy
	// RT_FLOW SYSLOG log gate (offset 135).
	rawEventLogSyslogOffset = 135
	// rawEventPolicyCloseOffset is the wire offset of the #3056 admitting policy
	// ID on a SESSION_CLOSE frame (LE u32 at [136:140]).
	rawEventPolicyCloseOffset = 136
	// #2749: the EXTENDED SESSION_CLOSE frame grew 144 -> 152 to carry a
	// class-of-service / interface-attribution block at [144:152]: [144] src
	// ToS byte, [145] accumulated TCP control bits, [146] flow direction
	// (reserved, deferred), [147] reserved, [148:152] egress ifindex (LE u32).
	// The growth is ADDITIVE: the minimum-frame acceptance stays at
	// rawEventWireSize (144) so a new daemon still accepts an old helper's
	// 144-byte frames, and these slots are read ONLY when the frame actually
	// carries them (len >= rawEventExtSize) AND only on a SESSION_CLOSE. An old
	// daemon ignores the trailing 8 bytes. Both rolling-upgrade directions are
	// safe (#1961 both-sides wire discipline).
	rawEventExtSize      = 152
	rawEventTOSOffset    = 144
	rawEventTCPBitOffset = 145
	rawEventEgressOffset = 148
	// #4915: the EXTENDED SESSION_CREATE/SESSION_CLOSE frame grew 152 -> 160 to
	// carry the dataplane's STABLE session id (LE u64) at [152:160]. The
	// userspace-dp encoders (encode_session_create_rt_flow /
	// encode_session_close_rt_flow) stamp the same id a session's create and
	// close records share, so a SIEM can join them and disambiguate a reused
	// 5-tuple. The growth is ADDITIVE with the same both-sides discipline as the
	// #2749 [144:152] block: the minimum-frame acceptance stays at
	// rawEventWireSize (144), and the slot is read ONLY when the frame carries it
	// (len >= rawEventSessionIDSize) AND only on a SESSION_CREATE/CLOSE, so a
	// short legacy (<= 152-byte) frame degrades to SessionID 0 ("unknown") rather
	// than misparsing. Both rolling-upgrade directions stay safe.
	rawEventSessionIDSize   = 160
	rawEventSessionIDOffset = 152
)

var _ [rawEventWireSize]struct{} = [rawEventStructSize]struct{}{}

const (
	closeReasonNone    = 0
	closeReasonTimeout = 1
	closeReasonTCPFIN  = 2
	closeReasonTCPRST  = 3
	closeReasonAgeOut  = 4
	closeReasonPolicy  = 5
	// Control-plane removals carry explicit close reasons in SESSION_CLOSE.
	closeReasonHostInbound  = 6
	closeReasonClear        = 7
	closeReasonPolicyDelete = 8
)

const (
	eventTypeSessionOpen  = 1
	eventTypeSessionClose = 2
	eventTypePolicyDeny   = 3
	eventTypeScreenDrop   = 4
	eventTypeFilterLog    = 6

	policyConfigGenerationMarker          = uint32(0x314E4547) // "GEN1" in little endian
	policyConfigGenerationMarkerOffset    = 140
	rawEventSessionPolicyGenerationOffset = 160
	rawEventSessionPolicyGenerationSize   = 168
	// #16775: FILTER_LOG generation tail. Marker at [140:144] (shared
	// GEN1), generation LE u64 at [144:152]. Additive: a 144-byte legacy
	// FILTER_LOG frame is unstamped and keeps the legacy gate behaviour.
	rawEventFilterLogGenerationOffset = 144
	rawEventFilterLogGenerationSize   = 152
)

const (
	addrFamilyInet  = 2
	addrFamilyInet6 = 10
)

func policyDenyConfigGeneration(data []byte) (uint64, bool) {
	if len(data) < rawEventWireSize || data[52] != eventTypePolicyDeny {
		return 0, false
	}
	marker := binary.LittleEndian.Uint32(data[policyConfigGenerationMarkerOffset : policyConfigGenerationMarkerOffset+4])
	if marker != policyConfigGenerationMarker {
		return 0, false
	}
	return binary.LittleEndian.Uint64(data[56:64]), true
}

func policyNameConfigGeneration(data []byte) (uint64, bool) {
	if generation, stamped := policyDenyConfigGeneration(data); stamped {
		return generation, true
	}
	if len(data) < rawEventSessionPolicyGenerationSize ||
		(data[52] != eventTypeSessionOpen && data[52] != eventTypeSessionClose) {
		return 0, false
	}
	marker := binary.LittleEndian.Uint32(data[policyConfigGenerationMarkerOffset : policyConfigGenerationMarkerOffset+4])
	if marker != policyConfigGenerationMarker {
		return 0, false
	}
	return binary.LittleEndian.Uint64(data[rawEventSessionPolicyGenerationOffset : rawEventSessionPolicyGenerationOffset+8]), true
}

// filterLogConfigGeneration returns the filter-snapshot generation stamped
// on a FILTER_LOG frame (#16775), mirroring policyDenyConfigGeneration.
func filterLogConfigGeneration(data []byte) (uint64, bool) {
	if len(data) < rawEventFilterLogGenerationSize || data[52] != eventTypeFilterLog {
		return 0, false
	}
	marker := binary.LittleEndian.Uint32(data[policyConfigGenerationMarkerOffset : policyConfigGenerationMarkerOffset+4])
	if marker != policyConfigGenerationMarker {
		return 0, false
	}
	return binary.LittleEndian.Uint64(data[rawEventFilterLogGenerationOffset : rawEventFilterLogGenerationOffset+8]), true
}

const protoICMPv6 = 58

const (
	screenSynFlood        = 1 << 0
	screenICMPFlood       = 1 << 1
	screenUDPFlood        = 1 << 2
	screenPortScan        = 1 << 3
	screenIPSweep         = 1 << 4
	screenLandAttack      = 1 << 5
	screenPingOfDeath     = 1 << 6
	screenTearDrop        = 1 << 7
	screenTCPSynFin       = 1 << 8
	screenTCPNoFlag       = 1 << 9
	screenTCPFinNoAck     = 1 << 10
	screenWinNuke         = 1 << 11
	screenIPSourceRoute   = 1 << 12
	screenSynFrag         = 1 << 13
	screenSynCookie       = 1 << 14
	screenSessionLimitSrc = 1 << 15
	screenSessionLimitDst = 1 << 16
	// Bits 17-20 mirror the userspace-dp screen reason flags added after the
	// original eBPF parity set (kept in lockstep with dataplane.ScreenFlagNames;
	// the cross-package count is asserted by TestRawEventContractMatchesDataplaneEvent):
	// ICMP fragment, IP malformed (#2146 fail-closed parse), scan-table
	// pressure (#2234 bounded-eviction operator alarm — not a packet drop), and
	// SYN flood alarm (#3315 log-only alarm — not a packet drop).
	screenICMPFragment           = 1 << 17
	screenIPMalformed            = 1 << 18
	screenScanTablePressure      = 1 << 19
	screenSynFloodAlarm          = 1 << 20
	screenDefaultSessionLimitSrc = 1 << 21
)

var screenFlagNames = map[uint32]string{
	screenSynFlood:               "SYN flood",
	screenICMPFlood:              "ICMP flood",
	screenUDPFlood:               "UDP flood",
	screenPortScan:               "port scan",
	screenIPSweep:                "IP sweep",
	screenLandAttack:             "LAND attack",
	screenPingOfDeath:            "ping of death",
	screenTearDrop:               "tear drop",
	screenTCPSynFin:              "TCP SYN+FIN",
	screenTCPNoFlag:              "TCP no-flag",
	screenTCPFinNoAck:            "TCP FIN-no-ACK",
	screenWinNuke:                "WinNuke",
	screenIPSourceRoute:          "IP source-route",
	screenSynFrag:                "SYN fragment",
	screenSynCookie:              "SYN cookie",
	screenSessionLimitSrc:        "session limit (source)",
	screenSessionLimitDst:        "session limit (destination)",
	screenICMPFragment:           "ICMP fragment",
	screenIPMalformed:            "IP malformed",
	screenScanTablePressure:      "scan-table pressure",
	screenSynFloodAlarm:          "SYN flood alarm",
	screenDefaultSessionLimitSrc: "default source session quota",
}

// EventReader reads events from an EventSource.
type EventReader struct {
	source        EventSource
	buffer        *EventBuffer
	syslogMu      sync.RWMutex
	syslogClients []*SyslogClient
	// syslogRetired folds drop counters of replaced security-log clients
	// per destination so the exported counters survive rebuilds (#16769).
	// Guarded by syslogMu.
	syslogRetired syslogDropAccumulator
	// syslogRetiredPending: Close-discard remainders folded once at
	// stats time (#17855). Guarded by syslogMu.
	syslogRetiredPending retiredPending
	localMu              sync.RWMutex
	localWriters         []*LocalLogWriter
	// localRetired and localRetiredPending fold counters of replaced event-mode
	// local log writers per path so exported counters survive commits (#19508).
	// Guarded by localMu.
	localRetired             auditLogAccumulator
	localRetiredPending      auditLogRetiredPending
	callbackMu               sync.RWMutex
	callbacks                []EventCallback
	zoneNamesMu              sync.RWMutex
	zoneNames                map[uint32]string // full u32 zone ID -> zone name
	zoneNames16              map[uint16]string // unambiguous low-16 wire zone ID -> zone name (#19248)
	policyNamesMu            sync.RWMutex
	policyNames              map[uint32]string // rule_id -> policy name
	policyNamesGeneration    uint64            // generation of the positional policy ID map
	policyNamesGenerationSet bool
	filterSyslogRoute        filterSyslogRoute // #6859; see filter_log_syslog_route.go
	ifNamesMu                sync.RWMutex
	ifNames                  map[uint32]string // ifindex -> interface name
	appNamesMu               sync.RWMutex
	appNames                 map[config.AssignedAppID]string // app_id -> application name
	sessionSeq               uint64                          // #4915: per-EVENT monotonic ordinal (EventSeq), NOT a session id
}

// NewEventReader creates a new event reader for the given event source.
func NewEventReader(source EventSource, buffer *EventBuffer) *EventReader {
	return &EventReader{
		source: source,
		buffer: buffer,
	}
}

// SetZoneNames updates the zone ID to name mapping (goroutine-safe).
//
// Frozen RT_FLOW wire frames carry only the low 16 bits of the u32
// config.StableZoneID (#16557). SetZoneNames snapshots the full u32 map
// (for ZoneName) and projects unambiguous entries onto zoneNames16 for
// resolveZoneName (#19248). Colliding low-16 IDs and >0xffff IDs whose
// low 16 bits are 0 are omitted so resolveZoneName fails closed to the
// numeric ID instead of misattributing durable RT_FLOW/syslog records.
func (er *EventReader) SetZoneNames(names map[uint32]string) {
	full, low16 := buildZoneNameMaps(names)
	er.zoneNamesMu.Lock()
	er.zoneNames = full
	er.zoneNames16 = low16
	er.zoneNamesMu.Unlock()
}

func (er *EventReader) resolveZoneName(id uint16) string {
	er.zoneNamesMu.RLock()
	name := er.zoneNames16[id]
	er.zoneNamesMu.RUnlock()
	if name != "" {
		return name
	}
	return fmt.Sprintf("%d", id)
}

func (er *EventReader) resolveZoneName32(id uint32) string {
	er.zoneNamesMu.RLock()
	name := er.zoneNames[id]
	er.zoneNamesMu.RUnlock()
	if name != "" {
		return name
	}
	return fmt.Sprintf("%d", id)
}

// SetPolicyNames updates the rule ID to policy name mapping (goroutine-safe).
// It marks the map as legacy/unversioned so stamped events cannot resolve
// against it.
func (er *EventReader) SetPolicyNames(names map[uint32]string) {
	er.policyNamesMu.Lock()
	er.policyNames = names
	er.policyNamesGeneration = 0
	er.policyNamesGenerationSet = false
	er.policyNamesMu.Unlock()
}

// SetPolicyNamesForGeneration publishes a policy name map and its positional
// ID generation atomically. Stamped events from any other generation are
// deliberately unattributed rather than named after a new policy at that ID.
func (er *EventReader) SetPolicyNamesForGeneration(generation uint64, names map[uint32]string) {
	er.policyNamesMu.Lock()
	er.policyNames = names
	er.policyNamesGenerationSet = true
	er.policyNamesGeneration = generation
	er.policyNamesMu.Unlock()
}

func (er *EventReader) resolvePolicyName(id uint32) string {
	// #3057: the implicit default-policy carries a reserved sentinel ID that can
	// never equal a real configured policy ID. Render it as the fixed
	// pseudo-policy name authoritatively (even before any policyNames map has
	// been published) so a default-deny/reject RT_FLOW record never aliases the
	// first configured policy (real ID 0).
	//
	// #6851/#4626: UnattributedPolicyID (0) is reserved for the same reason and
	// must be handled the SAME way, before the map lookup. This is the seventh
	// policy-name resolver and the one that matters most: RT_FLOW records are
	// written to syslog and shipped off-box to a collector, so a wrong
	// attribution here is DURABLE and lands in the record an auditor reads
	// later, not just in an interactive row an operator can re-run.
	//
	// The under-claim applies here as it does on the session surfaces: a real
	// policy whose id is 0 now renders `unattributed` on its own deny records.
	// That is the same tradeoff SessionPolicyName documents — the wire value is
	// genuinely ambiguous, and naming a specific rule on a host-inbound /
	// fabric / tunnel / older-peer record is the more dangerous of the two
	// errors. The numeric id remains in the record's own policy_id field.
	if name, ok := dataplane.ReservedPolicyName(id); ok {
		return name
	}
	er.policyNamesMu.RLock()
	name := er.policyNames[id]
	er.policyNamesMu.RUnlock()
	if name != "" {
		return name
	}
	return fmt.Sprintf("%d", id)
}

func (er *EventReader) resolvePolicyNameAtGeneration(id uint32, generation uint64) string {
	if name, ok := dataplane.ReservedPolicyName(id); ok {
		return name
	}
	er.policyNamesMu.RLock()
	if !er.policyNamesGenerationSet || er.policyNamesGeneration != generation {
		er.policyNamesMu.RUnlock()
		return dataplane.UnattributedPolicyName
	}
	name := er.policyNames[id]
	er.policyNamesMu.RUnlock()
	if name != "" {
		return name
	}
	return fmt.Sprintf("%d", id)
}

// SetIfNames updates the ifindex to interface name mapping (goroutine-safe).
func (er *EventReader) SetIfNames(names map[uint32]string) {
	er.ifNamesMu.Lock()
	er.ifNames = names
	er.ifNamesMu.Unlock()
}

// InterfaceName returns the current name for an ifindex, or empty when
// the index has not been resolved. It is used by daemon consumers that
// synthesize events from session deltas and need the same sampling scope
// as raw events.
func (er *EventReader) InterfaceName(ifindex uint32) string {
	if ifindex == 0 {
		return ""
	}
	er.ifNamesMu.RLock()
	name := er.ifNames[ifindex]
	er.ifNamesMu.RUnlock()
	return name
}

// SetAppNames updates the app ID to application name mapping (goroutine-safe).
func (er *EventReader) SetAppNames(names map[config.AssignedAppID]string) {
	er.appNamesMu.Lock()
	er.appNames = names
	er.appNamesMu.Unlock()
}

func (er *EventReader) resolveAppName(id config.AssignedAppID) string {
	if id == 0 {
		return "UNKNOWN"
	}
	er.appNamesMu.RLock()
	name := er.appNames[id]
	er.appNamesMu.RUnlock()
	if name != "" {
		return name
	}
	return "UNKNOWN"
}

// AddCallback registers a callback that will be invoked for every event.
// The raw byte slice is the original ring buffer sample data.
func (er *EventReader) AddCallback(cb EventCallback) {
	er.callbackMu.Lock()
	er.callbacks = append(er.callbacks, cb)
	er.callbackMu.Unlock()
}

// ClearCallbacks removes all registered callbacks.
func (er *EventReader) ClearCallbacks() {
	er.callbackMu.Lock()
	er.callbacks = nil
	er.callbackMu.Unlock()
}

// CallbackCount returns the number of registered callbacks. Used by the
// daemon flow-exporter reconcile tests to assert the once-registered
// indirection callback is never leaked across repeated reconciles
// (#2075).
func (er *EventReader) CallbackCount() int {
	er.callbackMu.RLock()
	n := len(er.callbacks)
	er.callbackMu.RUnlock()
	return n
}

// SetSyslogClients replaces the set of syslog clients (goroutine-safe).
// Clients that leave the set are folded into the retired drop accumulator
// (#16769) so their counters survive the rebuild; callers that close the
// superseded clients still do so, after this snapshot is taken.
func (er *EventReader) SetSyslogClients(clients []*SyslogClient) {
	er.syslogMu.Lock()
	old := er.syslogClients
	er.syslogClients = clients
	for _, c := range clients {
		// Reinstalled: counters read live; drop folded totals (#17855).
		er.syslogRetired.forgetClient(c)
		er.syslogRetiredPending.recordForget(c)
	}
	if len(old) > 0 {
		next := make(map[*SyslogClient]bool, len(clients))
		for _, c := range clients {
			next[c] = true
		}
		for _, c := range old {
			if !next[c] {
				er.syslogRetired.retire("security", c)
				er.syslogRetiredPending.record("security", c)
			}
		}
	}
	er.syslogMu.Unlock()
}

// SyslogClientCount reports how many syslog clients are currently installed
// (goroutine-safe). Observability/testability only — lets a caller confirm a
// teardown actually cleared the clients (e.g. a day-2 commit that removes all
// streams must not leave lingering clients forwarding to a deleted receiver).
func (er *EventReader) SyslogClientCount() int {
	er.syslogMu.RLock()
	defer er.syslogMu.RUnlock()
	return len(er.syslogClients)
}

// SyslogClients returns the currently installed syslog clients (goroutine-safe).
//
// #6829 F2: the sibling of SyslogClientCount, exposing the clients themselves
// rather than just how many. applySyslogConfig computes each stream's facility
// on one side of the client construction and assigns it on the other — the
// compute/assign split that silently drops a value — and a COUNT cannot observe
// which facility was installed. Deleting either half left the whole package
// green before this existed.
func (er *EventReader) SyslogClients() []*SyslogClient {
	er.syslogMu.RLock()
	defer er.syslogMu.RUnlock()
	return append([]*SyslogClient(nil), er.syslogClients...)
}

// LocalWriterCount reports how many local log writers are currently installed
// (goroutine-safe). Observability/testability only — lets a caller confirm that
// event mode installed a local writer (and that a stream-mode reload cleared
// it), e.g. an in-process CLI commit reaching event-mode parity with the daemon
// reconcile (#5738).
func (er *EventReader) LocalWriterCount() int {
	er.localMu.RLock()
	defer er.localMu.RUnlock()
	return len(er.localWriters)
}

// swapLocalWritersLocked replaces er.localWriters while deduplicating incoming
// pointers, forgetting any reinstalled writers, and retiring each distinct
// removed writer from a single counter snapshot into the cumulative local
// audit-log accumulator (#19508). Caller must hold er.localMu (write lock).
// Returns only the distinct writers that left the set.
func (er *EventReader) swapLocalWritersLocked(writers []*LocalLogWriter) []*LocalLogWriter {
	old := er.localWriters
	var dedup []*LocalLogWriter
	var next map[*LocalLogWriter]bool
	if len(writers) > 0 {
		dedup = make([]*LocalLogWriter, 0, len(writers))
		next = make(map[*LocalLogWriter]bool, len(writers))
		for _, w := range writers {
			if w == nil || next[w] {
				continue
			}
			next[w] = true
			dedup = append(dedup, w)
			er.localRetired.forgetWriter(w)
			er.localRetiredPending.recordForget(w)
		}
	}
	er.localWriters = dedup
	var removed []*LocalLogWriter
	if len(old) > 0 {
		seen := make(map[*LocalLogWriter]bool, len(old))
		for _, w := range old {
			if w == nil || next[w] || seen[w] {
				continue
			}
			seen[w] = true
			st := auditLogStatFromWriter(AuditLogSinkSecurityLog, w)
			er.localRetired.retireSnapshot(w, st)
			er.localRetiredPending.recordSnapshot(w, st)
			removed = append(removed, w)
		}
	}
	return removed
}

// SetLocalWriters replaces the set of local log writers (goroutine-safe).
// Writers leaving the set are folded into the retired audit-log accumulator so
// their counters survive the rebuild (#19508).
func (er *EventReader) SetLocalWriters(writers []*LocalLogWriter) {
	er.localMu.Lock()
	er.swapLocalWritersLocked(writers)
	er.localMu.Unlock()
}

// ReplaceLocalWriters atomically swaps local writers, folds retired counters,
// closes only the superseded writers outside localMu, and folds any post-retire
// drain deltas (#19508).
func (er *EventReader) ReplaceLocalWriters(writers []*LocalLogWriter) {
	er.localMu.Lock()
	removed := er.swapLocalWritersLocked(writers)
	er.localMu.Unlock()
	for _, w := range removed {
		_ = w.Close()
	}
	if len(removed) > 0 {
		er.localMu.Lock()
		er.localRetiredPending.foldInto(&er.localRetired)
		er.localMu.Unlock()
	}
}

// ReplaceSyslogClients atomically swaps syslog clients and closes old ones.
// Retired clients' drop counters are folded BEFORE Close (#16769): Close
// stops the event writer, whose discarded queue is counted into
// DroppedWrites, and folding first keeps those final counts.
func (er *EventReader) ReplaceSyslogClients(clients []*SyslogClient) {
	er.syslogMu.Lock()
	old := er.syslogClients
	er.syslogClients = clients
	for _, c := range clients {
		// Reinstalled: counters read live; drop folded totals (#17855).
		er.syslogRetired.forgetClient(c)
		er.syslogRetiredPending.recordForget(c)
	}
	if len(old) > 0 {
		next := make(map[*SyslogClient]bool, len(clients))
		for _, c := range clients {
			next[c] = true
		}
		for _, c := range old {
			if !next[c] {
				er.syslogRetired.retire("security", c)
				er.syslogRetiredPending.record("security", c)
			}
		}
	}
	er.syslogMu.Unlock()
	for _, c := range old {
		c.Close()
	}
}

// ForwardLogMsg sends a pre-formatted message to all configured syslog clients
// and local log writers. Used by the aggregation reporter.
//
// #16083: the syslog branch queues through the same bounded per-client
// writer as every slog record — the aggregation reporter's goroutine (and
// the shutdown final-flush join bounded by #6395) must not park on a
// blackholed collector for a write/dial timeout per line either. The local
// writers keep their synchronous Send: ForwardLogMsg's callers rely on the
// error aggregation (Debug below), and LocalLogWriter.Send is a local file
// write, not a collector stall.
func (er *EventReader) ForwardLogMsg(severity int, msg string) {
	er.syslogMu.RLock()
	clients := er.syslogClients
	er.syslogMu.RUnlock()
	for _, c := range clients {
		if c.ShouldSend(severity) {
			_ = c.SendFromEventReader(severity, msg)
		}
	}

	er.localMu.RLock()
	writers := er.localWriters
	er.localMu.RUnlock()
	for _, lw := range writers {
		// #14732: parity with the syslog-client loop above — the local
		// severity filter (incl. SeverityNone/SeverityEmergency sentinels)
		// applies to forwarded/aggregated messages too. ForwardLogMsg has
		// no event category, so the severity-only ShouldSend is the gate
		// (same as SyslogClient.ShouldSend used for clients here).
		if !lw.ShouldSend(severity) {
			continue
		}
		// #3478 M05: don't discard the aggregator's local-writer error.
		// LocalLogWriter.Send already counts the drop (DroppedWrites) and
		// emits a rate-limited WARN; surface it here at Debug so the
		// per-aggregation context is available without spamming the hot path.
		if err := lw.Send(severity, msg); err != nil {
			slog.Debug("aggregation report local log write failed", "err", err)
		}
	}
}

// Run starts reading events. It blocks until ctx is cancelled.
func (er *EventReader) Run(ctx context.Context) {
	if er.source == nil {
		slog.Warn("event source is nil, event reader not starting")
		return
	}

	slog.Info("event reader started")

	// Close the source when context is done
	go func() {
		<-ctx.Done()
		er.source.Close()
	}()

	for {
		data, err := er.source.ReadEvent()
		if err != nil {
			select {
			case <-ctx.Done():
				slog.Info("event reader stopped")
				return
			default:
				slog.Error("event source read error", "err", err)
				return
			}
		}

		if len(data) < rawEventWireSize {
			continue
		}

		er.logEvent(data)
	}
}

// ProcessRawEvent feeds an RT_FLOW-format event record through the
// same enrichment, buffering, callback, and syslog/local-log fanout path used
// by the eBPF ring-buffer reader. Userspace transports should call this rather
// than adding decoded records directly to EventBuffer.
func (er *EventReader) ProcessRawEvent(data []byte) bool {
	if len(data) < rawEventWireSize {
		return false
	}
	er.logEvent(data)
	return true
}

// eventTimeFromWire converts an on-wire RT_FLOW timestamp into the
// EventRecord.Time the logging path should record. The wire timestamp is an
// absolute Unix value in NANOSECONDS, emitted by the userspace-dp producer at
// the moment the forwarding decision was made (#2465/#2470). When it is
// present (nonzero) and fits an int64, use it so the logged record reflects
// DECISION time rather than receive time. A zero/absent timestamp (an
// old-format frame or a synthesized event) or one that would overflow int64
// falls back to time.Now(). This is the single source of truth shared by
// logEvent (the live ProcessRawEvent path) and DecodeRawEventRecord.
func eventTimeFromWire(wireTS uint64) time.Time {
	if wireTS > 0 && wireTS <= uint64(1<<63-1) {
		return time.Unix(0, int64(wireTS))
	}
	return time.Now()
}

const maxCreatedNanos = 999_999_999

var invalidCreatedNanos atomic.Uint64

// ClampCreatedNanos enforces the SESSION_CLOSE wire contract: CreatedNanos is
// a sub-second nanosecond remainder in [0, 999_999_999]. Malformed values are
// clamped to the last nanosecond of the second and counted so a corrupt or
// incompatible producer remains observable without poisoning exported times.
func ClampCreatedNanos(nanos uint32) uint32 {
	if nanos <= maxCreatedNanos {
		return nanos
	}
	invalidCreatedNanos.Add(1)
	return maxCreatedNanos
}

// InvalidCreatedNanos reports the process-lifetime count of out-of-range
// SESSION_CLOSE CreatedNanos values observed by the logging decoders and flow
// exporter.
func InvalidCreatedNanos() uint64 {
	return invalidCreatedNanos.Load()
}

// parseRawEvent is the single wire parser shared by the live logEvent path
// and DecodeRawEventRecord (#16127). It decodes the fixed 144-byte RT_FLOW
// frame by explicit offset (port byte order stays explicit) into evt, which
// the caller must have zeroed. Callers guarantee len(data) >=
// rawEventWireSize (Run, ProcessRawEvent and DecodeRawEventRecord all gate
// on it), so every fixed offset below is in bounds; the additive extended
// slots stay length-gated at their read sites.
//
// Unknown-address-family policy (#16127): REJECT. Only addrFamilyInet (2)
// and addrFamilyInet6 (10) — the only families either producer emits — are
// accepted. Any other family byte returns false, so the live path drops the
// frame exactly as DecodeRawEventRecord rejects it, instead of the former
// live-only fallback that rendered a non-v6 frame as IPv4. Pin:
// TestRawEventFamilyPolicy16127.
//
// The parse itself allocates nothing: evt is filled in place and the
// address strings are formatted by formatRawEventAddrs, also shared.
func parseRawEvent(data []byte, evt *rawEvent) bool {
	evt.Timestamp = binary.LittleEndian.Uint64(data[0:8])
	copy(evt.SrcIP[:], data[8:24])
	copy(evt.DstIP[:], data[24:40])
	evt.SrcPort = binary.BigEndian.Uint16(data[40:42])
	evt.DstPort = binary.BigEndian.Uint16(data[42:44])
	evt.PolicyID = binary.LittleEndian.Uint32(data[44:48])
	evt.IngressZone = binary.LittleEndian.Uint16(data[48:50])
	evt.EgressZone = binary.LittleEndian.Uint16(data[50:52])
	evt.EventType = data[52]
	evt.Protocol = data[53]
	evt.Action = data[54]
	evt.AddrFamily = data[55]
	if evt.AddrFamily != addrFamilyInet && evt.AddrFamily != addrFamilyInet6 {
		return false
	}
	evt.SessionPackets = binary.LittleEndian.Uint64(data[56:64])
	evt.SessionBytes = binary.LittleEndian.Uint64(data[64:72])
	copy(evt.NATSrcIP[:], data[72:88])
	copy(evt.NATDstIP[:], data[88:104])
	evt.NATSrcPort = binary.BigEndian.Uint16(data[104:106])
	evt.NATDstPort = binary.BigEndian.Uint16(data[106:108])
	evt.Created = binary.LittleEndian.Uint32(data[108:112])
	evt.RevPackets = binary.LittleEndian.Uint64(data[112:120])
	evt.RevBytes = binary.LittleEndian.Uint64(data[120:128])
	evt.IngressIfindex = binary.LittleEndian.Uint32(data[128:132])
	evt.AppID = config.AssignedAppID(binary.LittleEndian.Uint16(data[132:134]))
	evt.CloseReason = data[134]
	evt.LogSyslog = data[rawEventLogSyslogOffset]
	evt.PolicyIDClose = binary.LittleEndian.Uint32(data[rawEventPolicyCloseOffset : rawEventPolicyCloseOffset+4])
	return true
}

// formatRawEventAddrs renders the source/destination and NAT address:port
// strings for a parsed event. Shared by logEvent and DecodeRawEventRecord
// so the two paths can never diverge on family rendering (#16127);
// parseRawEvent has already rejected any family other than Inet/Inet6.
func formatRawEventAddrs(evt *rawEvent) (srcStr, dstStr, natSrcStr, natDstStr string) {
	if evt.AddrFamily == addrFamilyInet6 {
		srcStr = fmt.Sprintf("[%s]:%d", net.IP(evt.SrcIP[:]), evt.SrcPort)
		dstStr = fmt.Sprintf("[%s]:%d", net.IP(evt.DstIP[:]), evt.DstPort)
		natSrcStr = formatNATAddr12890(evt.NATSrcIP, true, evt.NATSrcPort)
		natDstStr = formatNATAddr12890(evt.NATDstIP, true, evt.NATDstPort)
		return srcStr, dstStr, natSrcStr, natDstStr
	}
	srcStr = fmt.Sprintf("%s:%d", net.IP(evt.SrcIP[:4]), evt.SrcPort)
	dstStr = fmt.Sprintf("%s:%d", net.IP(evt.DstIP[:4]), evt.DstPort)
	natSrcStr = formatNATAddr12890(evt.NATSrcIP, false, evt.NATSrcPort)
	natDstStr = formatNATAddr12890(evt.NATDstIP, false, evt.NATDstPort)
	return srcStr, dstStr, natSrcStr, natDstStr
}

// ValidRawEvent reports whether data is a decodable RT_FLOW frame:
// at least the fixed wire size and an address family parseRawEvent
// accepts. It is the cheap validity gate for callers that only need
// to know a frame is well-formed before handing the raw bytes on
// (#17065); it builds no EventRecord and allocates nothing.
func ValidRawEvent(data []byte) bool {
	if len(data) < rawEventWireSize {
		return false
	}
	var evt rawEvent
	return parseRawEvent(data, &evt)
}

// mapRawEvent is the single wire->EventRecord field mapper (#17065),
// consumed by both the live logEvent path and DecodeRawEventRecord.
// It holds every wire-derived rule: event-type gating, the
// #2853/#3056 slot reuse on SESSION_CLOSE, the [144:152] extended
// block, and the #4915 session id. It does NOT resolve names
// (zone/iface/app/policy), stamp EventSeq/ElapsedTime, or apply the
// live SessionID ordinal fallback — those are live-only enrichments
// logEvent applies as explicit post-steps. Keeping every
// `rec.<field> =` wire rule here means a future RT_FLOW field change
// is one edit; the parity pin is TestMapRawEventParity17065.
//
// policyDenyStamped must be the caller's policyDenyConfigGeneration
// verdict for data (the stamped-deny RuleID/PolicyName rules differ
// from the unstamped slot reads). On a SESSION_CLOSE the returned
// record's PolicyID is the admitting policy from [136:140]; callers
// that still need the raw [44:48] slot must read evt.PolicyID before
// relying on the record (logEvent zeroes evt.PolicyID, preserving
// its pre-unification binary-record behaviour).
func mapRawEvent(evt *rawEvent, data []byte, policyDenyStamped bool) EventRecord {
	srcStr, dstStr, natSrcStr, natDstStr := formatRawEventAddrs(evt)
	// Build EventRecord. #2511: honor the on-wire decision-time stamp via
	// the shared eventTimeFromWire guard (falls back to time.Now() when
	// absent) so both entry points record the same DECISION time.
	rec := EventRecord{
		Time:            eventTimeFromWire(evt.Timestamp),
		Type:            eventTypeName(evt.EventType),
		SrcAddr:         srcStr,
		DstAddr:         dstStr,
		Protocol:        protoName(evt.Protocol),
		ProtocolNum:     evt.Protocol,
		Action:          recordActionName(evt.EventType, evt.Action),
		PolicyID:        evt.PolicyID,
		InZone:          evt.IngressZone,
		OutZone:         evt.EgressZone,
		NATSrcAddr:      natSrcStr,
		NATDstAddr:      natDstStr,
		RevSessionPkts:  evt.RevPackets,
		RevSessionBytes: evt.RevBytes,
		AppID:           uint16(evt.AppID),
		IngressIfindex:  evt.IngressIfindex,
		CloseReason:     closeReasonName(evt.CloseReason),
		// #2465/#16127: carry the absolute session-creation Unix seconds
		// from [108:112] on every frame. A zero value is unknown (old
		// frame / synthesized close); exporters preserve that uncertainty.
		Created: evt.Created,
	}
	if evt.EventType == eventTypeSessionClose {
		rec.SessionPkts = evt.SessionPackets
		rec.SessionBytes = evt.SessionBytes
		// #2853: the [44:48] policy_id slot is repurposed on a SESSION_CLOSE
		// frame to carry the creation instant's sub-second nanosecond
		// remainder. Reinterpret it as CreatedNanos so the flow exporters
		// keep millisecond StartTime resolution.
		rec.CreatedNanos = ClampCreatedNanos(evt.PolicyID)
		// #3056: the admitting policy ID rides the trailing [136:140] slot
		// on a SESSION_CLOSE (because #2853 took [44:48]).
		rec.PolicyID = evt.PolicyIDClose
	}
	if evt.EventType == eventTypeScreenDrop {
		rec.ScreenCheck = screenFlagName(evt.PolicyID)
	}
	if evt.EventType != eventTypeSessionClose {
		if policyDenyStamped {
			rec.RuleID = evt.PolicyID
		} else {
			rec.RuleID = binary.LittleEndian.Uint32(data[56:60])
			rec.TermID = binary.LittleEndian.Uint32(data[60:64])
		}
		rec.OwnerRGID = int16(binary.LittleEndian.Uint16(data[64:66]))
		if evt.EventType == eventTypeFilterLog && evt.CloseReason != 0 {
			rec.Reason = filterLogSourceName(evt.CloseReason)
		} else if evt.CloseReason != closeReasonNone {
			rec.Reason = closeReasonName(evt.CloseReason)
		}
	}
	// #2749/#16303: the class-of-service / interface-attribution block
	// rides the additive [144:152] slots. Read ToS/flags/egress from the
	// wire on session frames that actually carry the extended length
	// (close always; create since #16303 stamps its egress ifindex
	// there — its [144:148] bytes are 0 on real producer frames, so
	// reading them is the explicit #17065 decision and changes nothing
	// observable today), so a short legacy frame leaves the fields at
	// their 0 ("unknown") default.
	if (evt.EventType == eventTypeSessionClose || evt.EventType == eventTypeSessionOpen) && len(data) >= rawEventExtSize {
		rec.TOS = data[rawEventTOSOffset]
		rec.TCPControlBits = data[rawEventTCPBitOffset]
		rec.EgressIfindex = binary.LittleEndian.Uint32(
			data[rawEventEgressOffset : rawEventEgressOffset+4])
	}
	if evt.EventType == eventTypePolicyDeny && policyDenyStamped {
		if name, ok := dataplane.ReservedPolicyName(evt.PolicyID); ok {
			rec.PolicyName = name
		} else {
			rec.PolicyName = dataplane.UnattributedPolicyName
		}
	}
	// #4915: the dataplane's stable session id rides the additive
	// [152:160] slot on a SESSION_CREATE / SESSION_CLOSE frame. Read it
	// ONLY when the frame carries the extended length AND only on a
	// session frame, so a short legacy frame or a non-session event
	// leaves SessionID at its 0 ("unknown") default. The live path
	// applies its ordinal fallback as a post-step.
	if (evt.EventType == eventTypeSessionOpen || evt.EventType == eventTypeSessionClose) &&
		len(data) >= rawEventSessionIDSize {
		rec.SessionID = binary.LittleEndian.Uint64(
			data[rawEventSessionIDOffset : rawEventSessionIDOffset+8])
	}
	return rec
}

// logEvent decodes one validated RT_FLOW wire frame, enriches it with live
// names and sequence numbers, and fans it out to EventBuffer, registered
// callbacks, Debug-only diagnostic slog (#19376), security-log syslog
// clients, and event-mode local writers.
func (er *EventReader) logEvent(data []byte) {
	var evt rawEvent
	if !parseRawEvent(data, &evt) {
		// #16127: unknown address family — drop, matching
		// DecodeRawEventRecord (see parseRawEvent).
		return
	}
	policyGeneration, policyNameStamped := policyNameConfigGeneration(data)
	policyDenyStamped := evt.EventType == eventTypePolicyDeny && policyNameStamped
	filterGeneration, filterGenerationStamped := filterLogConfigGeneration(data)

	// #17065: every wire-derived field comes from the single mapper
	// shared with DecodeRawEventRecord. What remains below is live-only
	// enrichment as explicit post-steps: name resolution, ElapsedTime,
	// EventSeq, and the SessionID ordinal fallback.
	eventName := eventTypeName(evt.EventType)
	// #7531: empty for a lifecycle event, whose action byte is intentionally 0.
	actionStr := recordActionName(evt.EventType, evt.Action)
	protoStr := protoName(evt.Protocol)
	rec := mapRawEvent(&evt, data, policyDenyStamped)
	srcStr, dstStr := rec.SrcAddr, rec.DstAddr
	rec.InZoneName = er.resolveZoneName(evt.IngressZone)
	rec.OutZoneName = er.resolveZoneName(evt.EgressZone)
	rec.IngressIface = er.InterfaceName(evt.IngressIfindex)
	rec.AppName = er.resolveAppName(evt.AppID)
	if (evt.EventType == eventTypeSessionClose || evt.EventType == eventTypeSessionOpen) && len(data) >= rawEventExtSize {
		rec.EgressIface = er.InterfaceName(rec.EgressIfindex)
	}
	closeReasonCode := evt.CloseReason
	if evt.EventType == eventTypeSessionClose {
		// #2853/#3056: evt.PolicyID held the created-subsec-nanos slot;
		// zero it so the binary record and slog paths keep reading the
		// admitting policy from rec.PolicyID (see formatBinaryRecord).
		evt.PolicyID = 0
		// Compute elapsed time from session creation (live-only).
		if evt.Created > 0 {
			nowSec := uint32(evt.Timestamp / 1000000000)
			if nowSec > evt.Created {
				rec.ElapsedTime = nowSec - evt.Created
			}
		}
	}

	// Resolve policy name (skip for screen drops which repurpose policy_id).
	// #3056: read rec.PolicyID, not evt.PolicyID — they match for every
	// non-close frame, but on a SESSION_CLOSE evt.PolicyID was zeroed (it held
	// the #2853 created-subsec-nanos) and rec.PolicyID now carries the admitting
	// policy ID from the trailing [136:140] slot, so the close record resolves
	// the admitting policy name instead of policy 0.
	if evt.EventType != eventTypeScreenDrop {
		if policyNameStamped {
			rec.PolicyName = er.resolvePolicyNameAtGeneration(rec.PolicyID, policyGeneration)
		} else {
			rec.PolicyName = er.resolvePolicyName(rec.PolicyID)
		}
	}

	// #4915 live post-step: stamp the per-EVENT monotonic ordinal into
	// EventSeq (it increments on every event, session or not). When the
	// single mapper left SessionID at 0 — a non-session event
	// (deny/screen/filter) or a short legacy session frame from a
	// pre-#4915 helper (len < 160) — fall SessionID back to that
	// ordinal, byte-identical to the pre-#4915 behavior. An extended
	// session frame keeps the stable wire id mapRawEvent decoded.
	rec.EventSeq = atomic.AddUint64(&er.sessionSeq, 1)
	if rec.SessionID == 0 {
		rec.SessionID = rec.EventSeq
	}

	// #2508/#15946: per-policy RT_FLOW SYSLOG gate. The userspace-dp
	// SESSION_CREATE/SESSION_CLOSE frames carry a "should-log-to-syslog"
	// bit in the final payload byte: it is set ONLY when the admitting
	// policy was configured with `then log session-init`/`session-close`.
	// When the bit is clear, suppress the human-facing log consumers
	// (security-log buffer, slog, syslog clients, local event writers) but
	// STILL run the registered callbacks below — the global NetFlow/IPFIX
	// exporters (#2460/#15946) account every close and consume every
	// open (tracker/sampling) regardless. For every other event type the
	// byte is 0 and this gate never fires (those frames are
	// unconditionally logged); since #15946 the helper emits a
	// SESSION_CREATE for every fresh admission, so a create that reaches
	// here may have the bit clear (flowexport-only open).
	//
	// This gate is SCOPED to the userspace-dp event-stream path
	// (`er.source == nil`, i.e. records fed via ProcessRawEvent) — the ONLY
	// producer that sets the per-policy log bit. A source-based EventReader
	// (`er.source != nil`, the kernel/ring-buffer reader created at
	// pkg/daemon/daemon_run.go) does NOT carry the per-policy bit (the byte
	// defaults to 0), so it must NEVER be gated by this check or its session
	// logs would be unconditionally suppressed.
	suppressSyslogLog := false
	if er.source == nil &&
		(evt.EventType == eventTypeSessionClose || evt.EventType == eventTypeSessionOpen) &&
		len(data) > rawEventLogSyslogOffset &&
		data[rawEventLogSyslogOffset] == 0 {
		suppressSyslogLog = true
	}

	// Store in buffer
	if er.buffer != nil && !suppressSyslogLog {
		er.buffer.Add(rec)
	}

	// Invoke registered callbacks
	er.callbackMu.RLock()
	cbs := er.callbacks
	er.callbackMu.RUnlock()
	for _, cb := range cbs {
		cb(rec, data)
	}

	// #2508: the registered callbacks (NetFlow/IPFIX, #2460) have now seen
	// the event. When the per-policy SYSLOG gate is closed, stop here so the
	// human-facing log consumers (slog, syslog clients, local event writers)
	// never emit a per-policy RT_FLOW record the operator did not request.
	if suppressSyslogLog {
		return
	}

	// #14612: decide the #6859 filter-term gate BEFORE emitting the slog
	// line so the suppress-system-syslog marker withholds remote forwarding
	// to `system syslog host` clients for `then log`-only FILTER_LOG hits
	// when Debug logging is enabled.
	filterLogSyslogAllowed := evt.EventType != eventTypeFilterLog ||
		er.filterSyslogRoute.allowsAtGeneration(rec.RuleID, rec.TermID, filterGeneration, filterGenerationStamped)

	// #19376: dataplane firewall events already fan out to EventBuffer,
	// callbacks, security log stream clients, and local event-mode writers.
	// Emitting one slog.Info line per event synchronously on the shared
	// EventStream reader goroutine drove ~1000 lines/s to stderr/journald
	// (risking journald rate-limit suppression of real daemon WARN/ERROR
	// logs and blocking HA session deltas on base-handler I/O) and flooded
	// `system syslog host` queues (plus per-event runtime.Stack via
	// fromSyslogWriter). Emit only at slog.LevelDebug and skip all
	// formatting and dispatch when Debug is not enabled.
	logCtx := eventReaderSlogContextFor(!filterLogSyslogAllowed)
	if logger := slog.Default(); logger.Enabled(logCtx, slog.LevelDebug) {
		logFirewallEventDebug(logger, logCtx, &evt, &rec, eventName, srcStr, dstStr, protoStr, actionStr)
	}

	// Forward to syslog clients. #6859: a FILTER_LOG event reaches them only if
	// its term carried `then syslog`; FILTER_LOG alone is gated, and the gate
	// sits HERE (after the buffer callbacks, before the local writers) for the
	// reasons in filter_log_syslog_route.go. #14612: the same decision
	// (filterLogSyslogAllowed, computed before the slog line above) also
	// withholds the slog copy from the `system syslog host` clients.
	er.syslogMu.RLock()
	clients := er.syslogClients
	er.syslogMu.RUnlock()

	if !filterLogSyslogAllowed {
		clients = nil
	}

	if len(clients) > 0 {
		severity := eventSeverity(evt.EventType, evt.Action)
		catBit := eventCategory(evt.EventType)
		// Formatting stays shared per event, but each client's queue owns the
		// transport write; this reader must never wait on a remote collector.
		var stdMsg, structMsg string
		var binMsg []byte
		for _, c := range clients {
			if !c.ShouldSendEvent(severity, catBit) {
				continue
			}
			if c.Format == "binary" {
				if binMsg == nil {
					binMsg = formatBinaryRecord(&evt, &rec, severity, closeReasonCode)
				}
				_ = c.SendBinaryFromEventReader(binMsg)
				continue
			}
			var msg string
			if c.Format == "structured" || c.Format == "sd-syslog" {
				// sd-syslog carries the structured body so Send can decompose
				// it into APP-NAME/MSGID/SD (#14611); structured carries it
				// as the RFC 3164 MSG.
				if structMsg == "" {
					structMsg = formatStructuredMsg(rec, evt.Protocol)
				}
				msg = structMsg
			} else {
				if stdMsg == "" {
					stdMsg = formatSyslogMsg(rec)
				}
				msg = stdMsg
			}
			_ = c.SendFromEventReaderAt(rec.Time, severity, msg)
		}
	}

	// Forward to local log writers (event mode)
	er.localMu.RLock()
	localWriters := er.localWriters
	er.localMu.RUnlock()

	if len(localWriters) > 0 {
		severity := eventSeverity(evt.EventType, evt.Action)
		catBit := eventCategory(evt.EventType)
		// Cache formatted bodies lazily per format type, mirroring the syslog
		// fanout above. #3409: the event-mode local writer now honors all four
		// formats instead of branching on `binary` and writing standard text
		// for everything else (which silently no-op'd structured / sd-syslog).
		var stdMsg, structMsg string
		var localBinMsg []byte
		for _, lw := range localWriters {
			if !lw.ShouldSendEvent(severity, catBit) {
				continue
			}
			if lw.Format == "binary" {
				if localBinMsg == nil {
					localBinMsg = formatBinaryRecord(&evt, &rec, severity, closeReasonCode)
				}
				// #14999 (D40-05): do NOT call synchronous SendBinary here.
				// This is the EventStream reader goroutine (HA session sync,
				// ISSU drain, full-resync); SendBinary's file.Write plus
				// inline rotate() parks all of them under disk distress —
				// the stall #9025 removed for the text branch below but
				// left on this binary branch. Hand off; a refusal means
				// the record was dropped and counted (#3478).
				if !lw.SendBinaryFromEventReader(localBinMsg) {
					slog.Debug("local log binary write dropped (queue full or writer retired)")
				}
				continue
			}
			// Body selection matches the syslog fanout: `structured` and
			// `sd-syslog` emit the Junos RT_FLOW structured body (sd-syslog
			// is decomposed into APP-NAME/MSGID/SD by LocalLogWriter.Send,
			// #14611); the standard default uses the RFC 3164 body.
			var msg string
			if lw.Format == "structured" || lw.Format == "sd-syslog" {
				if structMsg == "" {
					structMsg = formatStructuredMsg(rec, evt.Protocol)
				}
				msg = structMsg
			} else {
				if stdMsg == "" {
					stdMsg = formatSyslogMsg(rec)
				}
				msg = stdMsg
			}
			// #9025: this is the EVENT READER goroutine, which also carries HA
			// session sync (EventTypeSessionOpen/Update/Close), the ISSU drain
			// signal and full-resync. A synchronous WriteString on a raw
			// *os.File — plus an inline rotate() when the cap trips — parks all
			// of them under disk distress. Hand off instead; a refusal means the
			// line was dropped and counted (#3478's observable).
			if !lw.SendFromEventReaderAt(rec.Time, severity, msg) {
				slog.Debug("local log write dropped (queue full or writer retired)")
			}
		}
	}
}

// logFirewallEventDebug emits the per-event diagnostic "firewall event" slog
// record at slog.LevelDebug (#19376). Callers must check logger.Enabled(ctx,
// slog.LevelDebug) first so the EventStream reader avoids zone-fallback
// formatting and attribute allocation at default LevelInfo.
func logFirewallEventDebug(
	logger *slog.Logger,
	ctx context.Context,
	evt *rawEvent,
	rec *EventRecord,
	eventName, srcStr, dstStr, protoStr, actionStr string,
) {
	inZone := rec.InZoneName
	if inZone == "" {
		inZone = fmt.Sprintf("%d", evt.IngressZone)
	}
	outZone := rec.OutZoneName
	if outZone == "" {
		outZone = fmt.Sprintf("%d", evt.EgressZone)
	}
	if evt.EventType == eventTypeSessionClose {
		// #4796: rec.PolicyID carries the admitting policy from [136:140]
		// (#3056); evt.PolicyID was zeroed (#2853). #4914: omit action on
		// a close (wire byte 0 renders "deny") and carry CloseReason.
		logger.LogAttrs(ctx, slog.LevelDebug, "firewall event",
			slog.String("type", eventName),
			slog.String("src", srcStr),
			slog.String("dst", dstStr),
			slog.String("proto", protoStr),
			slog.Uint64("policy_id", uint64(rec.PolicyID)),
			slog.String("reason", rec.CloseReason),
			slog.String("ingress_zone", inZone),
			slog.String("egress_zone", outZone),
			slog.Uint64("session_packets", rec.SessionPkts),
			slog.Uint64("session_bytes", rec.SessionBytes))
		return
	}
	if evt.EventType == eventTypeScreenDrop {
		logger.LogAttrs(ctx, slog.LevelDebug, "firewall event",
			slog.String("type", eventName),
			slog.String("screen_check", rec.ScreenCheck),
			slog.String("src", srcStr),
			slog.String("dst", dstStr),
			slog.String("proto", protoStr),
			slog.String("action", actionStr),
			slog.String("ingress_zone", inZone))
		return
	}
	logger.LogAttrs(ctx, slog.LevelDebug, "firewall event",
		slog.String("type", eventName),
		slog.String("src", srcStr),
		slog.String("dst", dstStr),
		slog.String("proto", protoStr),
		slog.String("action", actionStr),
		slog.Uint64("policy_id", uint64(evt.PolicyID)),
		slog.String("ingress_zone", inZone),
		slog.String("egress_zone", outZone))
}

// DecodeRawEventRecord decodes the fixed RT_FLOW event wire shape
// used by the eBPF ring buffer and by the userspace event-stream adapter.
// It is decode-only; transports that need EventBuffer, callback, local-log,
// and syslog fanout must call EventReader.ProcessRawEvent instead.

// formatNATAddr12890 renders one 16-byte NAT slot. The wire writes an
// IPv4 rewrite left-aligned into the slot regardless of the flow's
// family (#12890), so a NAT64 record (v6 flow, v4 NAT) must not be
// rendered as a 16-byte IPv6 address; symmetrically a v6 NAT address
// under a v4 flow renders as IPv6. The tail-zero / tail-nonzero shape
// is the only discriminator the payload carries.
func formatNATAddr12890(slot [16]byte, flowV6 bool, port uint16) string {
	zeroTail := true
	for _, b := range slot[4:] {
		if b != 0 {
			zeroTail = false
			break
		}
	}
	zeroHead := slot[0] == 0 && slot[1] == 0 && slot[2] == 0 && slot[3] == 0
	switch {
	case flowV6 && zeroTail && !zeroHead:
		return fmt.Sprintf("%s:%d", net.IP(slot[:4]), port)
	case !flowV6 && !zeroTail:
		return fmt.Sprintf("[%s]:%d", net.IP(slot[:]), port)
	case flowV6:
		return fmt.Sprintf("[%s]:%d", net.IP(slot[:]), port)
	default:
		return fmt.Sprintf("%s:%d", net.IP(slot[:4]), port)
	}
}

// DecodeRawEventRecord decodes one RT_FLOW frame via the single
// mapper (#17065): parse plus mapRawEvent, with no live-only
// enrichment (names, EventSeq, ElapsedTime, SessionID fallback stay
// 0/empty). Callers that only need a validity verdict should use
// ValidRawEvent instead of paying for a record they discard.
func DecodeRawEventRecord(data []byte) (EventRecord, bool) {
	if len(data) < rawEventWireSize {
		return EventRecord{}, false
	}
	var evt rawEvent
	if !parseRawEvent(data, &evt) {
		// #16127: unknown address family rejected (see parseRawEvent);
		// the live logEvent path drops the same frames.
		return EventRecord{}, false
	}
	_, policyDenyStamped := policyDenyConfigGeneration(data)
	return mapRawEvent(&evt, data, policyDenyStamped), true
}

// eventCategory maps event types to category bitmask values.
func eventCategory(eventType uint8) uint8 {
	switch eventType {
	case eventTypeSessionOpen, eventTypeSessionClose:
		return CategorySession
	case eventTypePolicyDeny:
		return CategoryPolicy
	case eventTypeScreenDrop:
		return CategoryScreen
	case eventTypeFilterLog:
		return CategoryFirewall
	default:
		return CategoryAll // unknown events pass all category filters
	}
}

// eventSeverity maps event types to syslog severity levels.
//
// A screen event must be classified by BOTH type and action (#2298): the
// scan-table-pressure saturation alarm (#2234) is emitted as a screen event
// with action=PERMIT — the packet still forwards, it is an informational
// alarm, not a drop. Logging it at SyslogError is contradictory and would
// page drop-severity alerts. Such an alarm is surfaced at SyslogNotice; only
// a screen event that actually dropped (action=DENY/REJECT) stays at
// SyslogError.
func eventSeverity(eventType, action uint8) int {
	switch eventType {
	case eventTypeScreenDrop:
		if action == actionPermit {
			return SyslogNotice
		}
		return SyslogError
	case eventTypePolicyDeny:
		return SyslogWarning
	case eventTypeFilterLog:
		return SyslogInfo
	default:
		return SyslogInfo
	}
}

func eventTypeName(t uint8) string {
	switch t {
	case eventTypeSessionOpen:
		return "SESSION_OPEN"
	case eventTypeSessionClose:
		return "SESSION_CLOSE"
	case eventTypePolicyDeny:
		return "POLICY_DENY"
	case eventTypeScreenDrop:
		return "SCREEN_DROP"
	case eventTypeFilterLog:
		return "FILTER_LOG"
	default:
		return fmt.Sprintf("UNKNOWN(%d)", t)
	}
}

func filterLogSourceName(reason uint8) string {
	switch reason {
	case 1:
		return "pbr"
	case 2:
		return "input"
	case 3:
		return "output"
	case 4:
		return "cached-output"
	case 5:
		return "lo0"
	default:
		return fmt.Sprintf("unknown(%d)", reason)
	}
}

func actionName(a uint8) string {
	switch a {
	case actionPermit:
		return "permit"
	case actionDeny:
		return "deny"
	case actionReject:
		return "reject"
	default:
		return fmt.Sprintf("unknown(%d)", a)
	}
}

// protoName renders an IP protocol number for the security event log (RT_FLOW /
// ring buffer surface). The named protocol SET is owned by appid.ProtocolName
// (the #2949/#3037 SSOT shared with REST, gRPC, and the app-id catalog) so
// GRE/ESP/IPIP/IPv6 sessions display named (gre/esp/ipip/ipv6) instead of
// numeric, matching the other operator surfaces (#3040). Casing is an
// event-log-local concern: this surface has always rendered upper-case
// (TCP/UDP/ICMP/ICMPv6), so the canonical lowercase name is upper-cased here.
// ICMPv6 keeps its mixed-case spelling to match the historical rendering (the
// trace-filter contract test asserts "ICMPv6"). Unknown protocols fall back to
// the numeric form the old 4-protocol helper used.
func protoName(p uint8) string {
	name := appid.ProtocolName(p)
	if name == "" {
		return fmt.Sprintf("%d", p)
	}
	if p == protoICMPv6 {
		return "ICMPv6"
	}
	return strings.ToUpper(name)
}

func screenFlagName(flag uint32) string {
	if name, ok := screenFlagNames[flag]; ok {
		return name
	}
	return fmt.Sprintf("screen(0x%x)", flag)
}

// Binary log format constants.
const (
	binaryLogMagicHi    = 0xBF
	binaryLogMagicLo    = 0x52
	binaryLogVersion    = 1
	binaryLogHeaderSize = 143 // fixed portion before variable-length strings
)

// formatBinaryRecord encodes an event into a compact binary log record.
//
// Wire format:
//
//	Fixed header (143 bytes):
//	  [0:2]     Magic 0xBF52 (big-endian)
//	  [2]       Version (1)
//	  [3:5]     Total record length (uint16 big-endian, includes header)
//	  [5]       EventType
//	  [6]       Protocol number
//	  [7]       Action (0=deny, 1=permit, 2=reject, 255=n/a for a
//	            SESSION_CLOSE, which carries no forwarding decision)
//	  [8]       AddrFamily (2=IPv4, 10=IPv6)
//	  [9]       Severity (syslog level)
//	  [10:18]   Timestamp (uint64 LE, Unix nanoseconds)
//	  [18:34]   SrcIP [16]byte
//	  [34:50]   DstIP [16]byte
//	  [50:52]   SrcPort (big-endian)
//	  [52:54]   DstPort (big-endian)
//	  [54:58]   PolicyID (LE)
//	  [58:60]   IngressZone ID (LE)
//	  [60:62]   EgressZone ID (LE)
//	  [62:78]   NATSrcIP [16]byte
//	  [78:94]   NATDstIP [16]byte
//	  [94:96]   NATSrcPort (big-endian)
//	  [96:98]   NATDstPort (big-endian)
//	  [98:106]  SessionPkts (LE)
//	  [106:114] SessionBytes (LE)
//	  [114:122] RevSessionPkts (LE)
//	  [122:130] RevSessionBytes (LE)
//	  [130:134] ElapsedTime seconds (LE)
//	  [134:142] SessionID (LE)
//	  [142]     CloseReason code
//	Variable section (uint8 length + UTF-8 bytes each):
//	  InZoneName, OutZoneName, PolicyName, AppName, IngressIface
func formatBinaryRecord(evt *rawEvent, rec *EventRecord, severity int, closeReason uint8) []byte {
	inZone := truncStr(rec.InZoneName, 255)
	outZone := truncStr(rec.OutZoneName, 255)
	policyName := truncStr(rec.PolicyName, 255)
	appName := truncStr(rec.AppName, 255)
	iface := truncStr(rec.IngressIface, 255)

	varLen := 5 + len(inZone) + len(outZone) + len(policyName) + len(appName) + len(iface)
	totalLen := binaryLogHeaderSize + varLen

	buf := make([]byte, totalLen)

	// Magic (big-endian)
	buf[0] = binaryLogMagicHi
	buf[1] = binaryLogMagicLo
	// Version
	buf[2] = binaryLogVersion
	// Total record length (big-endian)
	binary.BigEndian.PutUint16(buf[3:5], uint16(totalLen))
	// Event fields
	buf[5] = evt.EventType
	buf[6] = evt.Protocol
	// #4914 / #7531: a lifecycle event carries no forwarding decision — its
	// wire action byte is intentionally 0, which as a raw actionDeny would tell
	// a binary forensic consumer that a normal session open or termination was
	// a drop. Flag it "not applicable" so tooling does not attribute either to
	// a deny. Every other event type keeps its real action byte.
	//
	// #4914 covered only SESSION_CLOSE. SESSION_OPEN's byte is 0 for the same
	// stated reason (the producer says so at the write site), so a binary
	// consumer read every session CREATE as a deny too — the more misleading
	// half, because a "deny" on a create looks like a blocked connection
	// attempt rather than an established one.
	if !eventCarriesForwardingAction(evt.EventType) {
		buf[7] = actionNotApplicable
	} else {
		buf[7] = evt.Action
	}
	buf[8] = evt.AddrFamily
	buf[9] = uint8(severity)
	// Timestamp
	binary.LittleEndian.PutUint64(buf[10:18], uint64(rec.Time.UnixNano()))
	// IPs (raw bytes, network order)
	copy(buf[18:34], evt.SrcIP[:])
	copy(buf[34:50], evt.DstIP[:])
	// Ports (big-endian, as parsed from BPF)
	binary.BigEndian.PutUint16(buf[50:52], evt.SrcPort)
	binary.BigEndian.PutUint16(buf[52:54], evt.DstPort)
	// PolicyID. #4914: encode rec.PolicyID, not evt.PolicyID. They match for
	// every non-close frame, but on a SESSION_CLOSE evt.PolicyID was zeroed by
	// logEvent (#2853 repurposes the [44:48] slot for the created-subsec-nanos)
	// and only rec.PolicyID carries the admitting policy from the trailing
	// [136:140] slot (#3056). Encoding evt.PolicyID stamped policy_id=0 on every
	// binary session-close record; rec.PolicyID matches the resolved PolicyName
	// and the standard/structured RT_FLOW_SESSION_CLOSE lines.
	binary.LittleEndian.PutUint32(buf[54:58], rec.PolicyID)
	// Zone IDs
	binary.LittleEndian.PutUint16(buf[58:60], evt.IngressZone)
	binary.LittleEndian.PutUint16(buf[60:62], evt.EgressZone)
	// NAT IPs
	copy(buf[62:78], evt.NATSrcIP[:])
	copy(buf[78:94], evt.NATDstIP[:])
	// NAT ports
	binary.BigEndian.PutUint16(buf[94:96], evt.NATSrcPort)
	binary.BigEndian.PutUint16(buf[96:98], evt.NATDstPort)
	// Session stats
	binary.LittleEndian.PutUint64(buf[98:106], rec.SessionPkts)
	binary.LittleEndian.PutUint64(buf[106:114], rec.SessionBytes)
	binary.LittleEndian.PutUint64(buf[114:122], rec.RevSessionPkts)
	binary.LittleEndian.PutUint64(buf[122:130], rec.RevSessionBytes)
	// Elapsed time
	binary.LittleEndian.PutUint32(buf[130:134], rec.ElapsedTime)
	// Session ID
	binary.LittleEndian.PutUint64(buf[134:142], rec.SessionID)
	// Close reason
	buf[142] = closeReason

	// Variable section: length-prefixed strings
	off := binaryLogHeaderSize
	off = putLenStr(buf, off, inZone)
	off = putLenStr(buf, off, outZone)
	off = putLenStr(buf, off, policyName)
	off = putLenStr(buf, off, appName)
	putLenStr(buf, off, iface)

	return buf
}

func truncStr(s string, max int) string {
	if len(s) > max {
		return s[:max]
	}
	return s
}

func putLenStr(buf []byte, off int, s string) int {
	buf[off] = uint8(len(s))
	copy(buf[off+1:], s)
	return off + 1 + len(s)
}

func closeReasonName(reason uint8) string {
	switch reason {
	case closeReasonTimeout:
		return "idle Timeout"
	case closeReasonTCPFIN:
		return "TCP FIN"
	case closeReasonTCPRST:
		return "TCP RST"
	case closeReasonAgeOut:
		return "aged out"
	case closeReasonPolicy:
		return "Rejected by policy"
	case closeReasonHostInbound:
		// #3610: a control-plane host-inbound-traffic admission deny (distinct
		// from a transit security-policy deny).
		return "Denied by host-inbound-traffic"
	case closeReasonClear:
		return "clear"
	case closeReasonPolicyDelete:
		return "policy delete"
	default:
		return "N/A"
	}
}
