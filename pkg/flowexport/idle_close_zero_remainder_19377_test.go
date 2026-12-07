package flowexport

import (
	"net"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/logging"
)

// #19377: every sampled session that idles past FlowInactiveTimeout (or
// emits an active interim) and then closes with no new packets previously
// queued and transmitted a second 0-packet/0-octet flow record spanning
// the entire session lifetime from rec.Created. Additionally, non-zero
// close remainders after a prior interim/inactive export retained
// StartTime = rec.Created rather than advancing to the post-export window.
//
// All tests below are deterministic (synthetic clocks, in-memory capture
// conn, zero time.Sleep, zero t.Skip) and fail RED if either leg is
// reverted.

type testFamily19377 struct {
	name    string
	isIPFIX bool
	isV6    bool
}

func allFamilies19377() []testFamily19377 {
	return []testFamily19377{
		{name: "v9_ipv4", isIPFIX: false, isV6: false},
		{name: "v9_ipv6", isIPFIX: false, isV6: true},
		{name: "ipfix_ipv4", isIPFIX: true, isV6: false},
		{name: "ipfix_ipv6", isIPFIX: true, isV6: true},
	}
}

func tuple19377(isV6 bool, proto uint8) (FlowKey, SessionCloseData) {
	if isV6 {
		src := net.ParseIP("2001:db8::10")
		dst := net.ParseIP("2001:db8::20")
		key := FlowKey{SrcIP: src.String(), DstIP: dst.String(), SrcPort: 53001, DstPort: 53, Protocol: proto, IsIPv6: true}
		sd := SessionCloseData{SrcIP: src, DstIP: dst, SrcPort: 53001, DstPort: 53, Protocol: proto, IsIPv6: true}
		return key, sd
	}
	src := net.IPv4(10, 0, 0, 10).To4()
	dst := net.IPv4(192, 0, 2, 53).To4()
	key := FlowKey{SrcIP: src.String(), DstIP: dst.String(), SrcPort: 53001, DstPort: 53, Protocol: proto, IsIPv6: false}
	sd := SessionCloseData{SrcIP: src, DstIP: dst, SrcPort: 53001, DstPort: 53, Protocol: proto, IsIPv6: false}
	return key, sd
}

type captureHarness19377 struct {
	v9      *Exporter
	ipfix   *IPFIXExporter
	conn    *goldenStubConn
	isIPFIX bool
	isV6    bool
}

func newHarness19377(t *testing.T, fam testFamily19377, cfg *ExportConfig) *captureHarness19377 {
	t.Helper()
	h := &captureHarness19377{isIPFIX: fam.isIPFIX, isV6: fam.isV6}
	if fam.isIPFIX {
		h.ipfix, h.conn = newCaptureIPFIXExporter(t, cfg)
	} else {
		h.v9, h.conn = newCaptureV9Exporter(t, cfg)
	}
	return h
}

func (h *captureHarness19377) core() *exporterCore {
	if h.isIPFIX {
		return &h.ipfix.exporterCore
	}
	return &h.v9.exporterCore
}

func (h *captureHarness19377) collectDue(now time.Time) []FlowRecord {
	if h.isIPFIX {
		return h.ipfix.CollectDueExports(now)
	}
	return h.v9.CollectDueExports(now)
}

func (h *captureHarness19377) flush() {
	if h.isIPFIX {
		h.ipfix.flushBatches()
	} else {
		h.v9.flushBatches()
	}
}

func (h *captureHarness19377) closeOrSample(key FlowKey, decide func() bool) (bool, CloseBaseline) {
	if h.isIPFIX {
		return h.ipfix.CloseFlowOrSample(key, decide)
	}
	return h.v9.CloseFlowOrSample(key, decide)
}

func (h *captureHarness19377) exportCloseRemainder(rec logging.EventRecord, sd SessionCloseData, base CloseBaseline) {
	if h.isIPFIX {
		h.ipfix.ExportSessionCloseRemainder(rec, sd, base)
	} else {
		h.v9.ExportSessionCloseRemainder(rec, sd, base)
	}
}

func (h *captureHarness19377) drainRecords() []FlowRecord {
	v4, v6 := h.core().batch.drain()
	if h.isV6 {
		return v6
	}
	return v4
}

func (h *captureHarness19377) packets() [][]byte {
	h.conn.mu.Lock()
	defer h.conn.mu.Unlock()
	out := make([][]byte, len(h.conn.buf))
	copy(out, h.conn.buf)
	return out
}

// Leg 1 primary acceptance test (#19377):
// Track UDP flow, Touch 2 pkts, CollectDueExports at +16s (emits 2-pkt
// inactive final), then CloseFlowOrSample + ExportSessionCloseRemainder
// with lifetime 2 pkts -> batch MUST be empty, no zero-packet/zero-octet
// record queued or sent, and exportedFlows MUST NOT increment.
func TestIdleCloseSuppressesZeroRemainder19377(t *testing.T) {
	start := time.Unix(1_700_000_000, 0).UTC()
	inactiveAt := start.Add(16 * time.Second)
	closeAt := start.Add(60 * time.Second)

	origNow := netflowNowFunc
	curNow := start
	netflowNowFunc = func() time.Time { return curNow }
	t.Cleanup(func() { netflowNowFunc = origNow })

	for _, fam := range allFamilies19377() {
		t.Run(fam.name, func(t *testing.T) {
			cfg := &ExportConfig{
				FlowActiveTimeout:   60 * time.Second,
				FlowInactiveTimeout: 15 * time.Second,
			}
			h := newHarness19377(t, fam, cfg)
			key, sd := tuple19377(fam.isV6, 17)

			curNow = start
			h.core().TrackFlowOpen(key, start)
			h.core().TouchFlowBidirectional(key, start.Add(time.Second), 2, 160, 0, 0)

			curNow = inactiveAt
			due := h.collectDue(inactiveAt)
			if len(due) != 1 || due[0].Packets != 2 || due[0].Bytes != 160 {
				t.Fatalf("inactive final = %+v, want 1 record 2 pkts / 160 bytes", due)
			}
			h.flush()
			if flows, _ := h.core().Stats(); flows != 1 {
				t.Fatalf("exportedFlows after inactive final = %d, want 1", flows)
			}
			if got := len(h.packets()); got != 1 {
				t.Fatalf("wire packets after inactive final = %d, want 1", got)
			}

			// Session expires at +60s with identical lifetime counters (2 pkts / 160 bytes).
			curNow = closeAt
			fallbackCalls := 0
			sampled, base := h.closeOrSample(key, func() bool {
				fallbackCalls++
				return true
			})
			if !sampled || fallbackCalls != 0 {
				t.Fatalf("CloseFlowOrSample = sampled=%v fallback=%d, want true/0", sampled, fallbackCalls)
			}
			if !base.PriorExport || base.Packets != 2 || base.Bytes != 160 || !base.LastExport.Equal(inactiveAt) {
				t.Fatalf("CloseFlowOrSample baseline = %+v, want PriorExport=true 2/160 LastExport=%v", base, inactiveAt)
			}
			h.exportCloseRemainder(logging.EventRecord{
				Type:         "SESSION_CLOSE",
				ProtocolNum:  17,
				Time:         closeAt,
				Created:      uint32(start.Unix()),
				SessionPkts:  2,
				SessionBytes: 160,
			}, sd, base)

			if depth := h.core().BatchDepth(); depth != 0 {
				t.Fatalf("BatchDepth after no-progress idle close = %d, want 0 (zero remainder must be suppressed)", depth)
			}
			if recs := h.drainRecords(); len(recs) != 0 {
				t.Fatalf("batch after no-progress idle close = %+v, want empty", recs)
			}
			h.flush()
			if flows, _ := h.core().Stats(); flows != 1 {
				t.Fatalf("exportedFlows after suppressed idle close = %d, want 1 (must not increment)", flows)
			}
			if got := len(h.packets()); got != 1 {
				t.Fatalf("wire packets after suppressed idle close = %d, want 1 (no zero-packet wire record)", got)
			}
		})
	}
}

// Leg 1 active-interim arm: a flow that emitted an active interim at +60s
// and then closes with no new packets MUST NOT emit a duplicate 0-pkt/0-byte
// close record or bump exportedFlows.
func TestActiveInterimCloseNoNewPacketsSuppressesZeroRemainder19377(t *testing.T) {
	start := time.Unix(1_700_000_000, 0).UTC()
	interimAt := start.Add(61 * time.Second)
	closeAt := start.Add(65 * time.Second)

	origNow := netflowNowFunc
	curNow := start
	netflowNowFunc = func() time.Time { return curNow }
	t.Cleanup(func() { netflowNowFunc = origNow })

	for _, fam := range allFamilies19377() {
		t.Run(fam.name, func(t *testing.T) {
			cfg := &ExportConfig{
				FlowActiveTimeout:   60 * time.Second,
				FlowInactiveTimeout: 15 * time.Second,
			}
			h := newHarness19377(t, fam, cfg)
			key, sd := tuple19377(fam.isV6, 6)

			curNow = start
			h.core().TrackFlowOpen(key, start)
			h.core().TouchFlowBidirectional(key, start.Add(30*time.Second), 100, 10000, 40, 4000)
			h.core().TouchFlowBidirectional(key, start.Add(55*time.Second), 200, 20000, 80, 8000)

			curNow = interimAt
			due := h.collectDue(interimAt)
			if len(due) != 1 || due[0].Packets != 200 {
				t.Fatalf("active interim = %+v, want 1 record 200 pkts", due)
			}
			h.flush()
			if flows, _ := h.core().Stats(); flows != 1 {
				t.Fatalf("exportedFlows after active interim = %d, want 1", flows)
			}

			curNow = closeAt
			sampled, base := h.closeOrSample(key, func() bool { return false })
			if !sampled || !base.PriorExport || !base.LastExport.Equal(interimAt) {
				t.Fatalf("CloseFlowOrSample = sampled=%v base=%+v, want true PriorExport=true LastExport=%v", sampled, base, interimAt)
			}
			h.exportCloseRemainder(logging.EventRecord{
				Type:            "SESSION_CLOSE",
				ProtocolNum:     6,
				Time:            closeAt,
				Created:         uint32(start.Unix()),
				SessionPkts:     200,
				SessionBytes:    20000,
				RevSessionPkts:  80,
				RevSessionBytes: 8000,
			}, sd, base)

			if depth := h.core().BatchDepth(); depth != 0 {
				t.Fatalf("BatchDepth after no-progress post-interim close = %d, want 0", depth)
			}
			h.flush()
			if flows, _ := h.core().Stats(); flows != 1 {
				t.Fatalf("exportedFlows after suppressed post-interim close = %d, want 1", flows)
			}
			if got := len(h.packets()); got != 1 {
				t.Fatalf("wire packets = %d, want 1", got)
			}
		})
	}
}

// Control: a flow with NO prior export closing with 0 packets (close-only
// exporter or tracked flow before any timeout) MUST still emit its one
// close record, whereas a flow that already exported a 0-packet inactive
// final MUST suppress the duplicate 0-packet close.
func TestZeroVolumeFirstExportPreservedButDuplicateSuppressed19377(t *testing.T) {
	start := time.Unix(1_700_000_000, 0).UTC()

	for _, fam := range allFamilies19377() {
		t.Run(fam.name, func(t *testing.T) {
			key, sd := tuple19377(fam.isV6, 6)

			// 1. Tracked flow closing at +5s BEFORE any interim/inactive export:
			// no prior export, so even a 0-pkt close record MUST emit with rec.Created.
			h1 := newHarness19377(t, fam, &ExportConfig{
				FlowActiveTimeout:   60 * time.Second,
				FlowInactiveTimeout: 15 * time.Second,
			})
			h1.core().TrackFlowOpen(key, start)
			sampled, base := h1.closeOrSample(key, nil)
			if !sampled || base.PriorExport || !base.LastExport.IsZero() {
				t.Fatalf("pre-timeout close = sampled=%v base=%+v, want true PriorExport=false LastExport=zero", sampled, base)
			}
			h1.exportCloseRemainder(logging.EventRecord{
				Type:        "SESSION_CLOSE",
				ProtocolNum: 6,
				Time:        start.Add(5 * time.Second),
				Created:     uint32(start.Unix()),
			}, sd, base)
			recs := h1.drainRecords()
			if len(recs) != 1 || !recs[0].StartTime.Equal(start) {
				t.Fatalf("first-export 0-pkt close = %+v, want 1 record StartTime=%v", recs, start)
			}

			// 2. Tracked flow that expired inactive at +16s with 0 pkts, then
			// closes at +60s with 0 pkts: prior export occurred (PriorExport=true),
			// so the duplicate 0-pkt close MUST be suppressed.
			h2 := newHarness19377(t, fam, &ExportConfig{
				FlowActiveTimeout:   60 * time.Second,
				FlowInactiveTimeout: 15 * time.Second,
			})
			h2.core().TrackFlowOpen(key, start)
			if due := h2.collectDue(start.Add(16 * time.Second)); len(due) != 1 {
				t.Fatalf("0-pkt inactive final = %+v, want 1", due)
			}
			h2.drainRecords()
			sampled, base = h2.closeOrSample(key, nil)
			if !sampled || !base.PriorExport {
				t.Fatalf("post-0-pkt-idle close = sampled=%v base=%+v, want true PriorExport=true", sampled, base)
			}
			h2.exportCloseRemainder(logging.EventRecord{
				Type:        "SESSION_CLOSE",
				ProtocolNum: 6,
				Time:        start.Add(60 * time.Second),
				Created:     uint32(start.Unix()),
			}, sd, base)
			if recs := h2.drainRecords(); len(recs) != 0 {
				t.Fatalf("duplicate 0-pkt close after inactive final = %+v, want empty", recs)
			}
		})
	}
}

// Leg 2 + directional coverage (#19377):
// Resumed / post-interim non-zero close remainders across IPv4/IPv6 and
// NetFlow v9/IPFIX MUST carry exact deltas and StartTime >= lastExport
// (clamped <= EndTime), never rec.Created from session open.
func TestPostExportCloseRemainderStartTimeAndDirections19377(t *testing.T) {
	start := time.Unix(1_700_000_000, 0).UTC()
	inactiveAt := start.Add(16 * time.Second)
	touchIdleAt := start.Add(25 * time.Second)
	resumeAt := start.Add(30 * time.Second)
	closeAt := start.Add(60 * time.Second)

	origNow := netflowNowFunc
	curNow := start
	netflowNowFunc = func() time.Time { return curNow }
	t.Cleanup(func() { netflowNowFunc = origNow })

	cfg := &ExportConfig{
		FlowActiveTimeout:   60 * time.Second,
		FlowInactiveTimeout: 15 * time.Second,
	}

	for _, fam := range allFamilies19377() {
		t.Run(fam.name+"/idle_forward_resume_without_poll", func(t *testing.T) {
			h := newHarness19377(t, fam, cfg)
			key, sd := tuple19377(fam.isV6, 17)

			curNow = start
			h.core().TrackFlowOpen(key, start)
			h.core().TouchFlowBidirectional(key, start.Add(time.Second), 10, 1000, 5, 500)

			curNow = inactiveAt
			if due := h.collectDue(inactiveAt); len(due) != 1 {
				t.Fatalf("inactive final = %+v, want 1", due)
			}
			h.drainRecords()

			// No-progress poll refreshes LRU lastSeen, MUST NOT shift lastExport.
			h.core().TouchFlowBidirectional(key, touchIdleAt, 10, 1000, 5, 500)

			curNow = closeAt
			sampled, base := h.closeOrSample(key, nil)
			if !sampled || !base.LastExport.Equal(inactiveAt) {
				t.Fatalf("CloseFlowOrSample = sampled=%v base=%+v, want LastExport=%v", sampled, base, inactiveAt)
			}
			h.exportCloseRemainder(logging.EventRecord{
				Type:            "SESSION_CLOSE",
				ProtocolNum:     17,
				Time:            closeAt,
				Created:         uint32(start.Unix()),
				SessionPkts:     14,
				SessionBytes:    1400,
				RevSessionPkts:  5,
				RevSessionBytes: 500,
			}, sd, base)

			recs := h.drainRecords()
			if len(recs) != 1 {
				t.Fatalf("resumed forward remainder = %+v, want 1 record", recs)
			}
			if recs[0].Packets != 4 || recs[0].Bytes != 400 || recs[0].RevPackets != 0 || recs[0].RevBytes != 0 {
				t.Fatalf("remainder counters = %+v, want fwd=4/400 rev=0/0", recs[0])
			}
			if !recs[0].StartTime.Equal(inactiveAt) || !recs[0].EndTime.Equal(closeAt) {
				t.Fatalf("remainder window = [%v, %v], want [%v, %v]", recs[0].StartTime, recs[0].EndTime, inactiveAt, closeAt)
			}
		})

		t.Run(fam.name+"/idle_forward_resume_with_poll", func(t *testing.T) {
			h := newHarness19377(t, fam, cfg)
			key, sd := tuple19377(fam.isV6, 6)

			curNow = start
			h.core().TrackFlowOpen(key, start)
			h.core().TouchFlowBidirectional(key, start.Add(time.Second), 10, 1000, 5, 500)

			curNow = inactiveAt
			if due := h.collectDue(inactiveAt); len(due) != 1 {
				t.Fatalf("inactive final = %+v, want 1", due)
			}
			h.flush()

			// Resume poll re-arms live flow at resumeAt (+30s).
			curNow = resumeAt
			h.core().TouchFlowBidirectional(key, resumeAt, 13, 1300, 5, 500)

			curNow = closeAt
			sampled, base := h.closeOrSample(key, nil)
			if !sampled || !base.PriorExport || !base.LastExport.Equal(resumeAt) {
				t.Fatalf("CloseFlowOrSample = sampled=%v base=%+v, want PriorExport=true LastExport=%v", sampled, base, resumeAt)
			}
			h.exportCloseRemainder(logging.EventRecord{
				Type:            "SESSION_CLOSE",
				ProtocolNum:     6,
				Time:            closeAt,
				Created:         uint32(start.Unix()),
				SessionPkts:     15,
				SessionBytes:    1500,
				RevSessionPkts:  5,
				RevSessionBytes: 500,
			}, sd, base)

			// Verify wire-encoded timestamps also reflect post-export StartTime.
			h.flush()
			pkts := h.packets()
			if len(pkts) != 2 {
				t.Fatalf("wire packets = %d, want 2 (inactive final + resumed remainder)", len(pkts))
			}
			if fam.isIPFIX {
				_, startMs, endMs := parseIPFIXPacketTimes(t, pkts[1], fam.isV6)
				if startMs != uint64(resumeAt.UnixMilli()) || endMs != uint64(closeAt.UnixMilli()) {
					t.Fatalf("ipfix remainder wire times = [%d, %d], want [%d, %d]",
						startMs, endMs, resumeAt.UnixMilli(), closeAt.UnixMilli())
				}
			} else {
				sysUptime, unixSecs, first, last := parseNetFlowV9PacketTimes(t, pkts[1], fam.isV6)
				if first > last {
					t.Fatalf("v9 remainder inverted wire times: first=%d > last=%d", first, last)
				}
				wantDurMs := uint32(closeAt.Sub(resumeAt) / time.Millisecond)
				if gotDurMs := last - first; gotDurMs != wantDurMs {
					t.Fatalf("v9 remainder wire duration = %dms (sysUptime=%d unixSecs=%d), want %dms (not full 60s lifetime)",
						gotDurMs, sysUptime, unixSecs, wantDurMs)
				}
			}
		})

		t.Run(fam.name+"/idle_reverse_only_resume", func(t *testing.T) {
			h := newHarness19377(t, fam, cfg)
			key, sd := tuple19377(fam.isV6, 6)

			curNow = start
			h.core().TrackFlowOpen(key, start)
			h.core().TouchFlowBidirectional(key, start.Add(time.Second), 10, 1000, 5, 500)

			curNow = inactiveAt
			if due := h.collectDue(inactiveAt); len(due) != 1 {
				t.Fatalf("inactive final = %+v, want 1", due)
			}
			h.flush()

			// Only reverse counters advance after idle expiry.
			curNow = closeAt
			sampled, base := h.closeOrSample(key, nil)
			if !sampled || !base.PriorExport {
				t.Fatalf("CloseFlowOrSample = sampled=%v base=%+v", sampled, base)
			}
			h.exportCloseRemainder(logging.EventRecord{
				Type:            "SESSION_CLOSE",
				ProtocolNum:     6,
				Time:            closeAt,
				Created:         uint32(start.Unix()),
				SessionPkts:     10,
				SessionBytes:    1000,
				RevSessionPkts:  9,
				RevSessionBytes: 900,
			}, sd, base)

			recs := h.drainRecords()
			if fam.isIPFIX {
				// IPFIX carries biflow reverse IEs, so reverse-only remainder MUST emit.
				if len(recs) != 1 {
					t.Fatalf("ipfix reverse-only remainder = %+v, want 1 record", recs)
				}
				if recs[0].Packets != 0 || recs[0].Bytes != 0 || recs[0].RevPackets != 4 || recs[0].RevBytes != 400 {
					t.Fatalf("ipfix reverse-only counters = %+v, want fwd=0/0 rev=4/400", recs[0])
				}
				if !recs[0].StartTime.Equal(inactiveAt) || !recs[0].EndTime.Equal(closeAt) {
					t.Fatalf("ipfix reverse-only window = [%v, %v], want [%v, %v]",
						recs[0].StartTime, recs[0].EndTime, inactiveAt, closeAt)
				}
			} else {
				// NetFlow v9 has no reverse wire IEs, so forward-zero remainder MUST suppress
				// rather than emitting a 0-packet/0-octet v9 wire record.
				if len(recs) != 0 {
					t.Fatalf("v9 reverse-only remainder = %+v, want suppressed empty batch", recs)
				}
				if flows, _ := h.core().Stats(); flows != 1 {
					t.Fatalf("v9 exportedFlows = %d, want 1", flows)
				}
			}
		})

		t.Run(fam.name+"/active_interim_nonzero_remainder_start_time", func(t *testing.T) {
			h := newHarness19377(t, fam, cfg)
			key, sd := tuple19377(fam.isV6, 6)
			interimAt := start.Add(61 * time.Second)
			laterClose := start.Add(100 * time.Second)

			curNow = start
			h.core().TrackFlowOpen(key, start)
			h.core().TouchFlowBidirectional(key, start.Add(55*time.Second), 200, 20000, 90, 9000)

			curNow = interimAt
			if due := h.collectDue(interimAt); len(due) != 1 {
				t.Fatalf("active interim = %+v, want 1", due)
			}
			h.drainRecords()

			curNow = laterClose
			sampled, base := h.closeOrSample(key, nil)
			if !sampled || !base.LastExport.Equal(interimAt) {
				t.Fatalf("CloseFlowOrSample = sampled=%v base=%+v, want LastExport=%v", sampled, base, interimAt)
			}
			h.exportCloseRemainder(logging.EventRecord{
				Type:            "SESSION_CLOSE",
				ProtocolNum:     6,
				Time:            laterClose,
				Created:         uint32(start.Unix()),
				SessionPkts:     240,
				SessionBytes:    24000,
				RevSessionPkts:  110,
				RevSessionBytes: 11000,
			}, sd, base)

			recs := h.drainRecords()
			if len(recs) != 1 || recs[0].Packets != 40 || recs[0].Bytes != 4000 {
				t.Fatalf("post-interim remainder = %+v, want 1 record 40/4000", recs)
			}
			if !recs[0].StartTime.Equal(interimAt) || !recs[0].EndTime.Equal(laterClose) {
				t.Fatalf("post-interim remainder window = [%v, %v], want [%v, %v]",
					recs[0].StartTime, recs[0].EndTime, interimAt, laterClose)
			}
		})

		t.Run(fam.name+"/clock_skew_clamps_last_export_to_end_time", func(t *testing.T) {
			h := newHarness19377(t, fam, cfg)
			key, sd := tuple19377(fam.isV6, 17)
			skewedClose := inactiveAt.Add(-2 * time.Second)

			curNow = start
			h.core().TrackFlowOpen(key, start)
			h.core().TouchFlowBidirectional(key, start.Add(time.Second), 10, 1000, 0, 0)

			curNow = inactiveAt
			if due := h.collectDue(inactiveAt); len(due) != 1 {
				t.Fatalf("inactive final = %+v, want 1", due)
			}
			h.drainRecords()

			sampled, base := h.closeOrSample(key, nil)
			if !sampled {
				t.Fatal("expected sampled")
			}
			h.exportCloseRemainder(logging.EventRecord{
				Type:         "SESSION_CLOSE",
				ProtocolNum:  17,
				Time:         skewedClose,
				Created:      uint32(start.Unix()),
				SessionPkts:  12,
				SessionBytes: 1200,
			}, sd, base)

			recs := h.drainRecords()
			if len(recs) != 1 {
				t.Fatalf("skewed remainder = %+v, want 1 record", recs)
			}
			if !recs[0].StartTime.Equal(skewedClose) || !recs[0].EndTime.Equal(skewedClose) {
				t.Fatalf("skewed remainder window = [%v, %v], want clamped [%v, %v]",
					recs[0].StartTime, recs[0].EndTime, skewedClose, skewedClose)
			}
			if got := h.core().ClockSkewClamped(); got != 1 {
				t.Fatalf("ClockSkewClamped = %d, want 1", got)
			}
		})
	}
}

// Rebuild transfer preserves LastExport and PriorExport for both idle markers
// and post-interim live flows across AbsorbSampledInto.
func TestRebuildTransferPreservesPriorExportAndLastExport19377(t *testing.T) {
	cfg := &ExportConfig{
		FlowActiveTimeout:   60 * time.Second,
		FlowInactiveTimeout: 15 * time.Second,
	}
	start := time.Unix(1_700_000_000, 0).UTC()
	inactiveAt := start.Add(16 * time.Second)
	interimAt := start.Add(61 * time.Second)
	closeAt := start.Add(80 * time.Second)

	oldE, err := NewIPFIXExporter(cfg)
	if err != nil {
		t.Fatalf("NewIPFIXExporter old: %v", err)
	}
	newE, err := NewIPFIXExporter(cfg)
	if err != nil {
		t.Fatalf("NewIPFIXExporter new: %v", err)
	}

	// Idle-marker flows (UDP v4 + v6).
	kZero, sdZero := tuple19377(false, 17)
	kResumed, sdResumed := tuple19377(true, 17)

	// Post-interim live flows (TCP v4 + v6, kept active through +61s).
	kLiveZero, sdLiveZero := tuple19377(false, 6)
	kLiveMore, sdLiveMore := tuple19377(true, 6)

	oldE.TrackFlowOpen(kZero, start)
	oldE.TouchFlowBidirectional(kZero, start.Add(time.Second), 2, 200, 0, 0)
	oldE.TrackFlowOpen(kResumed, start)
	oldE.TouchFlowBidirectional(kResumed, start.Add(time.Second), 2, 200, 0, 0)

	oldE.TrackFlowOpen(kLiveZero, start)
	oldE.TrackFlowOpen(kLiveMore, start)
	for _, step := range []time.Duration{10 * time.Second, 25 * time.Second, 40 * time.Second, 55 * time.Second} {
		pkts := uint64(step/time.Second) * 2
		oldE.TouchFlowBidirectional(kLiveZero, start.Add(step), pkts, pkts*100, pkts/2, pkts*50)
		oldE.TouchFlowBidirectional(kLiveMore, start.Add(step), pkts, pkts*100, pkts/2, pkts*50)
		if step == 10*time.Second {
			// Expire the two idle UDP flows at +16s while the two TCP flows stay live.
			if due := oldE.CollectDueExports(inactiveAt); len(due) != 2 {
				t.Fatalf("inactive finals = %d, want 2", len(due))
			}
		}
	}
	// Emit active interims at +61s for the two live TCP flows (110/11000 fwd, 55/5500 rev).
	if due := oldE.CollectDueExports(interimAt); len(due) != 2 {
		t.Fatalf("active interims = %d, want 2", len(due))
	}
	if oldE.tracker.Len() != 2 || oldE.tracker.IdleLen() != 2 {
		t.Fatalf("pre-absorb tracker state = live:%d idle:%d, want 2/2", oldE.tracker.Len(), oldE.tracker.IdleLen())
	}
	oldE.batch.drain()

	oldE.AbsorbSampledInto(newE)
	if newE.tracker.Len() != 2 || newE.tracker.IdleLen() != 2 {
		t.Fatalf("post-absorb tracker state = live:%d idle:%d, want 2/2", newE.tracker.Len(), newE.tracker.IdleLen())
	}

	// 1. Transferred idle marker closing with no new packets -> suppressed.
	sampled, base := newE.CloseFlowOrSample(kZero, nil)
	if !sampled || !base.PriorExport || !base.LastExport.Equal(inactiveAt) {
		t.Fatalf("transferred zero-rem close = sampled=%v base=%+v", sampled, base)
	}
	newE.ExportSessionCloseRemainder(logging.EventRecord{
		Type: "SESSION_CLOSE", ProtocolNum: 17, Time: closeAt, Created: uint32(start.Unix()),
		SessionPkts: 2, SessionBytes: 200,
	}, sdZero, base)
	if v4, v6 := newE.batch.drain(); len(v4) != 0 || len(v6) != 0 {
		t.Fatalf("transferred zero-rem queued v4=%+v v6=%+v, want empty", v4, v6)
	}

	// 2. Transferred idle marker closing with new packets -> emitted with StartTime == inactiveAt.
	sampled, base = newE.CloseFlowOrSample(kResumed, nil)
	if !sampled || !base.PriorExport || !base.LastExport.Equal(inactiveAt) {
		t.Fatalf("transferred resumed close = sampled=%v base=%+v", sampled, base)
	}
	newE.ExportSessionCloseRemainder(logging.EventRecord{
		Type: "SESSION_CLOSE", ProtocolNum: 17, Time: closeAt, Created: uint32(start.Unix()),
		SessionPkts: 5, SessionBytes: 500,
	}, sdResumed, base)
	_, v6 := newE.batch.drain()
	if len(v6) != 1 || v6[0].Packets != 3 || !v6[0].StartTime.Equal(inactiveAt) {
		t.Fatalf("transferred resumed v6 remainder = %+v, want 1 record 3 pkts StartTime=%v", v6, inactiveAt)
	}

	// 3. Transferred post-interim live flow closing with no new packets -> suppressed.
	sampled, base = newE.CloseFlowOrSample(kLiveZero, nil)
	if !sampled || !base.PriorExport || !base.LastExport.Equal(interimAt) || base.Packets != 110 || base.RevPackets != 55 {
		t.Fatalf("transferred post-interim zero close = sampled=%v base=%+v, want PriorExport=true LastExport=%v 110/55", sampled, base, interimAt)
	}
	newE.ExportSessionCloseRemainder(logging.EventRecord{
		Type: "SESSION_CLOSE", ProtocolNum: 6, Time: closeAt, Created: uint32(start.Unix()),
		SessionPkts: 110, SessionBytes: 11000, RevSessionPkts: 55, RevSessionBytes: 5500,
	}, sdLiveZero, base)
	if v4, v6 := newE.batch.drain(); len(v4) != 0 || len(v6) != 0 {
		t.Fatalf("transferred post-interim zero close queued v4=%+v v6=%+v, want empty", v4, v6)
	}

	// 4. Transferred post-interim live flow closing with new packets -> emitted with StartTime == interimAt.
	sampled, base = newE.CloseFlowOrSample(kLiveMore, nil)
	if !sampled || !base.PriorExport || !base.LastExport.Equal(interimAt) || base.Packets != 110 || base.RevPackets != 55 {
		t.Fatalf("transferred post-interim nonzero close = sampled=%v base=%+v, want PriorExport=true LastExport=%v 110/55", sampled, base, interimAt)
	}
	newE.ExportSessionCloseRemainder(logging.EventRecord{
		Type: "SESSION_CLOSE", ProtocolNum: 6, Time: closeAt, Created: uint32(start.Unix()),
		SessionPkts: 125, SessionBytes: 12500, RevSessionPkts: 60, RevSessionBytes: 6000,
	}, sdLiveMore, base)
	_, v6 = newE.batch.drain()
	if len(v6) != 1 || v6[0].Packets != 15 || v6[0].Bytes != 1500 || v6[0].RevPackets != 5 || v6[0].RevBytes != 500 || !v6[0].StartTime.Equal(interimAt) {
		t.Fatalf("transferred post-interim v6 remainder = %+v, want 1 record 15/1500 fwd + 5/500 rev StartTime=%v", v6, interimAt)
	}
}
