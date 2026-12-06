package flowexport

import (
	"encoding/binary"
	"math"
	"net"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/logging"
)

func parseNetFlowV9PacketTimes(t *testing.T, pkt []byte, isV6 bool) (sysUptime, unixSecs, firstSwitched, lastSwitched uint32) {
	t.Helper()
	recOff := 24 + 29
	if isV6 {
		recOff = 24 + 53
	}
	if len(pkt) < recOff+8 {
		t.Fatalf("netflow v9 packet too short: got %d, need >= %d", len(pkt), recOff+8)
	}
	sysUptime = binary.BigEndian.Uint32(pkt[4:8])
	unixSecs = binary.BigEndian.Uint32(pkt[8:12])
	firstSwitched = binary.BigEndian.Uint32(pkt[recOff : recOff+4])
	lastSwitched = binary.BigEndian.Uint32(pkt[recOff+4 : recOff+8])
	return sysUptime, unixSecs, firstSwitched, lastSwitched
}

func parseIPFIXPacketTimes(t *testing.T, pkt []byte, isV6 bool) (exportTime uint32, startMs, endMs uint64) {
	t.Helper()
	// IPFIX header (16B) + Set header (4B) = 20B record start.
	// v4: src(4)+dst(4)+sp(2)+dp(2)+proto(1)+pkts(8)+bytes(8) = 29B -> offset 49.
	// v6: src(16)+dst(16)+sp(2)+dp(2)+proto(1)+pkts(8)+bytes(8) = 53B -> offset 73.
	recOff := 20 + 29
	if isV6 {
		recOff = 20 + 53
	}
	if len(pkt) < recOff+16 {
		t.Fatalf("ipfix packet too short: got %d, need >= %d", len(pkt), recOff+16)
	}
	exportTime = binary.BigEndian.Uint32(pkt[4:8])
	startMs = binary.BigEndian.Uint64(pkt[recOff : recOff+8])
	endMs = binary.BigEndian.Uint64(pkt[recOff+8 : recOff+16])
	return exportTime, startMs, endMs
}

func newCaptureV9Exporter(t *testing.T, cfg *ExportConfig) (*Exporter, *goldenStubConn) {
	t.Helper()
	e, err := NewExporter(cfg)
	if err != nil {
		t.Fatalf("NewExporter: %v", err)
	}
	capConn := &goldenStubConn{}
	e.conns = goldenConns(capConn)
	return e, capConn
}

func newCaptureIPFIXExporter(t *testing.T, cfg *ExportConfig) (*IPFIXExporter, *goldenStubConn) {
	t.Helper()
	e, err := NewIPFIXExporter(cfg)
	if err != nil {
		t.Fatalf("NewIPFIXExporter: %v", err)
	}
	capConn := &goldenStubConn{}
	e.conns = goldenConns(capConn)
	return e, capConn
}

// reconstructRFC3954WallSecs returns the wall-clock Unix timestamp (in seconds)
// an RFC 3954 collector computes from a NetFlow v9 packet header and a record's
// FirstSwitched / LastSwitched value:
//
//	UnixSecs - (SysUptime - Switched) / 1000
func reconstructRFC3954WallSecs(unixSecs, sysUptime, switched uint32) float64 {
	ageMs := uint32(sysUptime - switched)
	return float64(unixSecs) - float64(ageMs)/1000.0
}

// TestNetFlowV9ClockParity19510_BaseRepro proves the #19510 defect on base
// (RED on 81c772aa4d, GREEN after fix):
//  1. A post-construction +90s wall-clock step previously caused wall-only close
//     records to produce FirstSwitched/LastSwitched > monotonic header SysUptime.
//  2. A backward wall-clock step after SESSION_OPEN previously caused
//     FlowTracker's first export (wall-only StartTime + monotonic EndTime) to
//     invert FirstSwitched > LastSwitched on NetFlow v9 (and StartTime > EndTime
//     on IPFIX).
func TestNetFlowV9ClockParity19510_BaseRepro(t *testing.T) {
	t.Run("forward_step_close_record_exceeds_sysuptime", func(t *testing.T) {
		origBoot := bootTimeFunc
		boot := time.Now().Add(-3600 * time.Second) // retains Go monotonic reading like pre-fix systemBootTime()
		bootTimeFunc = func() time.Time { return boot }
		t.Cleanup(func() { bootTimeFunc = origBoot })

		e, capConn := newCaptureV9Exporter(t, &ExportConfig{})
		endWall := time.Unix(0, time.Now().Add(90*time.Second).UnixNano())
		startWall := endWall.Add(-5 * time.Second)
		e.sendRecords([]FlowRecord{{
			SrcIP:     net.IPv4(10, 0, 0, 1),
			DstIP:     net.IPv4(10, 0, 0, 2),
			SrcPort:   12345,
			DstPort:   443,
			Protocol:  6,
			Packets:   10,
			Bytes:     1500,
			StartTime: startWall,
			EndTime:   endWall,
		}})

		pkts := capConn.packets()
		if len(pkts) != 1 {
			t.Fatalf("got %d packets, want 1", len(pkts))
		}
		sysUptime, _, first, last := parseNetFlowV9PacketTimes(t, pkts[0], false)
		if first > last || last > sysUptime {
			t.Fatalf("invariant violated after +90s step: FirstSwitched=%d LastSwitched=%d SysUptime=%d (want First<=Last<=SysUptime)",
				first, last, sysUptime)
		}
		if durMs := last - first; durMs < 4900 || durMs > 5100 {
			t.Fatalf("flow duration = %dms, want ~5000ms", durMs)
		}
	})

	t.Run("backward_step_tracker_first_export_inverts_timestamps", func(t *testing.T) {
		origBoot := bootTimeFunc
		boot := time.Now().Add(-3600 * time.Second)
		bootTimeFunc = func() time.Time { return boot }
		t.Cleanup(func() { bootTimeFunc = origBoot })

		e, capConn := newCaptureV9Exporter(t, &ExportConfig{
			FlowActiveTimeout:   60 * time.Second,
			FlowInactiveTimeout: 15 * time.Second,
		})
		key := FlowKey{SrcIP: "10.0.0.1", DstIP: "10.0.0.2", SrcPort: 12345, DstPort: 443, Protocol: 6}
		openWall := time.Unix(0, time.Now().Add(90*time.Second).UnixNano())
		e.TrackFlowOpen(key, openWall)
		touchNow := time.Now()
		e.TouchFlow(key, touchNow, 10, 1500)
		collectNow := touchNow.Add(16 * time.Second)
		due := e.CollectDueExports(collectNow)
		if len(due) != 1 {
			t.Fatalf("CollectDueExports returned %d records, want 1", len(due))
		}
		if due[0].StartTime.Round(0).After(due[0].EndTime.Round(0)) {
			t.Fatalf("tracker record inverted wall timestamps: StartTime=%v > EndTime=%v",
				due[0].StartTime.Round(0), due[0].EndTime.Round(0))
		}
		e.flushBatches()

		pkts := capConn.packets()
		if len(pkts) != 1 {
			t.Fatalf("got %d packets, want 1", len(pkts))
		}
		sysUptime, _, first, last := parseNetFlowV9PacketTimes(t, pkts[0], false)
		if first > last || last > sysUptime {
			t.Fatalf("tracker invariant violated: FirstSwitched=%d LastSwitched=%d SysUptime=%d (want First<=Last<=SysUptime)",
				first, last, sysUptime)
		}
	})
}

// TestNetFlowV9ClockParity19510_WallClockSteps exercises forward (+90s),
// backward (-90s, including fresh-boot uptime < 90s), in-batch backward step,
// and VM suspend/resume transitions on both IPv4 and IPv6 close records,
// verifying SysUptime continuity, FirstSwitched <= LastSwitched <= SysUptime,
// exact flow durations, and RFC 3954 collector wall-time reconstruction.
func TestNetFlowV9ClockParity19510_WallClockSteps(t *testing.T) {
	cases := []struct {
		name           string
		initialUptime  time.Duration
		elapsedBefore  time.Duration
		wallStep       time.Duration
		stepAfterQueue bool
		flowDuration   time.Duration
		isV6           bool
	}{
		{
			name:          "forward_+90s_v4",
			initialUptime: 3600 * time.Second,
			elapsedBefore: 10 * time.Second,
			wallStep:      90 * time.Second,
			flowDuration:  5 * time.Second,
			isV6:          false,
		},
		{
			name:          "forward_+90s_v6",
			initialUptime: 3600 * time.Second,
			elapsedBefore: 10 * time.Second,
			wallStep:      90 * time.Second,
			flowDuration:  5 * time.Second,
			isV6:          true,
		},
		{
			name:          "backward_-90s_v4",
			initialUptime: 3600 * time.Second,
			elapsedBefore: 10 * time.Second,
			wallStep:      -90 * time.Second,
			flowDuration:  5 * time.Second,
			isV6:          false,
		},
		{
			name:          "backward_-90s_fresh_boot_uptime_60s_v4",
			initialUptime: 60 * time.Second,
			elapsedBefore: 10 * time.Second,
			wallStep:      -90 * time.Second,
			flowDuration:  5 * time.Second,
			isV6:          false,
		},
		{
			name:          "backward_-90s_fresh_boot_uptime_60s_v6",
			initialUptime: 60 * time.Second,
			elapsedBefore: 10 * time.Second,
			wallStep:      -90 * time.Second,
			flowDuration:  5 * time.Second,
			isV6:          true,
		},
		{
			name:           "backward_-90s_while_queued_in_batch_v4",
			initialUptime:  3600 * time.Second,
			elapsedBefore:  10 * time.Second,
			wallStep:       -90 * time.Second,
			stepAfterQueue: true,
			flowDuration:   5 * time.Second,
			isV6:           false,
		},
		{
			name:          "vm_suspend_resume_+10m_with_ntp_drift_v4",
			initialUptime: 3600 * time.Second,
			elapsedBefore: 600 * time.Second,
			wallStep:      -90 * time.Second,
			flowDuration:  12 * time.Second,
			isV6:          false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			origBoot := bootTimeFunc
			origNow := netflowNowFunc
			origUptime := systemUptimeFunc
			t.Cleanup(func() {
				bootTimeFunc = origBoot
				netflowNowFunc = origNow
				systemUptimeFunc = origUptime
			})

			// Start from a real monotonic-carrying time.Now() snapshot so any
			// regression that retains Go's monotonic clock on e.bootTime or
			// skips CLOCK_BOOTTIME refresh in packetClock() diverges from
			// curUptime across both NTP steps and VM suspend/resume.
			curNow := time.Now()
			curUptime := tc.initialUptime
			netflowNowFunc = func() time.Time { return curNow }
			systemUptimeFunc = func() (time.Duration, bool) { return curUptime, true }
			bootTimeFunc = nil

			e, capConn := newCaptureV9Exporter(t, &ExportConfig{})
			if e.bootTime != e.bootTime.Round(0) {
				t.Fatal("NewExporter retained monotonic reading on e.bootTime")
			}

			// Advance real elapsed time (CLOCK_BOOTTIME and wall clock). Strip
			// monotonic on curNow when advancing across suspend/step so curNow
			// reflects post-step/post-resume wall time while Go's process
			// CLOCK_MONOTONIC does not advance by elapsedBefore.
			curUptime += tc.elapsedBefore
			curWall := curNow.Round(0).Add(tc.elapsedBefore)
			if !tc.stepAfterQueue {
				// Wall-clock NTP step: wall jumps by wallStep while CLOCK_BOOTTIME does not.
				curWall = curWall.Add(tc.wallStep)
			}
			curNow = curWall

			endWall := time.Unix(curWall.Unix(), int64(curWall.Nanosecond())).UTC()
			startWall := endWall.Add(-tc.flowDuration)
			rec := logging.EventRecord{
				Time:         endWall,
				Created:      uint32(startWall.Unix()),
				CreatedNanos: uint32(startWall.Nanosecond()),
				ProtocolNum:  6,
				SessionPkts:  42,
				SessionBytes: 4200,
			}
			evt := SessionCloseData{
				SrcIP:   net.IPv4(10, 1, 0, 1),
				DstIP:   net.IPv4(10, 2, 0, 2),
				SrcPort: 40000,
				DstPort: 443,
				IsIPv6:  tc.isV6,
			}
			if tc.isV6 {
				evt.SrcIP = net.ParseIP("2001:db8::1")
				evt.DstIP = net.ParseIP("2001:db8::2")
			}

			e.ExportSessionClose(rec, evt)

			if tc.stepAfterQueue {
				// Step happens after record is queued, right before batch flush.
				curWall = curWall.Add(tc.wallStep)
				curNow = curWall
			}
			e.flushBatches()
			e.sendTemplates()

			pkts := capConn.packets()
			if len(pkts) != 2 {
				t.Fatalf("got %d packets (data + template), want 2", len(pkts))
			}

			sysUptime, unixSecs, first, last := parseNetFlowV9PacketTimes(t, pkts[0], tc.isV6)
			wantUptimeMs := uint32(curUptime.Milliseconds())
			if sysUptime != wantUptimeMs {
				t.Fatalf("header SysUptime = %d, want CLOCK_BOOTTIME %d", sysUptime, wantUptimeMs)
			}
			if unixSecs != uint32(curWall.Unix()) {
				t.Fatalf("header UnixSecs = %d, want %d", unixSecs, uint32(curWall.Unix()))
			}
			if first > last || last > sysUptime {
				t.Fatalf("invariant violated: FirstSwitched=%d LastSwitched=%d SysUptime=%d",
					first, last, sysUptime)
			}
			wantDurMs := uint32(tc.flowDuration.Milliseconds())
			if gotDur := last - first; gotDur != wantDurMs {
				t.Fatalf("flow duration = %dms, want %dms", gotDur, wantDurMs)
			}

			// Verify template packet header tracks the same CLOCK_BOOTTIME & UnixSecs.
			tmplSysUptime := binary.BigEndian.Uint32(pkts[1][4:8])
			tmplUnixSecs := binary.BigEndian.Uint32(pkts[1][8:12])
			if tmplSysUptime != wantUptimeMs || tmplUnixSecs != uint32(curWall.Unix()) {
				t.Fatalf("template header = (SysUptime=%d, UnixSecs=%d), want (%d, %d)",
					tmplSysUptime, tmplUnixSecs, wantUptimeMs, uint32(curWall.Unix()))
			}

			// Verify RFC 3954 collector wall-time reconstruction.
			// When the step happened after the record was queued with a backward
			// step, the record was shifted onto headerNow preserving duration.
			wantEndSec := float64(endWall.Unix())
			wantStartSec := float64(startWall.Unix())
			if tc.stepAfterQueue && tc.wallStep < 0 {
				wantEndSec = float64(curWall.Unix())
				wantStartSec = float64(curWall.Add(-tc.flowDuration).Unix())
			}
			gotEndSec := reconstructRFC3954WallSecs(unixSecs, sysUptime, last)
			gotStartSec := reconstructRFC3954WallSecs(unixSecs, sysUptime, first)
			if math.Abs(gotEndSec-wantEndSec) > 1.0 {
				t.Fatalf("collector End wall = %.3f, want %.3f (drift=%.3fs)",
					gotEndSec, wantEndSec, gotEndSec-wantEndSec)
			}
			if math.Abs(gotStartSec-wantStartSec) > 1.0 {
				t.Fatalf("collector Start wall = %.3f, want %.3f (drift=%.3fs)",
					gotStartSec, wantStartSec, gotStartSec-wantStartSec)
			}
		})
	}
}

// TestFlowTrackerClockParity19510 verifies active/inactive tracker exports on
// both NetFlow v9 and IPFIX across forward (+90s) and backward (-90s) wall-clock
// steps:
//   - anchorMonotonic attaches a monotonic reading to wall-only SESSION_OPEN
//     timestamps without changing their wall instant.
//   - deltaRecord projects [StartTime, EndTime] into `now`'s wall-clock domain
//     using the clamped elapsed duration, preventing StartTime > EndTime inversion
//     on both NetFlow v9 and IPFIX and preserving exact RFC 3954 reconstruction.
func TestFlowTrackerClockParity19510(t *testing.T) {
	t.Run("anchorMonotonic_preserves_wall_and_attaches_mono", func(t *testing.T) {
		ref := time.Now()
		wallOnly := time.Unix(ref.Unix()-3, int64(ref.Nanosecond()))
		anchored := anchorMonotonic(wallOnly, ref)
		if anchored == anchored.Round(0) {
			t.Fatal("anchorMonotonic did not attach monotonic reading to wall-only timestamp")
		}
		if !anchored.Equal(wallOnly) {
			t.Fatalf("anchorMonotonic altered wall instant: got %v, want %v", anchored.Round(0), wallOnly)
		}
		if got := ref.Sub(anchored); got != 3*time.Second {
			t.Fatalf("monotonic delta = %v, want 3s", got)
		}
		// Already-monotonic, zero, and >292y saturated timestamps pass through unchanged.
		if got := anchorMonotonic(ref, ref.Add(time.Second)); got != ref {
			t.Fatalf("already-monotonic timestamp modified: got %v, want %v", got, ref)
		}
		if got := anchorMonotonic(time.Time{}, ref); !got.IsZero() {
			t.Fatalf("zero timestamp became non-zero: %v", got)
		}
		farPast := time.Date(1600, 1, 1, 0, 0, 0, 0, time.UTC)
		if got := anchorMonotonic(farPast, ref); !got.Equal(farPast) || got != got.Round(0) {
			t.Fatalf("saturated >292y past timestamp altered: got %v, want %v", got, farPast)
		}
		farFuture := time.Date(2500, 1, 1, 0, 0, 0, 0, time.UTC)
		if got := anchorMonotonic(farFuture, ref); !got.Equal(farFuture) || got != got.Round(0) {
			t.Fatalf("saturated >292y future timestamp altered: got %v, want %v", got, farFuture)
		}
	})

	for _, step := range []time.Duration{90 * time.Second, -90 * time.Second} {
		name := "forward_+90s"
		if step < 0 {
			name = "backward_-90s"
		}
		t.Run("netflow_and_ipfix_active_export_"+name, func(t *testing.T) {
			origBoot := bootTimeFunc
			origNow := netflowNowFunc
			origUptime := systemUptimeFunc
			t.Cleanup(func() {
				bootTimeFunc = origBoot
				netflowNowFunc = origNow
				systemUptimeFunc = origUptime
			})

			curWall := time.Unix(1_760_000_000, 0).UTC()
			curUptime := 3600 * time.Second
			netflowNowFunc = func() time.Time { return curWall }
			systemUptimeFunc = func() (time.Duration, bool) { return curUptime, true }
			bootTimeFunc = nil

			cfg := &ExportConfig{
				FlowActiveTimeout:   60 * time.Second,
				FlowInactiveTimeout: 15 * time.Second,
			}
			v9, v9Conn := newCaptureV9Exporter(t, cfg)
			ipfix, ipfixConn := newCaptureIPFIXExporter(t, cfg)

			key := FlowKey{SrcIP: "10.0.0.1", DstIP: "10.0.0.2", SrcPort: 50000, DstPort: 443, Protocol: 6}

			// Simulate a wall-clock step AFTER exporter construction, then open flow.
			curUptime += 10 * time.Second
			curWall = curWall.Add(10*time.Second + step)
			openWall := time.Unix(curWall.Unix(), int64(curWall.Nanosecond())).UTC()
			v9.TrackFlowOpen(key, openWall)
			ipfix.TrackFlowOpen(key, openWall)

			// Keep the flow active across the 60s active timeout.
			curUptime += 30 * time.Second
			curWall = curWall.Add(30 * time.Second)
			v9.TouchFlow(key, curWall, 50, 5000)
			ipfix.TouchFlow(key, curWall, 50, 5000)

			curUptime += 31 * time.Second
			curWall = curWall.Add(31 * time.Second)
			v9.TouchFlow(key, curWall, 100, 10000)
			ipfix.TouchFlow(key, curWall, 100, 10000)

			dueV9 := v9.CollectDueExports(curWall)
			dueIPFIX := ipfix.CollectDueExports(curWall)
			if len(dueV9) != 1 || len(dueIPFIX) != 1 {
				t.Fatalf("due counts = (v9=%d, ipfix=%d), want (1, 1)", len(dueV9), len(dueIPFIX))
			}
			v9.flushBatches()
			ipfix.flushBatches()

			v9Pkts := v9Conn.packets()
			ipfixPkts := ipfixConn.packets()
			if len(v9Pkts) != 1 || len(ipfixPkts) != 1 {
				t.Fatalf("packet counts = (v9=%d, ipfix=%d), want (1, 1)", len(v9Pkts), len(ipfixPkts))
			}

			// NetFlow v9 verification.
			sysUptime, unixSecs, first, last := parseNetFlowV9PacketTimes(t, v9Pkts[0], false)
			wantUptimeMs := uint32(curUptime.Milliseconds())
			if sysUptime != wantUptimeMs {
				t.Fatalf("v9 SysUptime = %d, want %d", sysUptime, wantUptimeMs)
			}
			if first > last || last > sysUptime {
				t.Fatalf("v9 invariant violated: FirstSwitched=%d LastSwitched=%d SysUptime=%d",
					first, last, sysUptime)
			}
			if gotDur := last - first; gotDur != 61_000 {
				t.Fatalf("v9 active window duration = %dms, want 61000ms", gotDur)
			}
			gotStart := reconstructRFC3954WallSecs(unixSecs, sysUptime, first)
			gotEnd := reconstructRFC3954WallSecs(unixSecs, sysUptime, last)
			if math.Abs(gotStart-float64(openWall.Unix())) > 1.0 || math.Abs(gotEnd-float64(curWall.Unix())) > 1.0 {
				t.Fatalf("v9 collector reconstruction = [%.3f, %.3f], want [%d, %d]",
					gotStart, gotEnd, openWall.Unix(), curWall.Unix())
			}

			// IPFIX verification.
			_, startMs, endMs := parseIPFIXPacketTimes(t, ipfixPkts[0], false)
			if startMs > endMs {
				t.Fatalf("ipfix inverted timestamps: start=%d > end=%d", startMs, endMs)
			}
			if endMs-startMs != 61_000 {
				t.Fatalf("ipfix active window duration = %dms, want 61000ms", endMs-startMs)
			}
		})
	}

	t.Run("trackFlowOpen_attaches_mono_to_wall_open_time", func(t *testing.T) {
		origNow := netflowNowFunc
		ref := time.Now()
		netflowNowFunc = func() time.Time { return ref }
		t.Cleanup(func() { netflowNowFunc = origNow })

		e, _ := newCaptureV9Exporter(t, &ExportConfig{
			FlowActiveTimeout:   60 * time.Second,
			FlowInactiveTimeout: 15 * time.Second,
		})
		key := FlowKey{SrcIP: "10.0.0.1", DstIP: "10.0.0.2", SrcPort: 50002, DstPort: 443, Protocol: 6}
		openWall := time.Unix(ref.Unix(), int64(ref.Nanosecond()))
		e.TrackFlowOpen(key, openWall)

		f := e.tracker.Clone(key)
		if f == nil {
			t.Fatal("tracked flow missing after TrackFlowOpen")
		}
		if f.start == f.start.Round(0) || f.lastExport == f.lastExport.Round(0) || f.lastActivity == f.lastActivity.Round(0) {
			t.Fatal("TrackFlowOpen must attach monotonic reading to wall-only open timestamp")
		}
		if !f.start.Equal(openWall) {
			t.Fatalf("stored start wall instant = %v, want %v", f.start.Round(0), openWall)
		}
		if due := e.CollectDueExports(ref.Add(14*time.Second + 999*time.Millisecond)); len(due) != 0 {
			t.Fatalf("premature expiry at +14.999s: got %d records, want 0", len(due))
		}
		due := e.CollectDueExports(ref.Add(15 * time.Second))
		if len(due) != 1 {
			t.Fatalf("expected inactive expiry at +15s, got %d records", len(due))
		}
		if gotDur := due[0].EndTime.Sub(due[0].StartTime); gotDur != 15*time.Second {
			t.Fatalf("inactive export duration = %v, want exact 15s", gotDur)
		}
	})

	t.Run("clock_boottime_unavailable_falls_back_to_construction_boot", func(t *testing.T) {
		origBoot := bootTimeFunc
		origNow := netflowNowFunc
		origUptime := systemUptimeFunc
		t.Cleanup(func() {
			bootTimeFunc = origBoot
			netflowNowFunc = origNow
			systemUptimeFunc = origUptime
		})

		curWall := time.Unix(1_760_000_000, 0).UTC()
		netflowNowFunc = func() time.Time { return curWall }
		systemUptimeFunc = func() (time.Duration, bool) { return 0, false }
		bootTimeFunc = nil

		e, capConn := newCaptureV9Exporter(t, &ExportConfig{})
		curWall = curWall.Add(30 * time.Second)
		e.sendRecords([]FlowRecord{{
			SrcIP:     net.IPv4(10, 0, 0, 1),
			DstIP:     net.IPv4(10, 0, 0, 2),
			SrcPort:   12345,
			DstPort:   443,
			Protocol:  6,
			Packets:   5,
			Bytes:     500,
			StartTime: curWall.Add(-5 * time.Second),
			EndTime:   curWall,
		}})

		pkts := capConn.packets()
		if len(pkts) != 1 {
			t.Fatalf("got %d packets, want 1", len(pkts))
		}
		sysUptime, _, first, last := parseNetFlowV9PacketTimes(t, pkts[0], false)
		if sysUptime != 30_000 || first != 25_000 || last != 30_000 {
			t.Fatalf("fallback timestamps = (SysUptime=%d, First=%d, Last=%d), want (30000, 25000, 30000)",
				sysUptime, first, last)
		}
	})

	t.Run("ipfix_and_v9_pre_open_backward_step_clamps_without_inversion", func(t *testing.T) {
		origBoot := bootTimeFunc
		origNow := netflowNowFunc
		origUptime := systemUptimeFunc
		t.Cleanup(func() {
			bootTimeFunc = origBoot
			netflowNowFunc = origNow
			systemUptimeFunc = origUptime
		})

		ref := time.Now()
		curNow := ref
		curUptime := 3600 * time.Second
		netflowNowFunc = func() time.Time { return curNow }
		systemUptimeFunc = func() (time.Duration, bool) { return curUptime, true }
		bootTimeFunc = nil

		cfg := &ExportConfig{
			FlowActiveTimeout:   60 * time.Second,
			FlowInactiveTimeout: 15 * time.Second,
		}
		v9, v9Conn := newCaptureV9Exporter(t, cfg)
		ipfix, ipfixConn := newCaptureIPFIXExporter(t, cfg)
		key := FlowKey{SrcIP: "10.0.0.1", DstIP: "10.0.0.2", SrcPort: 50001, DstPort: 443, Protocol: 6}

		// Flow opens with wall-only timestamp from before a -90s backward step
		// (so openWall sits 90s ahead of post-step ref).
		openWall := time.Unix(ref.Unix()+90, int64(ref.Nanosecond()))
		v9.TrackFlowOpen(key, openWall)
		ipfix.TrackFlowOpen(key, openWall)

		// Post-step monotonic Touch + inactive expiry at +16s.
		v9.TouchFlow(key, ref, 5, 500)
		ipfix.TouchFlow(key, ref, 5, 500)
		collectNow := ref.Add(16 * time.Second)
		curNow = collectNow
		curUptime += 16 * time.Second
		v9.CollectDueExports(collectNow)
		ipfix.CollectDueExports(collectNow)
		v9.flushBatches()
		ipfix.flushBatches()

		v9Pkts := v9Conn.packets()
		ipfixPkts := ipfixConn.packets()
		if len(v9Pkts) != 1 || len(ipfixPkts) != 1 {
			t.Fatalf("packet counts = (v9=%d, ipfix=%d), want (1, 1)", len(v9Pkts), len(ipfixPkts))
		}
		sysUptime, _, first, last := parseNetFlowV9PacketTimes(t, v9Pkts[0], false)
		if sysUptime != 3_616_000 || first != 3_616_000 || last != 3_616_000 {
			t.Fatalf("v9 clamped timestamps = (SysUptime=%d, First=%d, Last=%d), want (3616000, 3616000, 3616000)",
				sysUptime, first, last)
		}
		_, startMs, endMs := parseIPFIXPacketTimes(t, ipfixPkts[0], false)
		wantMs := uint64(collectNow.Round(0).UnixMilli())
		if startMs != wantMs || endMs != wantMs {
			t.Fatalf("ipfix clamped timestamps = (start=%d, end=%d), want (%d, %d)",
				startMs, endMs, wantMs, wantMs)
		}
	})

	t.Run("ipfix_and_v9_post_open_backward_step_preserves_window_duration", func(t *testing.T) {
		origBoot := bootTimeFunc
		origNow := netflowNowFunc
		origUptime := systemUptimeFunc
		t.Cleanup(func() {
			bootTimeFunc = origBoot
			netflowNowFunc = origNow
			systemUptimeFunc = origUptime
		})

		ref := time.Now()
		curNow := ref
		curUptime := 3600 * time.Second
		netflowNowFunc = func() time.Time { return curNow }
		systemUptimeFunc = func() (time.Duration, bool) { return curUptime, true }
		bootTimeFunc = nil

		cfg := &ExportConfig{
			FlowActiveTimeout:   60 * time.Second,
			FlowInactiveTimeout: 15 * time.Second,
		}
		v9, v9Conn := newCaptureV9Exporter(t, cfg)
		ipfix, ipfixConn := newCaptureIPFIXExporter(t, cfg)
		key := FlowKey{SrcIP: "10.0.0.1", DstIP: "10.0.0.2", SrcPort: 50003, DstPort: 443, Protocol: 6}

		// Flow opens at ref (wall-only rec.Time anchored to ref's monotonic clock).
		openWall := ref.Round(0)
		v9.TrackFlowOpen(key, openWall)
		ipfix.TrackFlowOpen(key, openWall)

		// 16s later the inactive timer fires; right before flush, NTP steps
		// wall clock backward by -90s while CLOCK_BOOTTIME stays at 3616s.
		collectNow := ref.Add(16 * time.Second)
		v9.CollectDueExports(collectNow)
		ipfix.CollectDueExports(collectNow)

		curUptime += 16 * time.Second
		postStepWall := collectNow.Round(0).Add(-90 * time.Second)
		curNow = postStepWall
		v9.flushBatches()
		ipfix.flushBatches()

		v9Pkts := v9Conn.packets()
		ipfixPkts := ipfixConn.packets()
		if len(v9Pkts) != 1 || len(ipfixPkts) != 1 {
			t.Fatalf("packet counts = (v9=%d, ipfix=%d), want (1, 1)", len(v9Pkts), len(ipfixPkts))
		}
		sysUptime, unixSecs, first, last := parseNetFlowV9PacketTimes(t, v9Pkts[0], false)
		if sysUptime != 3_616_000 || first != 3_600_000 || last != 3_616_000 {
			t.Fatalf("v9 post-step timestamps = (SysUptime=%d, First=%d, Last=%d), want (3616000, 3600000, 3616000)",
				sysUptime, first, last)
		}
		gotStart := reconstructRFC3954WallSecs(unixSecs, sysUptime, first)
		gotEnd := reconstructRFC3954WallSecs(unixSecs, sysUptime, last)
		if math.Abs(gotStart-float64(postStepWall.Add(-16*time.Second).Unix())) > 1.0 ||
			math.Abs(gotEnd-float64(postStepWall.Unix())) > 1.0 {
			t.Fatalf("v9 collector reconstruction = [%.3f, %.3f], want [%d, %d]",
				gotStart, gotEnd, postStepWall.Add(-16*time.Second).Unix(), postStepWall.Unix())
		}

		_, startMs, endMs := parseIPFIXPacketTimes(t, ipfixPkts[0], false)
		if startMs != uint64(openWall.UnixMilli()) || endMs != uint64(collectNow.Round(0).UnixMilli()) || endMs-startMs != 16_000 {
			t.Fatalf("ipfix window = (%d, %d) dur=%dms, want (%d, %d) dur=16000ms",
				startMs, endMs, endMs-startMs, openWall.UnixMilli(), collectNow.Round(0).UnixMilli())
		}
	})
}

// TestUptimeMsWallDomainParityAndWrap19510 pins:
//  1. NewExporter, systemBootTimeAt, and packetClock strip Go monotonic readings
//     so header SysUptime and record Switched never subtract across mismatched
//     clock domains.
//  2. switchedUptimeMs clamps inverted records (start > end), shifts queued
//     records ahead of headerNow while preserving duration (including floor to 0
//     when dur > uptime), and preserves exact modular uint32 duration and RFC
//     3954 wall reconstruction across the 49.7-day 2^32 ms wrap boundary under
//     both backward and forward queued NTP steps.
func TestUptimeMsWallDomainParityAndWrap19510(t *testing.T) {
	t.Run("boot_anchors_and_packetClock_strip_monotonic", func(t *testing.T) {
		origBoot := bootTimeFunc
		origNow := netflowNowFunc
		t.Cleanup(func() {
			bootTimeFunc = origBoot
			netflowNowFunc = origNow
		})

		monoNow := time.Now()
		if monoNow == monoNow.Round(0) {
			t.Fatal("time.Now() unexpectedly lacks monotonic reading")
		}
		bootFromSys := systemBootTimeAt(monoNow, monoNow)
		if bootFromSys != bootFromSys.Round(0) {
			t.Fatal("systemBootTimeAt retained Go monotonic reading")
		}

		// Default NewExporter path strips monotonic on e.bootTime and packetClock().
		bootTimeFunc = nil
		netflowNowFunc = func() time.Time { return monoNow }
		eDefault, err := NewExporter(&ExportConfig{})
		if err != nil {
			t.Fatalf("NewExporter (default): %v", err)
		}
		if eDefault.bootTime != eDefault.bootTime.Round(0) {
			t.Fatal("NewExporter retained monotonic reading on default e.bootTime")
		}
		pktNow, pktBoot := eDefault.packetClock()
		if pktNow != pktNow.Round(0) || pktBoot != pktBoot.Round(0) {
			t.Fatal("packetClock returned monotonic-carrying time on default path")
		}

		// Legacy bootTimeFunc seam returning a monotonic time.Time must also be stripped.
		bootTimeFunc = func() time.Time { return monoNow.Add(-3600 * time.Second) }
		eCustom, err := NewExporter(&ExportConfig{})
		if err != nil {
			t.Fatalf("NewExporter (custom bootTimeFunc): %v", err)
		}
		if eCustom.bootTime != eCustom.bootTime.Round(0) {
			t.Fatal("NewExporter retained monotonic reading from custom bootTimeFunc")
		}
		pktNow, pktBoot = eCustom.packetClock()
		if pktNow != pktNow.Round(0) || pktBoot != pktBoot.Round(0) {
			t.Fatal("packetClock returned monotonic-carrying time on custom bootTimeFunc path")
		}
	})

	t.Run("switchedUptimeMs_inversion_and_shift_clamps", func(t *testing.T) {
		headerNow := time.Unix(1_760_000_000, 0).UTC()
		boot := headerNow.Add(-100 * time.Second)

		// Inverted start > end with zero headerNow (direct encodeDataFlowSet path).
		first, last := switchedUptimeMs(boot, time.Time{}, headerNow.Add(-5*time.Second), headerNow.Add(-20*time.Second))
		if first != 80_000 || last != 80_000 {
			t.Fatalf("inverted zero-headerNow = (%d, %d), want (80000, 80000)", first, last)
		}

		// Inverted start > end with non-zero headerNow (end <= headerNow).
		first, last = switchedUptimeMs(boot, headerNow, headerNow.Add(-2*time.Second), headerNow.Add(-10*time.Second))
		if first != 90_000 || last != 90_000 {
			t.Fatalf("inverted <= headerNow = (%d, %d), want (90000, 90000)", first, last)
		}

		// Inverted start > end combined with end > headerNow (clamped to 0 duration at headerNow).
		first, last = switchedUptimeMs(boot, headerNow, headerNow.Add(40*time.Second), headerNow.Add(20*time.Second))
		if first != 100_000 || last != 100_000 {
			t.Fatalf("inverted > headerNow = (%d, %d), want (100000, 100000)", first, last)
		}

		// Non-inverted end > headerNow where dur > uptime floors first to 0 and keeps last == SysUptime.
		first, last = switchedUptimeMs(boot, headerNow, headerNow.Add(-50*time.Second), headerNow.Add(90*time.Second))
		if first != 0 || last != 100_000 {
			t.Fatalf("end > headerNow with dur > uptime = (%d, %d), want (0, 100000)", first, last)
		}
	})

	t.Run("wrap_boundary_normal_and_queued_ntp_steps", func(t *testing.T) {
		wrapDur := time.Duration(NetflowSysUptimeWrapMs) * time.Millisecond
		headerNow := time.Unix(1_760_000_000, 0).UTC()

		// Normal flow straddling 2^32 ms wrap: host up 2^32 ms + 5s, 10s flow ending at headerNow.
		boot := headerNow.Add(-(wrapDur + 5*time.Second))
		sysUptime := uptimeMs(boot, headerNow)
		first, last := switchedUptimeMs(boot, headerNow, headerNow.Add(-10*time.Second), headerNow)
		if sysUptime != 5000 || last != 5000 || uint32(last-first) != 10_000 {
			t.Fatalf("normal wrap = (sys=%d first=%d last=%d dur=%d), want sys=5000 last=5000 dur=10000",
				sysUptime, first, last, uint32(last-first))
		}

		// Queued record flushed after -90s backward step while host uptime is 2^32 ms + 5s:
		// record carries pre-step [headerNow+80s, headerNow+90s] (10s duration).
		first, last = switchedUptimeMs(boot, headerNow, headerNow.Add(80*time.Second), headerNow.Add(90*time.Second))
		if last != 5000 || uint32(last-first) != 10_000 || uint32(sysUptime-last) != 0 {
			t.Fatalf("queued backward step across wrap = (sys=%d first=%d last=%d dur=%d), want last=5000 dur=10000",
				sysUptime, first, last, uint32(last-first))
		}

		// Queued record flushed after +90s forward step while host uptime is 2^32 ms + 95s:
		// record carries pre-step [headerNow-100s, headerNow-90s] straddling the wrap boundary.
		bootFwd := headerNow.Add(-(wrapDur + 95*time.Second))
		sysFwd := uptimeMs(bootFwd, headerNow)
		preStart := headerNow.Add(-100 * time.Second)
		preEnd := headerNow.Add(-90 * time.Second)
		first, last = switchedUptimeMs(bootFwd, headerNow, preStart, preEnd)
		if sysFwd != 95_000 || last != 5000 || uint32(last-first) != 10_000 {
			t.Fatalf("queued forward step across wrap = (sys=%d first=%d last=%d dur=%d), want sys=95000 last=5000 dur=10000",
				sysFwd, first, last, uint32(last-first))
		}
		unixSecs := uint32(headerNow.Unix())
		gotStart := reconstructRFC3954WallSecs(unixSecs, sysFwd, first)
		gotEnd := reconstructRFC3954WallSecs(unixSecs, sysFwd, last)
		if math.Abs(gotStart-float64(preStart.Unix())) > 1.0 || math.Abs(gotEnd-float64(preEnd.Unix())) > 1.0 {
			t.Fatalf("collector reconstruction across wrap+step = [%.3f, %.3f], want [%d, %d]",
				gotStart, gotEnd, preStart.Unix(), preEnd.Unix())
		}
	})
}
