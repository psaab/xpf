package main

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/psaab/xpf/pkg/trafficgen"
)

func TestCLILoopbackJSON(t *testing.T) {
	for _, backend := range []string{"mem", "udp"} {
		t.Run(backend, func(t *testing.T) {
			var out, errBuf bytes.Buffer
			rc := run([]string{
				"loopback",
				"-backend", backend,
				"-size", "imix",
				"-proto", "gre",
				"-flows", "16",
				"-count", "96",
				"-pps", "100000",
				"-json",
			}, &out, &errBuf)
			if rc != 0 {
				t.Fatalf("rc=%d stderr=%s", rc, errBuf.String())
			}
			var rep loopbackReport
			if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
				t.Fatalf("json decode failed: %v\nraw=%s", err, out.String())
			}
			if rep.Gen.SentPackets != 96 || rep.Sink.ValidPackets != 96 {
				t.Fatalf("unexpected counts: sent=%d valid=%d", rep.Gen.SentPackets, rep.Sink.ValidPackets)
			}
			if rep.Sink.Loss != 0 || rep.Sink.Corrupt != 0 || rep.Sink.Reorder != 0 || rep.Sink.Foreign != 0 {
				t.Fatalf("unexpected errors: loss=%d corrupt=%d reorder=%d foreign=%d",
					rep.Sink.Loss, rep.Sink.Corrupt, rep.Sink.Reorder, rep.Sink.Foreign)
			}
			if rep.Gen.Size != "imix(88/576/1500)" || rep.Gen.Proto != "gre" {
				t.Fatalf("unexpected meta: size=%s proto=%s", rep.Gen.Size, rep.Gen.Proto)
			}
			if len(rep.Gen.EffectiveSizes) != 3 || rep.Gen.EffectiveSizes[0] != 88 || rep.Gen.EffectiveSizes[1] != 576 || rep.Gen.EffectiveSizes[2] != 1500 {
				t.Fatalf("unexpected effectiveSizes=%v want [88 576 1500]", rep.Gen.EffectiveSizes)
			}
			if rep.Sink.Latency.Count != 96 {
				t.Fatalf("latency count=%d want 96", rep.Sink.Latency.Count)
			}
		})
	}
}

func TestCLIRejectsBadVLANAndSize(t *testing.T) {
	var out, errBuf bytes.Buffer
	if rc := run([]string{"loopback", "-vlan", "4096"}, &out, &errBuf); rc == 0 {
		t.Fatal("expected -vlan 4096 to fail")
	}
	errBuf.Reset()
	if rc := run([]string{"loopback", "-size", "notanumber"}, &out, &errBuf); rc == 0 {
		t.Fatal("expected invalid -size to fail")
	}
}

func TestCLISizeValidationAndEffectiveMetadata(t *testing.T) {
	// Impossible fixed sizes must be rejected before opening any backend.
	rejectCases := []struct {
		name string
		args []string
	}{
		{"gen_tcp_64", []string{"gen", "-backend", "afpacket", "-proto", "tcp", "-size", "64"}},
		{"loopback_tcp_64", []string{"loopback", "-backend", "mem", "-proto", "tcp", "-size", "64"}},
		{"gen_vlan_udp_64", []string{"gen", "-backend", "afpacket", "-proto", "udp", "-vlan", "100", "-size", "64"}},
		{"loopback_vlan_udp_64", []string{"loopback", "-backend", "mem", "-proto", "udp", "-vlan", "100", "-size", "64"}},
		{"loopback_gre_64", []string{"loopback", "-backend", "mem", "-proto", "gre", "-size", "64"}},
	}
	for _, tc := range rejectCases {
		t.Run("reject_"+tc.name, func(t *testing.T) {
			var out, errBuf bytes.Buffer
			if rc := run(tc.args, &out, &errBuf); rc == 0 {
				t.Fatalf("expected %v to fail, got rc=0 stdout=%s", tc.args, out.String())
			}
			if !strings.Contains(errBuf.String(), "minimum valid frame size") {
				t.Fatalf("expected minimum-size validation error for %v, got stderr=%q", tc.args, errBuf.String())
			}
		})
	}

	// Valid fixed sizes and IMIX profiles must report sizes matching actual bytes.
	acceptCases := []struct {
		name           string
		args           []string
		wantSize       string
		wantEffective  []int
		wantExactBytes uint64 // if > 0, assert SentBytes == wantExactBytes
	}{
		{
			name:           "untagged_udp_64",
			args:           []string{"loopback", "-backend", "mem", "-proto", "udp", "-size", "64", "-count", "24", "-pps", "100000", "-json"},
			wantSize:       "64",
			wantEffective:  []int{64},
			wantExactBytes: 24 * 64,
		},
		{
			name:           "untagged_tcp_76",
			args:           []string{"loopback", "-backend", "mem", "-proto", "tcp", "-size", "76", "-count", "24", "-pps", "100000", "-json"},
			wantSize:       "76",
			wantEffective:  []int{76},
			wantExactBytes: 24 * 76,
		},
		{
			name:           "tagged_udp_68",
			args:           []string{"loopback", "-backend", "mem", "-proto", "udp", "-vlan", "100", "-size", "68", "-count", "24", "-pps", "100000", "-json"},
			wantSize:       "68",
			wantEffective:  []int{68},
			wantExactBytes: 24 * 68,
		},
		{
			name:           "untagged_udp_imix",
			args:           []string{"loopback", "-backend", "mem", "-proto", "udp", "-size", "imix", "-count", "24", "-pps", "100000", "-json"},
			wantSize:       "imix",
			wantEffective:  []int{64, 576, 1500},
			wantExactBytes: 2 * (7*64 + 4*576 + 1500),
		},
		{
			name:           "untagged_tcp_imix",
			args:           []string{"loopback", "-backend", "mem", "-proto", "tcp", "-size", "imix", "-count", "24", "-pps", "100000", "-json"},
			wantSize:       "imix(76/576/1500)",
			wantEffective:  []int{76, 576, 1500},
			wantExactBytes: 2 * (7*76 + 4*576 + 1500),
		},
	}
	for _, tc := range acceptCases {
		t.Run("accept_"+tc.name, func(t *testing.T) {
			var out, errBuf bytes.Buffer
			if rc := run(tc.args, &out, &errBuf); rc != 0 {
				t.Fatalf("rc=%d stderr=%s", rc, errBuf.String())
			}
			var rep loopbackReport
			if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
				t.Fatalf("json decode: %v\nraw=%s", err, out.String())
			}
			if rep.Gen.Size != tc.wantSize {
				t.Fatalf("size=%q want %q", rep.Gen.Size, tc.wantSize)
			}
			if len(rep.Gen.EffectiveSizes) != len(tc.wantEffective) {
				t.Fatalf("effectiveSizes=%v want %v", rep.Gen.EffectiveSizes, tc.wantEffective)
			}
			for i := range tc.wantEffective {
				if rep.Gen.EffectiveSizes[i] != tc.wantEffective[i] {
					t.Fatalf("effectiveSizes=%v want %v", rep.Gen.EffectiveSizes, tc.wantEffective)
				}
			}
			if tc.wantExactBytes > 0 && rep.Gen.SentBytes != tc.wantExactBytes {
				t.Fatalf("sentBytes=%d want %d", rep.Gen.SentBytes, tc.wantExactBytes)
			}
		})
	}
}

func TestCLIFlowCountValidationAndAgreement(t *testing.T) {
	for _, cmd := range []string{"gen", "loopback"} {
		for _, bad := range []string{"-1", "0", "65536", "70000"} {
			t.Run("reject_"+cmd+"_"+bad, func(t *testing.T) {
				var out, errBuf bytes.Buffer
				args := []string{cmd, "-flows", bad}
				if cmd == "gen" {
					args = append(args, "-backend", "afpacket")
				}
				if rc := run(args, &out, &errBuf); rc == 0 {
					t.Fatalf("expected %v to fail, got rc=0 stdout=%s", args, out.String())
				}
				if !strings.Contains(errBuf.String(), "invalid -flows") {
					t.Fatalf("expected invalid -flows error for %v, got stderr=%q", args, errBuf.String())
				}
			})
		}
	}

	// Verify endpoints 1 and 65535 agree between reported Flows and observed FlowsSeen.
	for _, tc := range []struct {
		flows string
		count string
		want  int
	}{
		{"1", "8", 1},
		{"65535", "65535", 65535},
	} {
		t.Run("accept_loopback_"+tc.flows, func(t *testing.T) {
			var out, errBuf bytes.Buffer
			rc := run([]string{
				"loopback",
				"-backend", "mem",
				"-flows", tc.flows,
				"-count", tc.count,
				"-pps", "0",
				"-json",
			}, &out, &errBuf)
			if rc != 0 {
				t.Fatalf("rc=%d stderr=%s", rc, errBuf.String())
			}
			var rep loopbackReport
			if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
				t.Fatalf("json decode: %v", err)
			}
			if rep.Gen.Flows != tc.want {
				t.Fatalf("gen.flows=%d want %d", rep.Gen.Flows, tc.want)
			}
			if rep.Sink.FlowsSeen != uint64(tc.want) {
				t.Fatalf("sink.flowsSeen=%d want %d", rep.Sink.FlowsSeen, tc.want)
			}
		})
	}
}

func TestLoopbackSessionKeepsReceiverAliveAndUnblocksOnEarlyExit(t *testing.T) {
	t.Run("long_paced_run_exceeds_queue_capacity_with_coupled_lifetime", func(t *testing.T) {
		mem := trafficgen.NewMemBackend(8, trafficgen.FaultInjector{})
		defer mem.Close()

		const total = 60
		gen := trafficgen.NewGenerator(trafficgen.GenConfig{
			PacketSize: 64,
			Flows:      4,
			PPS:        400, // ~150ms > queue capacity 8
			Batch:      4,
			MaxPackets: total,
		}, mem)
		sink := trafficgen.NewSink(mem)

		_, err := runLoopbackSession(context.Background(), gen, sink, 0, time.Second)
		if err != nil {
			t.Fatalf("runLoopbackSession failed: %v", err)
		}
		if gen.Sent() != total || sink.Valid() != total {
			t.Fatalf("sent=%d valid=%d want %d", gen.Sent(), sink.Valid(), total)
		}
	})

	t.Run("early_sink_exit_cancels_producer_and_returns_error", func(t *testing.T) {
		mem := trafficgen.NewMemBackend(4, trafficgen.FaultInjector{})
		defer mem.Close()

		gen := trafficgen.NewGenerator(trafficgen.GenConfig{
			PacketSize: 64,
			Flows:      1,
			PPS:        200, // 500 packets would take 2.5s >> 30ms sink timeout
			Batch:      4,
			MaxPackets: 500,
		}, mem)
		sink := trafficgen.NewSink(mem)

		start := time.Now()
		_, err := runLoopbackSession(context.Background(), gen, sink, 30*time.Millisecond, time.Second)
		elapsed := time.Since(start)
		if err == nil {
			t.Fatal("expected error when loopback receiver exits early")
		}
		if elapsed > time.Second {
			t.Fatalf("producer did not unblock promptly after early sink exit: %v", elapsed)
		}
	})

	t.Run("full_queue_spin_unblocks_on_early_sink_exit", func(t *testing.T) {
		mem := trafficgen.NewMemBackend(4, trafficgen.FaultInjector{})
		defer mem.Close()

		gen := trafficgen.NewGenerator(trafficgen.GenConfig{
			PacketSize: 64,
			Flows:      1,
			PPS:        0, // unlimited speed: saturates capacity-4 queue once sink exits
			Batch:      4,
			MaxPackets: 5_000_000,
		}, mem)
		sink := trafficgen.NewSink(mem)

		start := time.Now()
		_, err := runLoopbackSession(context.Background(), gen, sink, 20*time.Millisecond, time.Second)
		elapsed := time.Since(start)
		if err == nil {
			t.Fatal("expected error when sink exits early during full-queue backpressure")
		}
		if elapsed > time.Second {
			t.Fatalf("full-queue producer did not unblock promptly: %v", elapsed)
		}
	})

	t.Run("finite_sink_timeout_after_full_delivery_succeeds", func(t *testing.T) {
		// Even when sinkTimeout > 0 is short enough to expire right around
		// shutdown, a run whose generator finished cleanly and delivered every
		// frame must not fail spuriously.
		for i := 0; i < 5; i++ {
			mem := trafficgen.NewMemBackend(64, trafficgen.FaultInjector{})
			gen := trafficgen.NewGenerator(trafficgen.GenConfig{
				PacketSize: 64,
				Flows:      2,
				PPS:        0,
				Batch:      16,
				MaxPackets: 16,
			}, mem)
			sink := trafficgen.NewSink(mem)

			_, err := runLoopbackSession(context.Background(), gen, sink, 25*time.Millisecond, time.Second)
			_ = mem.Close()
			if err != nil {
				t.Fatalf("iter %d: unexpected error after full delivery: %v", i, err)
			}
			if gen.Sent() != 16 || sink.Valid() != 16 {
				t.Fatalf("iter %d: sent=%d valid=%d want 16, 16", i, gen.Sent(), sink.Valid())
			}
		}
	})

	t.Run("duplicates_do_not_cut_drain_short", func(t *testing.T) {
		mem := trafficgen.NewMemBackend(64, trafficgen.FaultInjector{DupEvery: 2})
		defer mem.Close()

		const total = 20
		gen := trafficgen.NewGenerator(trafficgen.GenConfig{
			PacketSize: 64,
			Flows:      2,
			PPS:        0,
			Batch:      20,
			MaxPackets: total,
		}, mem)
		sink := trafficgen.NewSink(mem)

		if _, err := runLoopbackSession(context.Background(), gen, sink, 0, time.Second); err != nil {
			t.Fatalf("runLoopbackSession: %v", err)
		}
		if accountedDeliveries(sink) != total {
			t.Fatalf("accounted=%d want %d (valid=%d dup=%d recv=%d)",
				accountedDeliveries(sink), total, sink.Valid(), sink.Dup(), sink.Received())
		}
	})
}

func TestLoopbackReportReconcilesTailAndAbsentFlowLoss(t *testing.T) {
	t.Run("tail_drop_reported_in_loopback_report", func(t *testing.T) {
		mem := trafficgen.NewMemBackend(64, trafficgen.FaultInjector{DropEvery: 10})
		defer mem.Close()

		gen := trafficgen.NewGenerator(trafficgen.GenConfig{
			PacketSize: 64,
			Flows:      1,
			Batch:      10,
			MaxPackets: 10,
		}, mem)
		sink := trafficgen.NewSink(mem)

		if _, err := runLoopbackSession(context.Background(), gen, sink, 0, 40*time.Millisecond); err != nil {
			t.Fatalf("runLoopbackSession: %v", err)
		}
		rep := buildLoopbackSinkReport("mem", sink, gen.Sent())
		if rep.ValidPackets != 9 {
			t.Fatalf("valid=%d want 9", rep.ValidPackets)
		}
		if rep.Loss != 1 || rep.LossPct != 10.0 {
			t.Fatalf("reconciled loss=(%d, %.4f%%) want (1, 10.0000%%)", rep.Loss, rep.LossPct)
		}
	})

	t.Run("absent_flow_reported_in_loopback_report", func(t *testing.T) {
		// Drop every even frame -> flow 1 (odd idx 1,3,5,...) is completely absent.
		mem := trafficgen.NewMemBackend(64, trafficgen.FaultInjector{DropEvery: 2})
		defer mem.Close()

		gen := trafficgen.NewGenerator(trafficgen.GenConfig{
			PacketSize: 64,
			Flows:      2,
			Batch:      16,
			MaxPackets: 20,
		}, mem)
		sink := trafficgen.NewSink(mem)

		if _, err := runLoopbackSession(context.Background(), gen, sink, 0, 40*time.Millisecond); err != nil {
			t.Fatalf("runLoopbackSession: %v", err)
		}
		rep := buildLoopbackSinkReport("mem", sink, gen.Sent())
		if rep.FlowsSeen != 1 || rep.ValidPackets != 10 {
			t.Fatalf("flowsSeen=%d valid=%d want 1, 10", rep.FlowsSeen, rep.ValidPackets)
		}
		if rep.Loss != 10 || rep.LossPct != 50.0 {
			t.Fatalf("reconciled loss=(%d, %.4f%%) want (10, 50.0000%%)", rep.Loss, rep.LossPct)
		}
	})
}
