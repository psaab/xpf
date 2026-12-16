package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"syscall"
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

type failingRxAdapter struct {
	mu          sync.Mutex
	inner       trafficgen.RxBackend
	failAfter   int
	delivered   int
	err         error
	idlePrefix  int
	prefixCalls int
}

func (f *failingRxAdapter) Recv(fn func(frame []byte, rxNanos int64)) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.prefixCalls < f.idlePrefix {
		f.prefixCalls++
		return 0, nil
	}
	if f.failAfter >= 0 && f.delivered >= f.failAfter {
		return 0, f.err
	}
	got := 0
	var innerErr error
	if f.inner != nil {
		got, innerErr = f.inner.Recv(func(frame []byte, rxNanos int64) {
			if f.failAfter >= 0 && f.delivered >= f.failAfter {
				return
			}
			f.delivered++
			fn(frame, rxNanos)
		})
	}
	if innerErr != nil {
		return got, innerErr
	}
	if f.failAfter >= 0 && f.delivered >= f.failAfter {
		return got, f.err
	}
	return got, nil
}

func (f *failingRxAdapter) Close() error {
	if f.inner != nil {
		return f.inner.Close()
	}
	return nil
}

func TestSinkAndLoopbackPropagateRxErrors19831(t *testing.T) {
	t.Run("sink_mode_timeout_then_valid_succeeds", func(t *testing.T) {
		mem := trafficgen.NewMemBackend(32, trafficgen.FaultInjector{})
		defer mem.Close()
		gen := trafficgen.NewGenerator(trafficgen.GenConfig{
			PacketSize: 64,
			Flows:      2,
			Batch:      8,
			MaxPackets: 6,
		}, mem)
		if err := gen.Run(context.Background()); err != nil {
			t.Fatalf("gen.Run: %v", err)
		}

		rx := &failingRxAdapter{inner: mem, failAfter: -1, idlePrefix: 3}
		var out bytes.Buffer
		sink, err := runSinkWithBackend(context.Background(), rx, "mem", 25*time.Millisecond, true, &out)
		if err != nil {
			t.Fatalf("runSinkWithBackend failed: %v", err)
		}
		if sink.Valid() != 6 {
			t.Fatalf("valid=%d want 6", sink.Valid())
		}
		var rep sinkReport
		if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
			t.Fatalf("decode json: %v\nraw=%s", err, out.String())
		}
		if rep.ValidPackets != 6 || rep.Loss != 0 {
			t.Fatalf("unexpected report: valid=%d loss=%d", rep.ValidPackets, rep.Loss)
		}
	})

	t.Run("sink_mode_valid_batch_then_permanent_error_fails_preserving_counts", func(t *testing.T) {
		mem := trafficgen.NewMemBackend(32, trafficgen.FaultInjector{})
		defer mem.Close()
		gen := trafficgen.NewGenerator(trafficgen.GenConfig{
			PacketSize: 64,
			Flows:      1,
			Batch:      8,
			MaxPackets: 5,
		}, mem)
		if err := gen.Run(context.Background()); err != nil {
			t.Fatalf("gen.Run: %v", err)
		}

		rx := &failingRxAdapter{inner: mem, failAfter: 3, err: syscall.ENETDOWN}
		var out bytes.Buffer
		sink, err := runSinkWithBackend(context.Background(), rx, "mem", time.Second, true, &out)
		if !errors.Is(err, syscall.ENETDOWN) {
			t.Fatalf("runSinkWithBackend err=%v want ENETDOWN", err)
		}
		if out.Len() != 0 {
			t.Fatalf("unexpected stdout report on permanent rx error: %s", out.String())
		}
		if sink.Valid() != 3 {
			t.Fatalf("partial valid count=%d want 3", sink.Valid())
		}
	})

	t.Run("loopback_mode_valid_batch_then_permanent_error_fails_preserving_counts", func(t *testing.T) {
		mem := trafficgen.NewMemBackend(64, trafficgen.FaultInjector{})
		defer mem.Close()
		rx := &failingRxAdapter{inner: mem, failAfter: 4, err: syscall.ENETDOWN}

		gen := trafficgen.NewGenerator(trafficgen.GenConfig{
			PacketSize: 64,
			Flows:      1,
			Batch:      8,
			MaxPackets: 10,
		}, mem)
		sink := trafficgen.NewSink(rx)

		_, err := runLoopbackSession(context.Background(), gen, sink, 0, time.Second)
		if !errors.Is(err, syscall.ENETDOWN) {
			t.Fatalf("runLoopbackSession err=%v want ENETDOWN", err)
		}
		if sink.Valid() != 4 {
			t.Fatalf("partial valid count=%d want 4", sink.Valid())
		}
	})
}

func TestLoopbackReportDeepReorderAndIndeterminate19833(t *testing.T) {
	t.Run("displacement_64_loopback_report_zero_loss", func(t *testing.T) {
		mem := trafficgen.NewMemBackend(128, trafficgen.FaultInjector{})
		defer mem.Close()
		gen := trafficgen.NewGenerator(trafficgen.GenConfig{
			PacketSize: 64,
			Flows:      1,
			Batch:      66,
			MaxPackets: 66,
		}, mem)
		if err := gen.Run(context.Background()); err != nil {
			t.Fatalf("gen.Run: %v", err)
		}
		var frames [][]byte
		for {
			n, err := mem.Recv(func(frame []byte, _ int64) {
				cp := make([]byte, len(frame))
				copy(cp, frame)
				frames = append(frames, cp)
			})
			if err != nil {
				t.Fatalf("mem.Recv: %v", err)
			}
			if n == 0 {
				break
			}
		}
		if len(frames) != 66 {
			t.Fatalf("frames=%d want 66", len(frames))
		}
		sink := trafficgen.NewSink(nil)
		sink.HandleFrame(frames[0], 0)
		for i := 2; i < len(frames); i++ {
			sink.HandleFrame(frames[i], 0)
		}
		sink.HandleFrame(frames[1], 0)

		rep := buildLoopbackSinkReport("mem", sink, 66)
		if rep.Loss != 0 || rep.LossPct != 0 || rep.Reorder != 1 || rep.LossIndeterminate {
			t.Fatalf("unexpected report: loss=%d pct=%v reorder=%d indet=%v",
				rep.Loss, rep.LossPct, rep.Reorder, rep.LossIndeterminate)
		}
	})

	t.Run("horizon_overflow_serialized_in_report_json", func(t *testing.T) {
		mem := trafficgen.NewMemBackend(8192, trafficgen.FaultInjector{})
		defer mem.Close()
		const total = 4400
		gen := trafficgen.NewGenerator(trafficgen.GenConfig{
			PacketSize: 64,
			Flows:      1,
			Batch:      256,
			MaxPackets: total,
		}, mem)
		if err := gen.Run(context.Background()); err != nil {
			t.Fatalf("gen.Run: %v", err)
		}
		var first, last []byte
		idx := 0
		for {
			n, err := mem.Recv(func(frame []byte, _ int64) {
				if idx == 0 {
					first = append([]byte(nil), frame...)
				}
				if idx == total-1 {
					last = append([]byte(nil), frame...)
				}
				idx++
			})
			if err != nil {
				t.Fatalf("mem.Recv: %v", err)
			}
			if n == 0 {
				break
			}
		}
		sink := trafficgen.NewSink(nil)
		sink.HandleFrame(first, 0)
		sink.HandleFrame(last, 0)
		rep := buildLoopbackSinkReport("mem", sink, total)
		if !rep.LossIndeterminate {
			t.Fatal("expected rep.LossIndeterminate == true on >4096-gap horizon overflow")
		}
		raw, err := json.Marshal(rep)
		if err != nil {
			t.Fatalf("json.Marshal: %v", err)
		}
		if !strings.Contains(string(raw), `"lossIndeterminate":true`) {
			t.Fatalf("expected lossIndeterminate:true in JSON, got %s", string(raw))
		}
		plain := formatLoopbackPlain("mem", loopbackReport{
			Gen:  genReport{SentPackets: total},
			Sink: rep,
		})
		if !strings.Contains(plain, "(indeterminate)") {
			t.Fatalf("expected plain loopback output to include (indeterminate), got %q", plain)
		}
	})
}

type gatedFailingTxBackend struct {
	ready <-chan struct{}
	onRun func()
	err   error
}

func (f *gatedFailingTxBackend) SendBatch([][]byte) (int, error) {
	if f.ready != nil {
		<-f.ready
	}
	if f.onRun != nil {
		f.onRun()
	}
	return 0, f.err
}
func (f *gatedFailingTxBackend) Close() error { return nil }

type gatedFailingRxBackend struct {
	onRecv func()
	ready  <-chan struct{}
	err    error
}

func (f *gatedFailingRxBackend) Recv(func(frame []byte, rxNanos int64)) (int, error) {
	if f.onRecv != nil {
		f.onRecv()
	}
	if f.ready != nil {
		<-f.ready
	}
	return 0, f.err
}
func (f *gatedFailingRxBackend) Close() error { return nil }

func TestLoopbackSessionPreservesBothConcurrentErrors(t *testing.T) {
	t.Run("gen_fails_while_sink_in_recv_returns_both", func(t *testing.T) {
		rxEntered := make(chan struct{})
		txFailed := make(chan struct{})
		var rxOnce, txOnce sync.Once
		tx := &gatedFailingTxBackend{
			ready: rxEntered,
			onRun: func() { txOnce.Do(func() { close(txFailed) }) },
			err:   syscall.EPIPE,
		}
		rx := &gatedFailingRxBackend{
			onRecv: func() { rxOnce.Do(func() { close(rxEntered) }) },
			ready:  txFailed,
			err:    syscall.ENETDOWN,
		}
		gen := trafficgen.NewGenerator(trafficgen.GenConfig{
			PacketSize: 64,
			Flows:      1,
			Batch:      4,
			MaxPackets: 10,
		}, tx)
		sink := trafficgen.NewSink(rx)

		_, err := runLoopbackSession(context.Background(), gen, sink, 0, time.Second)
		if !errors.Is(err, syscall.EPIPE) || !errors.Is(err, syscall.ENETDOWN) {
			t.Fatalf("expected wrapped error containing both EPIPE and ENETDOWN, got %v", err)
		}
	})

	t.Run("sink_fails_first_while_gen_in_send_returns_both", func(t *testing.T) {
		txEntered := make(chan struct{})
		rxFailed := make(chan struct{})
		var txOnce, rxOnce sync.Once
		tx := &gatedFailingTxBackend{
			onRun: func() {
				txOnce.Do(func() { close(txEntered) })
				<-rxFailed
			},
			err: syscall.EPIPE,
		}
		rx := &gatedFailingRxBackend{
			ready: txEntered,
			onRecv: func() {
				<-txEntered
				rxOnce.Do(func() { close(rxFailed) })
			},
			err: syscall.ENETDOWN,
		}
		gen := trafficgen.NewGenerator(trafficgen.GenConfig{
			PacketSize: 64,
			Flows:      1,
			Batch:      4,
			MaxPackets: 10,
		}, tx)
		sink := trafficgen.NewSink(rx)

		_, err := runLoopbackSession(context.Background(), gen, sink, 0, time.Second)
		if !errors.Is(err, syscall.EPIPE) || !errors.Is(err, syscall.ENETDOWN) {
			t.Fatalf("expected wrapped error containing both EPIPE and ENETDOWN, got %v", err)
		}
	})
}

type dropReportingRxBackend struct {
	drops []uint64
	idx   int
}

func (b *dropReportingRxBackend) Recv(_ func(frame []byte, rxNanos int64)) (int, error) {
	return 0, nil
}

func (b *dropReportingRxBackend) Close() error { return nil }

func (b *dropReportingRxBackend) DrainRxDrops() (uint64, error) {
	if b.idx >= len(b.drops) {
		return 0, nil
	}
	v := b.drops[b.idx]
	b.idx++
	return v, nil
}

func TestCLISinkReportEmitsSinkDrops20149(t *testing.T) {
	rx := &dropReportingRxBackend{drops: []uint64{10, 42}}
	var out bytes.Buffer
	sink, err := runSinkWithBackend(context.Background(), rx, "afpacket", 10*time.Millisecond, true, &out)
	if err != nil {
		t.Fatalf("runSinkWithBackend: %v", err)
	}
	if sink.RxDrops() != 42 {
		t.Fatalf("sink.RxDrops()=%d want 42", sink.RxDrops())
	}
	var rep sinkReport
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
		t.Fatalf("unmarshal sinkReport: %v\nraw=%s", err, out.String())
	}
	if rep.SinkDrops != 42 {
		t.Fatalf("rep.SinkDrops=%d want 42", rep.SinkDrops)
	}
}
