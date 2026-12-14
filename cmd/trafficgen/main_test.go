package main

import (
	"bytes"
	"encoding/json"
	"testing"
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
