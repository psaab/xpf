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
			if rep.Gen.Size != "imix" || rep.Gen.Proto != "gre" {
				t.Fatalf("unexpected meta: size=%s proto=%s", rep.Gen.Size, rep.Gen.Proto)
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
