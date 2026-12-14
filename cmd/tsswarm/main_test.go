package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"math"
	"testing"

	"github.com/psaab/xpf/pkg/tailscale"
)

type errWriter struct{ err error }

func (e errWriter) Write([]byte) (int, error) { return 0, e.err }

func TestEmitSwarmResultJSONZeroByteAndWriterError19623(t *testing.T) {
	res := &tailscale.SwarmResult{
		Nodes:       2,
		DurationSec: 0.5,
		SlowestGbps: 0,
		FastestGbps: 2.0,
		Spread:      math.Inf(1),
		PerNode: []tailscale.SwarmNodeResult{
			{Hostname: "n0", BytesSent: 0, Gbps: 0},
			{Hostname: "n1", BytesSent: 1000, Gbps: 2.0},
		},
	}

	var buf bytes.Buffer
	if err := emitSwarmResult(&buf, res, true); err != nil {
		t.Fatalf("emitSwarmResult JSON with +Inf spread failed: %v", err)
	}
	var parsed map[string]any
	if err := json.Unmarshal(buf.Bytes(), &parsed); err != nil {
		t.Fatalf("JSON output is not valid JSON: %v (output=%q)", err, buf.String())
	}
	if v, ok := parsed["spread"]; !ok || v != nil {
		t.Fatalf("expected spread=null in JSON output, got present=%v val=%v", ok, v)
	}

	wantErr := errors.New("broken pipe")
	if err := emitSwarmResult(errWriter{err: wantErr}, res, true); !errors.Is(err, wantErr) {
		t.Fatalf("JSON writer error = %v, want %v", err, wantErr)
	}
	if err := emitSwarmResult(errWriter{err: wantErr}, res, false); !errors.Is(err, wantErr) {
		t.Fatalf("text writer error = %v, want %v", err, wantErr)
	}
}
