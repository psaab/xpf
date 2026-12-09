package userspace

import (
	"encoding/json"
	"testing"

	"github.com/psaab/xpf/pkg/config"
)

func TestTCPFidelityKnobsReachWire15753(t *testing.T) {
	cfg := &config.Config{}
	cfg.Security.Flow.TCPSession = &config.TCPSessionConfig{
		NoSynCheckInTunnel: true, RstInvalidateSession: true,
		NoSequenceCheck: true, RstSequenceCheck: true, MaximumWindow: 32768,
	}
	b, err := json.Marshal(buildFlowSnapshot(cfg))
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatalf("decode: %v", err)
	}
	for k, want := range map[string]string{
		"tcp_no_syn_check_in_tunnel": "true", "tcp_rst_invalidate_session": "true",
		"tcp_no_sequence_check": "true", "tcp_rst_sequence_check": "true", "tcp_maximum_window": "32768",
	} {
		if string(m[k]) != want {
			t.Errorf("%s = %s, want %s (wire %s)", k, m[k], want, b)
		}
	}
	// Unset must omit (omitempty) so old helpers see nothing.
	b2, _ := json.Marshal(buildFlowSnapshot(&config.Config{}))
	var m2 map[string]json.RawMessage
	_ = json.Unmarshal(b2, &m2)
	for k := range map[string]string{
		"tcp_no_syn_check_in_tunnel": "",
		"tcp_rst_invalidate_session": "",
		"tcp_no_sequence_check":      "",
		"tcp_rst_sequence_check":     "",
	} {
		if _, ok := m2[k]; ok {
			t.Errorf("unset %s emitted: %s", k, b2)
		}
	}
}

func TestTCPSequenceCheckCombinationsReachWire19298(t *testing.T) {
	cases := []struct {
		name          string
		noSeq         bool
		rstSeq        bool
		wantNoSeqKey  bool
		wantRstSeqKey bool
	}{
		{name: "default", noSeq: false, rstSeq: false, wantNoSeqKey: false, wantRstSeqKey: false},
		{name: "no-sequence-check-only", noSeq: true, rstSeq: false, wantNoSeqKey: true, wantRstSeqKey: false},
		{name: "rst-sequence-check-only", noSeq: false, rstSeq: true, wantNoSeqKey: false, wantRstSeqKey: true},
		{name: "combined-no-seq-and-rst-seq", noSeq: true, rstSeq: true, wantNoSeqKey: true, wantRstSeqKey: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &config.Config{}
			cfg.Security.Flow.TCPSession = &config.TCPSessionConfig{
				NoSequenceCheck:  tc.noSeq,
				RstSequenceCheck: tc.rstSeq,
			}
			snap := buildFlowSnapshot(cfg)
			if snap.TCPNoSequenceCheck != tc.noSeq || snap.TCPRstSequenceCheck != tc.rstSeq {
				t.Fatalf("snapshot flags = (no=%v, rst=%v), want (no=%v, rst=%v)",
					snap.TCPNoSequenceCheck, snap.TCPRstSequenceCheck, tc.noSeq, tc.rstSeq)
			}
			b, err := json.Marshal(snap)
			if err != nil {
				t.Fatalf("marshal: %v", err)
			}
			var m map[string]json.RawMessage
			if err := json.Unmarshal(b, &m); err != nil {
				t.Fatalf("unmarshal: %v", err)
			}
			check := func(key string, want bool) {
				raw, ok := m[key]
				if want {
					if !ok || string(raw) != "true" {
						t.Errorf("%s = (%v, %s), want (true, true) in %s", key, ok, raw, b)
					}
				} else if ok {
					t.Errorf("unset %s unexpectedly emitted as %s in %s", key, raw, b)
				}
			}
			check("tcp_no_sequence_check", tc.wantNoSeqKey)
			check("tcp_rst_sequence_check", tc.wantRstSeqKey)
		})
	}
}
