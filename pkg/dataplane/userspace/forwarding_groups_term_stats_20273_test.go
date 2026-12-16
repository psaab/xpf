package userspace

import (
	"encoding/json"
	"os"
	"os/exec"
	"testing"
)

func TestForwardingGroupsStatsMapsTermHits20273(t *testing.T) {
	wireJSON := `{
		"ok": true,
		"forwarding_groups_stats": {
			"redecided": 2,
			"app_resteered": 1,
			"app_rewalks": 3,
			"no_member_drops": 0,
			"groups": [{"name": "wan", "hits": 11, "fallbacks": 1, "drops": 0}],
			"members": [{"id": 4, "pkts": 50, "bytes": 32000}],
			"terms": [
				{"policy": "lan-steer", "term": "video", "hits": 4},
				{"policy": "lan-steer", "term": "default", "hits": 7}
			]
		}
	}`
	var decoded ControlResponse
	if err := json.Unmarshal([]byte(wireJSON), &decoded); err != nil {
		t.Fatalf("unmarshal wire response: %v", err)
	}

	mgr := &Manager{
		proc: &exec.Cmd{Process: &os.Process{Pid: 1}},
		controlLockedTransportHook: func(req ControlRequest) (ControlResponse, error) {
			if req.Type != "forwarding_groups_stats" {
				t.Fatalf("unexpected request type %q", req.Type)
			}
			return decoded, nil
		},
	}

	ov, err := mgr.ForwardingGroupsStats()
	if err != nil {
		t.Fatalf("ForwardingGroupsStats: %v", err)
	}
	if ov == nil {
		t.Fatalf("expected non-nil overlay")
	}
	if got := ov.Terms["lan-steer/video"]; got != 4 {
		t.Fatalf("ov.Terms[lan-steer/video] = %d, want 4", got)
	}
	if got := ov.Terms["lan-steer/default"]; got != 7 {
		t.Fatalf("ov.Terms[lan-steer/default] = %d, want 7", got)
	}
	if got := ov.Groups["wan"].Decisions; got != 11 {
		t.Fatalf("ov.Groups[wan].Decisions = %d, want 11", got)
	}
}
