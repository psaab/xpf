package config

import (
	"strings"
	"testing"
)

// #19101: set chassis cluster hitless-restart help text must not claim that
// dataplane forwarding stays active across daemon shutdown. On the userspace
// dataplane (the only runtime path since #1476), Close() stops and reaps the
// helper, pausing transit, while preserving pinned BPF maps and XDP links;
// HA stops also still resign RGs to a live peer and default to fail-closed.
func TestHitlessRestartHelpTextAccurate19101(t *testing.T) {
	cluster := setSchema.children["chassis"].children["cluster"]
	if cluster == nil {
		t.Fatal("missing chassis cluster schema node")
	}
	node := cluster.children["hitless-restart"]
	if node == nil {
		t.Fatal("missing chassis cluster hitless-restart schema node")
	}

	// Verify the operator-facing completion/help surface returns the exact desc.
	var completionDesc string
	for _, c := range CompleteSetPathWithValues([]string{"chassis", "cluster", ""}, nil) {
		if c.Name == "hitless-restart" {
			completionDesc = c.Desc
			break
		}
	}
	if completionDesc == "" {
		t.Fatal("CompleteSetPathWithValues did not return hitless-restart description")
	}
	if completionDesc != node.desc {
		t.Fatalf("completion desc %q != schema desc %q", completionDesc, node.desc)
	}

	lower := strings.ToLower(node.desc)
	for _, forbidden := range []string{
		"keep dataplane forwarding active",
		"forwarding active",
		"keeps forwarding active",
	} {
		if strings.Contains(lower, forbidden) {
			t.Errorf("hitless-restart help still makes eBPF-era forwarding claim %q: %q", forbidden, node.desc)
		}
	}

	for _, required := range []string{
		"bpf",
		"helper",
		"stops",
		"pauses",
		"resign",
		"fail-closed",
	} {
		if !strings.Contains(lower, required) {
			t.Errorf("hitless-restart help missing required detail %q: %q", required, node.desc)
		}
	}
}
