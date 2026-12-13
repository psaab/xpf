package main

import (
	"testing"

	"github.com/psaab/xpf/pkg/cmdtree"
)

func TestRemoteShowTailscaleTopicsRegistered(t *testing.T) {
	for _, tc := range []struct {
		cmd   string
		topic string
	}{
		{"show services tailscale status", "services-tailscale-status"},
		{"show tailscale status", "tailscale-status"},
	} {
		got, ok := cmdtree.ShowTextTopicForCommand(tc.cmd)
		if !ok || got != tc.topic {
			t.Fatalf("ShowTextTopicForCommand(%q) = (%q, %v), want (%q, true)", tc.cmd, got, ok, tc.topic)
		}
	}
}
