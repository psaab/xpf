package config

import (
	"strings"
	"testing"
)

func TestNAT64RejectsDynamicPBASourcePoolStrict19741(t *testing.T) {
	lines := []string{
		"set security nat source pool nat64-pba address 203.0.113.10/32",
		"set security nat source pool nat64-pba port block-allocation block-size 64",
		"set security nat source pool nat64-pba port block-allocation maximum-blocks-per-host 1",
		"set security nat nat64 rule-set n64 prefix 64:ff9b::/96",
		"set security nat nat64 rule-set n64 source-pool nat64-pba",
	}
	if _, err := CompileConfig(buildTree(t, lines)); err == nil {
		t.Fatal("CompileConfig accepted NAT64 referencing a dynamic PBA source pool; want strict rejection")
	} else if !strings.Contains(err.Error(), "block-allocation") || !strings.Contains(err.Error(), "nat64") {
		t.Fatalf("unexpected strict error: %v", err)
	}

	// Control: plain non-PBA NAT64 pool and deterministic NAPT64 pool compile cleanly.
	controlPlain := []string{
		"set security nat source pool nat64-plain address 203.0.113.10/32",
		"set security nat nat64 rule-set n64 prefix 64:ff9b::/96",
		"set security nat nat64 rule-set n64 source-pool nat64-plain",
	}
	if _, err := CompileConfig(buildTree(t, controlPlain)); err != nil {
		t.Fatalf("plain NAT64 control failed: %v", err)
	}
	controlDet := []string{
		"set security nat source pool nat64-det address 203.0.113.10/32",
		"set security nat source pool nat64-det port deterministic block-size 64",
		"set security nat source pool nat64-det port deterministic host address 2001:db8:1::/64",
		"set security nat nat64 rule-set n64 prefix 64:ff9b::/96",
		"set security nat nat64 rule-set n64 source-pool nat64-det",
	}
	if _, err := CompileConfig(buildTree(t, controlDet)); err != nil {
		t.Fatalf("deterministic NAT64 control failed: %v", err)
	}
}
