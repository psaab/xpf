package feeds

import (
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/config"
)

// TestBindingEnforcementMatchesSnapshotForBindingsOnWholeSpaceUnion_20560 pins
// #20560: when two ready, published, non-stale feeds with zero publication debt
// combine to cover an entire address family (IPv4 or IPv6), SnapshotForBindings
// omits the binding (#14392) and BindingEnforcement must report unresolved
// rather than "current prefixes".
func TestBindingEnforcementMatchesSnapshotForBindingsOnWholeSpaceUnion_20560(t *testing.T) {
	m := New(func() error { return nil })

	installClean := func(name, body string) {
		t.Helper()
		res, err := parseFeed(strings.NewReader(body))
		if err != nil {
			t.Fatalf("parseFeed(%s): %v", name, err)
		}
		fs := &feedState{name: name}
		m.mu.Lock()
		m.feeds[name] = fs
		m.mu.Unlock()
		m.installSnapshot(fs, res)
		info := m.AllFeeds()[name]
		if info.PublicationDebt || !info.HasPublished || info.Prefixes == 0 {
			t.Fatalf("feed %s expected published clean state without debt, got %+v", name, info)
		}
	}

	installClean("v4-low", "0.0.0.0/1\n")
	installClean("v4-high", "128.0.0.0/1\n")
	installClean("v4-quarter", "128.0.0.0/2\n")
	installClean("v6-low", "::/1\n")
	installClean("v6-high", "8000::/1\n")

	// Also add a hold-dropped feed to verify fail-mode drop with surviving covering halves.
	m.mu.Lock()
	m.feeds["dropped"] = &feedState{name: "dropped", holdDropped: true, hasPublished: true, publishedHash: emptyFeedHash}
	m.mu.Unlock()

	daCfg := &config.DynamicAddressConfig{
		AddressBindings: map[string]*config.AddressBinding{
			"cover-v4": {
				Name:      "cover-v4",
				FeedNames: []string{"v4-low", "v4-high"},
			},
			"cover-v6": {
				Name:      "cover-v6",
				FeedNames: []string{"v6-low", "v6-high"},
			},
			"cover-v4-drop-mode": {
				Name:      "cover-v4-drop-mode",
				FeedNames: []string{"v4-low", "v4-high", "dropped"},
				FailMode:  "drop",
			},
			"partial-v4": {
				Name:      "partial-v4",
				FeedNames: []string{"v4-low", "v4-quarter"},
			},
		},
	}

	snap := m.SnapshotForBindings(daCfg)
	runtimeFeeds := m.AllFeeds()

	for _, omittedName := range []string{"cover-v4", "cover-v6", "cover-v4-drop-mode"} {
		if _, present := snap[omittedName]; present {
			t.Fatalf("premise broken: SnapshotForBindings must omit %s (#14392)", omittedName)
		}
		got := BindingEnforcement(daCfg.AddressBindings[omittedName], runtimeFeeds)
		if !strings.HasPrefix(got, "unresolved:") || !strings.Contains(got, "whole address space") {
			t.Fatalf("BindingEnforcement(%s) = %q, want unresolved whole address space", omittedName, got)
		}
		if strings.Contains(got, "current prefixes") {
			t.Fatalf("BindingEnforcement(%s) falsely reported current prefixes: %q", omittedName, got)
		}
	}

	if _, present := snap["partial-v4"]; !present {
		t.Fatal("SnapshotForBindings unexpectedly omitted non-covering binding partial-v4")
	}
	if got := BindingEnforcement(daCfg.AddressBindings["partial-v4"], runtimeFeeds); got != "current prefixes" {
		t.Fatalf("BindingEnforcement(partial-v4) = %q, want %q", got, "current prefixes")
	}
}
