package userspace

import (
	"errors"
	"slices"
	"testing"

	"github.com/psaab/xpf/pkg/config"
)

// TestL2FilterInvalidFromRefusedNotWildcard20535 pins #20535:
//   - A leniently-loaded or peer-synced bridge/ethernet-switching filter term
//     with UnknownFrom (e.g. invalid vlan-id / ether-type / MAC) or
//     ValuelessFrom never lowers to an empty wildcard term: buildL2FilterSnapshots
//     marks it with l2FilterUnrepresentableMACSentinel20535, and both
//     validateSnapshotForSend and applyCompiledSnapshot refuse the candidate
//     snapshot known-unsent before teardown (retaining the previous good L2
//     filter).
//   - Valid L2 filter terms remain accepted.
func TestL2FilterInvalidFromRefusedNotWildcard20535(t *testing.T) {
	cases := []struct {
		name   string
		action string
		term   *config.FirewallFilterTerm
	}{
		{
			name:   "invalid-vlan-discard",
			action: "discard",
			term: &config.FirewallFilterTerm{
				Name:        "bad-vlan",
				UnknownFrom: []string{`vlan-id "9999" (must be 1-4094)`},
				Action:      config.FilterActionDiscard,
			},
		},
		{
			name:   "valueless-mac-accept",
			action: "accept",
			term: &config.FirewallFilterTerm{
				Name:          "empty-mac",
				ValuelessFrom: []string{"source-mac-address"},
				Action:        config.FilterActionAccept,
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &config.Config{
				Firewall: config.FirewallConfig{
					FiltersBridge: map[string]*config.FirewallFilter{
						"l2-in": {
							Name:  "l2-in",
							Terms: []*config.FirewallFilterTerm{tc.term},
						},
					},
				},
			}
			l2Snaps := buildL2FilterSnapshots(cfg)
			if len(l2Snaps) != 1 || len(l2Snaps[0].Terms) != 1 {
				t.Fatalf("unexpected L2 filter snapshots: %+v", l2Snaps)
			}
			gotTerm := l2Snaps[0].Terms[0]
			if !slices.Contains(gotTerm.SourceMACs, l2FilterUnrepresentableMACSentinel20535) {
				t.Fatalf("invalid L2 term %q missing unrepresentable sentinel in SourceMACs=%v (would widen to wildcard!)",
					gotTerm.Name, gotTerm.SourceMACs)
			}

			m := New()
			m.publishedSnapshot = 5
			m.lastSnapshot = &ConfigSnapshot{Generation: 5}
			cand := &ConfigSnapshot{
				Generation: 6,
				L2Filters:  l2Snaps,
			}
			err := m.validateSnapshotForSend(cand)
			if !errors.Is(err, errSnapshotL2FilterUnrepresentable20535) {
				t.Fatalf("validateSnapshotForSend err = %v, want errSnapshotL2FilterUnrepresentable20535", err)
			}
			if !isKnownUnsentFailure(err) {
				t.Fatal("refused L2 filter snapshot must classify as known-unsent")
			}

			// applyCompiledSnapshot refuses before touching retained state.
			if _, applyErr := m.applyCompiledSnapshot(cfg, nil, cand, config.UserspaceConfig{}, UserspaceCapabilities{}); !errors.Is(applyErr, errSnapshotL2FilterUnrepresentable20535) {
				t.Fatalf("applyCompiledSnapshot err = %v, want errSnapshotL2FilterUnrepresentable20535", applyErr)
			}
			if m.publishedSnapshot != 5 || m.lastSnapshot.Generation != 5 {
				t.Fatalf("previous good snapshot was mutated: published=%d last=%d", m.publishedSnapshot, m.lastSnapshot.Generation)
			}
		})
	}

	// Control: valid L2 filter term passes cleanly.
	validCfg := &config.Config{
		Firewall: config.FirewallConfig{
			FiltersBridge: map[string]*config.FirewallFilter{
				"l2-ok": {
					Name: "l2-ok",
					Terms: []*config.FirewallFilterTerm{
						{
							Name:    "allow-v100",
							VlanIDs: []int{100},
							Action:  config.FilterActionAccept,
						},
					},
				},
			},
		},
	}
	validSnaps := buildL2FilterSnapshots(validCfg)
	m := New()
	if err := m.validateSnapshotForSend(&ConfigSnapshot{Generation: 1, L2Filters: validSnaps}); err != nil {
		t.Fatalf("valid L2 filter snapshot rejected: %v", err)
	}
}
