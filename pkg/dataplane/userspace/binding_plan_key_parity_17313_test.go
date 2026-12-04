package userspace

import (
	"bytes"
	"encoding/json"
	"io"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

// #17313 (R4-Q29-03): cross-language binding-plan key parity over one shared
// JSON fixture (`testdata/binding_plan_moves.json`).
//
// `binding_plan_key_crossplane_8901_test.go` compares field NAMES parsed out of
// source text, and `plan_key_crossplane_9009_test.go` executes only Go's key.
// Neither executes BOTH hashes on the same inputs. This test is the Go leg of
// the shared-fixture parity guard; the Rust leg lives in
// `userspace-dp/src/server/helpers/binding_plan_key_parity_17313_tests.rs` and
// `include_str!`s the exact same file.
//
// Because each side compares its OWN key across consecutive snapshots (Go emits
// a text string, Rust emits a `sha256:` digest), agreement means: for every
// `(base, next)` transition in the shared corpus, `(key(base) != key(next))`
// equals `row.moved` on BOTH planes.

type bindingPlanMovesFixture17313 struct {
	Rows []bindingPlanMoveRow17313 `json:"rows"`
}

type bindingPlanMoveRow17313 struct {
	Name                     string         `json:"name"`
	RXQueueCountOverride     map[string]int `json:"rx_queue_count_override,omitempty"`
	NextRXQueueCountOverride map[string]int `json:"next_rx_queue_count_override,omitempty"`
	Base                     ConfigSnapshot `json:"base"`
	Next                     ConfigSnapshot `json:"next"`
	Moved                    bool           `json:"moved"`
}

func loadBindingPlanMovesFixture17313(t *testing.T) bindingPlanMovesFixture17313 {
	t.Helper()
	path := filepath.Join("testdata", "binding_plan_moves.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read shared binding-plan fixture %s: %v", path, err)
	}
	var fixture bindingPlanMovesFixture17313
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&fixture); err != nil {
		t.Fatalf("strict decode %s: %v", path, err)
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		t.Fatalf("strict decode %s: unexpected trailing JSON token (err=%v)", path, err)
	}
	return fixture
}

func TestBindingPlanKeyParityWithRustFixture17313(t *testing.T) {
	fixture := loadBindingPlanMovesFixture17313(t)

	// Non-vacuity guards so the shared fixture can never silently empty out
	// or lose the named regression rows from #8901, #9009, #17134, and #3007.
	const minRows = 30
	if len(fixture.Rows) < minRows {
		t.Fatalf("NON-VACUITY: shared fixture has %d rows, want at least %d", len(fixture.Rows), minRows)
	}

	requiredRows := []string{
		"9009_d1_orphan_vlan_child_tracks_parent_sysfs_queues",
		"9009_d1_orphan_vlan_child_ignores_child_rx_queues",
		"9009_d1_adopted_vlan_child_ignores_parent_sysfs",
		"9009_d1_adopted_vlan_child_own_rx_queues_change",
		"9009_d2_refused_fabric_parent_ownerless_flips_unbindable",
		"9009_d2_refused_fabric_parent_ownerless_omitted_stable",
		"6691_r11_owning_secure_tunnel_beats_fabric_fallback_vote_stable",
		"9009_d3_refused_bind_target_unzoned_parent_flips_tunnel",
		"9009_d3_refused_bind_target_sibling_omitted_stable",
		"9009_d4_shared_umem_interface_reorder_stable",
		"9009_d4_shared_umem_membership_change",
		"17134_shared_umem_modeless_equals_cross_nic",
		"8901_shared_umem_added",
		"8901_vlan_id_change",
		"8901_parent_linux_name_change",
		"3007_zero_rx_queues_tracks_sysfs_change",
		"non_plan_fields_only_change_stable",
	}

	seen := make(map[string]bool, len(fixture.Rows))
	movedTrue := 0
	movedFalse := 0
	for i, row := range fixture.Rows {
		if row.Name == "" {
			t.Fatalf("fixture row %d has empty name", i)
		}
		if seen[row.Name] {
			t.Fatalf("duplicate fixture row name %q", row.Name)
		}
		seen[row.Name] = true
		if row.Moved {
			movedTrue++
		} else {
			movedFalse++
		}
	}
	if movedTrue < 10 || movedFalse < 10 {
		t.Fatalf("NON-VACUITY: fixture balance movedTrue=%d movedFalse=%d (want >=10 of each)", movedTrue, movedFalse)
	}
	for _, name := range requiredRows {
		if !seen[name] {
			t.Fatalf("NON-VACUITY: required fixture row %q missing from testdata/binding_plan_moves.json", name)
		}
	}

	prevRXQueuesFn := userspaceRXQueueCountFn
	t.Cleanup(func() {
		userspaceRXQueueCountFn = prevRXQueuesFn
	})

	for _, row := range fixture.Rows {
		row := row
		t.Run(row.Name, func(t *testing.T) {
			baseOverrides := row.RXQueueCountOverride
			nextOverrides := row.NextRXQueueCountOverride
			if nextOverrides == nil {
				nextOverrides = baseOverrides
			}

			// Non-identity guard: every row must perturb at least one input
			// (snapshot or sysfs override map) so a `moved: false` row cannot
			// pass vacuously on identical inputs.
			if reflect.DeepEqual(row.Base, row.Next) && maps.Equal(baseOverrides, nextOverrides) {
				t.Fatalf("NON-VACUITY: row %q has identical base/next snapshots and identical rx_queue_count_override maps", row.Name)
			}

			userspaceRXQueueCountFn = func(linuxName string) int {
				return baseOverrides[linuxName]
			}
			baseKey := snapshotBindingPlanKey(&row.Base)

			userspaceRXQueueCountFn = func(linuxName string) int {
				return nextOverrides[linuxName]
			}
			nextKey := snapshotBindingPlanKey(&row.Next)

			if baseKey == "" || nextKey == "" {
				t.Fatalf("row %q produced empty plan key: base=%q next=%q", row.Name, baseKey, nextKey)
			}
			gotMoved := baseKey != nextKey
			if gotMoved != row.Moved {
				t.Errorf("#17313 Go binding-plan key parity mismatch on %q: got moved=%v, want moved=%v\n  baseKey=%s\n  nextKey=%s",
					row.Name, gotMoved, row.Moved, baseKey, nextKey)
			}
		})
	}
}
