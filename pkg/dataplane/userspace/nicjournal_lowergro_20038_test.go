package userspace

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/psaab/xpf/pkg/nicjournal"
)

type recordingOffloadOps20038 struct {
	features map[string]map[string]bool
	sets     []struct {
		dev string
		val bool
	}
}

func (r *recordingOffloadOps20038) GetFeatures(ifname string) (map[string]nicjournal.FeatureState, error) {
	out := make(map[string]nicjournal.FeatureState, len(r.features[ifname]))
	for k, v := range r.features[ifname] {
		out[k] = nicjournal.FeatureState{Active: v, Changeable: true}
	}
	return out, nil
}

func (r *recordingOffloadOps20038) SetFeatures(ifname string, features []string, enable bool) error {
	if r.features[ifname] == nil {
		r.features[ifname] = map[string]bool{}
	}
	for _, k := range features {
		r.features[ifname][k] = enable
		if k == "rx-gro" {
			r.sets = append(r.sets, struct {
				dev string
				val bool
			}{dev: ifname, val: enable})
		}
	}
	return nil
}

// TestLowerGROGuardTracksAllGenericPortsAndPreservesHolds20038 pins #20038:
//   - EOPNOTSUPP-supported generic fallback AND forced-generic tunnel ports
//     both report generic to LowerGROGuard (even though UnintendedGenericXDP
//     excludes them for HA takeover readiness).
//   - Repeated compile cycles (journalBeforeCompileAttach ->
//     reconcileNICJournalAfterCompile) produce ZERO GRO re-enable toggles.
//   - A failed compile after journalBeforeCompileAttach preserves existing
//     lower-device GRO holds instead of releasing them.
func TestLowerGROGuardTracksAllGenericPortsAndPreservesHolds20038(t *testing.T) {
	// Fake sysfs topology: stacked port "br0" over lower NIC "eth0" and tunnel "gre0" over "eth1".
	sysNet := t.TempDir()
	for _, p := range []struct{ upper, lower string }{
		{"br0", "eth0"},
		{"gre0", "eth1"},
	} {
		if err := os.MkdirAll(filepath.Join(sysNet, p.upper), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(sysNet, p.lower), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(filepath.Join("..", p.lower), filepath.Join(sysNet, p.upper, "lower_"+p.lower)); err != nil {
			t.Fatal(err)
		}
	}

	ops := &recordingOffloadOps20038{
		features: map[string]map[string]bool{
			"eth0": {"rx-gro": true},
			"eth1": {"rx-gro": true},
		},
	}
	guard := nicjournal.NewLowerGROGuard(sysNet, nil, ops)
	ctrl := &NICJournalController{
		groGuard:     guard,
		attachedNICs: make(map[string]string),
		ifindexNames: make(map[int]string),
		lastFindings: make(map[string][]nicjournal.LowerGROFinding),
		// Simulate ifindex 10 (br0: EOPNOTSUPP fallback) and ifindex 20 (gre0:
		// forced-generic tunnel), neither of which is in UnintendedGenericXDP.
		genericXDPAttachedHook: func() map[int]bool {
			return map[int]bool{10: true, 20: true}
		},
	}

	m := New()
	m.unintendedGenericXDPHook = func() map[int]string { return nil }
	m.nicJournal = ctrl

	snap := &ConfigSnapshot{
		Interfaces: []InterfaceSnapshot{
			{Name: "br0", LinuxName: "br0", Ifindex: 10},
			{Name: "gre0", LinuxName: "gre0", Ifindex: 20},
		},
	}

	// Compile 1: pre-attach ("pending") + post-compile reconcile disables GRO on eth0 & eth1.
	m.journalBeforeCompileAttach(snap)
	m.reconcileNICJournalAfterCompile(snap)
	if ops.features["eth0"]["rx-gro"] || ops.features["eth1"]["rx-gro"] {
		t.Fatalf("expected lower GRO disabled on both eth0 and eth1, got eth0=%v eth1=%v",
			ops.features["eth0"]["rx-gro"], ops.features["eth1"]["rx-gro"])
	}
	setsAfterFirst := len(ops.sets)
	if setsAfterFirst != 2 {
		t.Fatalf("expected exactly 2 rx-gro=false writes on first compile, got %d (%+v)", setsAfterFirst, ops.sets)
	}

	// Compile 2: consecutive compile must NOT toggle rx-gro back on during pre-attach.
	m.journalBeforeCompileAttach(snap)
	if ops.features["eth0"]["rx-gro"] || ops.features["eth1"]["rx-gro"] {
		t.Fatalf("pre-attach wrongly re-enabled lower GRO: eth0=%v eth1=%v",
			ops.features["eth0"]["rx-gro"], ops.features["eth1"]["rx-gro"])
	}
	m.reconcileNICJournalAfterCompile(snap)
	if len(ops.sets) != setsAfterFirst {
		t.Fatalf("second compile toggled rx-gro (%d writes, want %d): %+v", len(ops.sets), setsAfterFirst, ops.sets)
	}

	// Compile 3 (failed compile): pre-attach runs and compile returns early before reconcile;
	// existing holds MUST remain intact.
	m.journalBeforeCompileAttach(snap)
	if ops.features["eth0"]["rx-gro"] || ops.features["eth1"]["rx-gro"] {
		t.Fatalf("failed compile left lower GRO re-enabled: eth0=%v eth1=%v",
			ops.features["eth0"]["rx-gro"], ops.features["eth1"]["rx-gro"])
	}
}
