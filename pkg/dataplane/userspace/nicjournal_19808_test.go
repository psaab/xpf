package userspace

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/psaab/xpf/pkg/nicjournal"
)

type fakeNicOps19808 struct {
	mu       sync.Mutex
	ifindex  map[string]int
	procTime map[int]uint64
	restored map[string][]string
}

func (f *fakeNicOps19808) Ifindex(ifname string) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if idx, ok := f.ifindex[ifname]; ok {
		return idx, nil
	}
	return 0, errors.New("no such device")
}

func (f *fakeNicOps19808) ProcStartTime(pid int) (uint64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if st, ok := f.procTime[pid]; ok {
		return st, nil
	}
	return 0, errors.New("no such pid")
}

func (f *fakeNicOps19808) record(ifname, op string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.restored == nil {
		f.restored = make(map[string][]string)
	}
	f.restored[ifname] = append(f.restored[ifname], op)
}

func (f *fakeNicOps19808) RestoreChannels(ifname string, _ nicjournal.ChannelState) error {
	f.record(ifname, "channels")
	return nil
}
func (f *fakeNicOps19808) RestoreRings(ifname string, _ nicjournal.RingState) error {
	f.record(ifname, "rings")
	return nil
}
func (f *fakeNicOps19808) RestoreFeatures(ifname string, _ []string) error {
	f.record(ifname, "features")
	return nil
}
func (f *fakeNicOps19808) RestorePromisc(ifname string, _ bool) error {
	f.record(ifname, "promisc")
	return nil
}
func (f *fakeNicOps19808) DetachXDP(ifname string) error {
	f.record(ifname, "xdp")
	return nil
}

type fakeGROOps19808 struct {
	mu       sync.Mutex
	features map[string]map[string]nicjournal.FeatureState
	toggles  []string
}

func (f *fakeGROOps19808) GetFeatures(ifname string) (map[string]nicjournal.FeatureState, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.features[ifname], nil
}

func (f *fakeGROOps19808) SetFeatures(ifname string, feats []string, enable bool) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	state := "off"
	if enable {
		state = "on"
	}
	for _, feat := range feats {
		f.toggles = append(f.toggles, ifname+":"+feat+"="+state)
	}
	return nil
}

func TestNICJournalControllerRecoveryAttachGROAndTeardown19808(t *testing.T) {
	dir := t.TempDir()
	journalPath := filepath.Join(dir, "nic-journal.json")
	sysNet := filepath.Join(dir, "sysnet")
	if err := os.MkdirAll(filepath.Join(sysNet, "eth0.100", "lower_eth0"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(sysNet, "eth0"), 0o755); err != nil {
		t.Fatal(err)
	}

	// Simulate stale journal left by crashed PID 999999.
	staleJSON := `{
  "version": 1,
  "entries": {
    "eth0": {
      "ifname": "eth0",
      "ifindex": 7,
      "pid": 999999,
      "pid_start": 4242,
      "channels": {"combined": 8},
      "rings": {"rx_pending": 4096, "tx_pending": 4096},
      "features_on": ["rx-gro"],
      "promisc": false,
      "xdp_attached": true
    }
  }
}`
	if err := os.WriteFile(journalPath, []byte(staleJSON), 0o600); err != nil {
		t.Fatal(err)
	}

	ops := &fakeNicOps19808{
		ifindex: map[string]int{"eth0": 7, "eth0.100": 12},
		procTime: map[int]uint64{
			os.Getpid(): 7777,
		},
	}
	groOps := &fakeGROOps19808{
		features: map[string]map[string]nicjournal.FeatureState{
			"eth0": {
				"rx-gro": {Active: true, Changeable: true},
				"rx-lro": {Active: true, Changeable: false},
			},
		},
	}

	ctrl, err := NewNICJournalController(NICJournalOptions{
		JournalPath: journalPath,
		SysNetRoot:  sysNet,
		NicOps:      ops,
		GROOps:      groOps,
	})
	if err != nil {
		t.Fatalf("NewNICJournalController: %v", err)
	}

	// 1. Startup recovery restores all fields for crashed PID 999999.
	reports := ctrl.RecoverOnStartup()
	if len(reports) != 1 || reports[0].Action != nicjournal.ActionRestored || reports[0].Ifname != "eth0" {
		t.Fatalf("RecoverOnStartup = %+v, want 1 restored eth0", reports)
	}
	if got := len(ops.restored["eth0"]); got != 5 {
		t.Fatalf("expected 5 restore ops (xdp,channels,rings,features,promisc), got %v", ops.restored["eth0"])
	}

	// 2. Attach generic-mode VLAN port: journals eth0.100 and enforces lower-device GRO on eth0.
	mgr := &Manager{}
	mgr.SetNICJournal(ctrl)
	findings, err := mgr.ReconcileNICJournalForAttach("eth0.100", "generic", nicjournal.NicSnapshot{
		Ifname:      "eth0.100",
		XDPAttached: true,
	})
	if err != nil {
		t.Fatalf("ReconcileNICJournalForAttach: %v", err)
	}
	if len(findings) != 2 {
		t.Fatalf("expected 2 lower-device GRO findings (stuck rx-lro + disabled rx-gro), got %+v", findings)
	}
	if len(ctrl.LastFindings()) != 2 {
		t.Fatalf("expected LastFindings() to retain 2 findings, got %+v", ctrl.LastFindings())
	}
	if len(groOps.toggles) != 1 || groOps.toggles[0] != "eth0:rx-gro=off" {
		t.Fatalf("unexpected GRO toggles after attach: %v", groOps.toggles)
	}

	// 3. Explicit AfterDetach clears entry + releases lower-device GRO hold cleanly.
	if rep := mgr.ReleaseNICJournalOnDetach("eth0.100"); rep.Err != nil {
		t.Fatalf("ReleaseNICJournalOnDetach: %+v", rep)
	}
	if len(groOps.toggles) != 2 || groOps.toggles[1] != "eth0:rx-gro=on" {
		t.Fatalf("expected lower-device GRO restored on ReleaseNICJournalOnDetach, got %v", groOps.toggles)
	}

	// 4. Re-attach via live compile hooks (journalBeforeCompileAttach / reconcileNICJournalAfterCompile)
	// and verify Teardown restores outside m.mu and is idempotent across duplicate shutdown calls.
	snap := &ConfigSnapshot{
		Interfaces: []InterfaceSnapshot{
			{Name: "ge-0/0/0", LinuxName: "eth0.100", Ifindex: 12},
		},
	}
	mgr.journalBeforeCompileAttach(snap)
	mgr.reconcileNICJournalAfterCompile(snap)
	if len(ctrl.Journal().Snapshot()) == 0 {
		t.Fatal("expected journal entry recorded by live compile attach hook")
	}

	if err := mgr.Teardown(); err != nil {
		t.Fatalf("Teardown: %v", err)
	}
	if len(ctrl.Journal().Snapshot()) != 0 {
		t.Fatalf("expected empty journal after teardown restore, got %+v", ctrl.Journal().Snapshot())
	}
	// Duplicate shutdown restore is an idempotent no-op.
	if reps := ctrl.RestoreAllOnShutdownContext(context.Background()); len(reps) != 0 {
		t.Fatalf("duplicate RestoreAllOnShutdownContext should be no-op, got %+v", reps)
	}
}

func TestNICJournalHitlessHandoffPreservesPinnedXDP19808(t *testing.T) {
	// Fail-on-revert test for Seat 2 F1: planned hitless restart writes a
	// handoff marker and transfers journal ownership on next startup WITHOUT
	// calling DetachXDP / RestoreChannels / RestoreRings!
	dir := t.TempDir()
	journalPath := filepath.Join(dir, "nic-journal.json")
	staleJSON := `{
  "version": 1,
  "entries": {
    "eth0": {
      "ifname": "eth0",
      "ifindex": 7,
      "pid": 888888,
      "pid_start": 4242,
      "channels": {"combined": 8},
      "xdp_attached": true
    }
  }
}`
	if err := os.WriteFile(journalPath, []byte(staleJSON), 0o600); err != nil {
		t.Fatal(err)
	}

	ops := &fakeNicOps19808{
		ifindex:  map[string]int{"eth0": 7},
		procTime: map[int]uint64{os.Getpid(): 7777},
	}
	ctrlPrev, err := NewNICJournalController(NICJournalOptions{
		JournalPath: journalPath,
		NicOps:      ops,
	})
	if err != nil {
		t.Fatalf("NewNICJournalController prev: %v", err)
	}
	// Write a departing-daemon hitless handoff marker matching PID 888888 / start 4242.
	markerJSON := `{"pid":888888,"pid_start":4242,"written_at":"2026-12-15T00:00:00Z"}`
	if err := os.WriteFile(ctrlPrev.hitlessMarkerPath(), []byte(markerJSON), 0o600); err != nil {
		t.Fatalf("write hitless marker: %v", err)
	}

	// Next daemon boots and calls RecoverOnStartup: MUST adopt without detaching XDP.
	ctrlNext, err := NewNICJournalController(NICJournalOptions{
		JournalPath: journalPath,
		NicOps:      ops,
	})
	if err != nil {
		t.Fatalf("NewNICJournalController next: %v", err)
	}
	reports := ctrlNext.RecoverOnStartup()
	if len(reports) != 0 {
		t.Fatalf("hitless handoff RecoverOnStartup must not restore/detach NICs, got %+v", reports)
	}
	if len(ops.restored["eth0"]) != 0 {
		t.Fatalf("hitless handoff mutated eth0: %v", ops.restored["eth0"])
	}
	entries := ctrlNext.Journal().Snapshot()
	if len(entries) != 1 || entries["eth0"].PID != os.Getpid() {
		t.Fatalf("expected eth0 entry adopted to current PID %d, got %+v", os.Getpid(), entries)
	}
	// Marker must be consumed so a subsequent unexpected crash DOES recover.
	if _, err := os.Stat(ctrlNext.hitlessMarkerPath()); !os.IsNotExist(err) {
		t.Fatalf("expected hitless handoff marker consumed after startup, stat err=%v", err)
	}
}
