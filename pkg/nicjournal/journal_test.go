package nicjournal

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

type fakeNicOps struct {
	ifindices       map[string]int
	procStarts      map[int]uint64
	restoredCh      map[string]ChannelState
	restoredRings   map[string]RingState
	restoredFeat    map[string][]string
	restoredPromisc map[string]bool
	detachedXDP     map[string]bool
	failChannels    bool
}

func newFakeNicOps() *fakeNicOps {
	return &fakeNicOps{
		ifindices:       map[string]int{},
		procStarts:      map[int]uint64{},
		restoredCh:      map[string]ChannelState{},
		restoredRings:   map[string]RingState{},
		restoredFeat:    map[string][]string{},
		restoredPromisc: map[string]bool{},
		detachedXDP:     map[string]bool{},
	}
}

func (f *fakeNicOps) Ifindex(name string) (int, error) {
	if idx, ok := f.ifindices[name]; ok {
		return idx, nil
	}
	return 0, os.ErrNotExist
}

func (f *fakeNicOps) ProcStartTime(pid int) (uint64, error) {
	if st, ok := f.procStarts[pid]; ok {
		return st, nil
	}
	return 0, os.ErrNotExist
}

func (f *fakeNicOps) RestoreChannels(ifname string, ch ChannelState) error {
	if f.failChannels {
		return errors.New("busy")
	}
	f.restoredCh[ifname] = ch
	return nil
}

func (f *fakeNicOps) RestoreRings(ifname string, rings RingState) error {
	f.restoredRings[ifname] = rings
	return nil
}

func (f *fakeNicOps) RestoreFeatures(ifname string, featuresOn []string) error {
	f.restoredFeat[ifname] = append([]string(nil), featuresOn...)
	return nil
}

func (f *fakeNicOps) RestorePromisc(ifname string, on bool) error {
	f.restoredPromisc[ifname] = on
	return nil
}

func (f *fakeNicOps) DetachXDP(ifname string) error {
	f.detachedXDP[ifname] = true
	return nil
}

func TestJournalCrashRecoveryPartialFailureAndCleanRestore(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "nic-journal.json")
	ops := newFakeNicOps()
	ops.ifindices["eth0"] = 10
	ops.ifindices["eth1"] = 11
	ops.ifindices["eth2"] = 12
	ops.ifindices["veth9"] = 20
	ops.procStarts[1001] = 55555
	ops.procStarts[2002] = 77777
	ops.procStarts[3003] = 88888

	j1, err := NewJournal(path, ops)
	if err != nil {
		t.Fatalf("NewJournal j1: %v", err)
	}
	if j1.Path() != path {
		t.Fatalf("Path() = %q want %q", j1.Path(), path)
	}
	j1.pidFn = func() int { return 1001 }
	if err := j1.Record(NicSnapshot{Ifname: "../evil"}); err == nil {
		t.Fatalf("expected path traversal ifname rejected")
	}

	promiscOff := false
	if err := j1.Record(NicSnapshot{
		Ifname:      "eth0",
		Channels:    &ChannelState{Combined: 8},
		Rings:       &RingState{RXPending: 4096, TXPending: 4096},
		FeaturesOn:  []string{"rx-gro", "rx-lro"},
		Promisc:     &promiscOff,
		XDPAttached: true,
	}); err != nil {
		t.Fatalf("Record eth0: %v", err)
	}
	// Second Record by same PID preserves original Channels=8.
	if err := j1.Record(NicSnapshot{
		Ifname:     "eth0",
		Channels:   &ChannelState{Combined: 2},
		FeaturesOn: []string{"tx-tcp-segmentation"},
	}); err != nil {
		t.Fatalf("Record eth0 second: %v", err)
	}
	if err := j1.Record(NicSnapshot{
		Ifname:     "veth9",
		FeaturesOn: []string{"rx-gro"},
	}); err != nil {
		t.Fatalf("Record veth9: %v", err)
	}

	jLive, err := NewJournal(path, ops)
	if err != nil {
		t.Fatalf("NewJournal jLive: %v", err)
	}
	jLive.pidFn = func() int { return 2002 }
	if err := jLive.Record(NicSnapshot{
		Ifname:   "eth1",
		Channels: &ChannelState{Combined: 4},
	}); err != nil {
		t.Fatalf("Record eth1: %v", err)
	}

	// Simulate SIGKILL of PID 1001 + partial restore failure (channels busy).
	ops.procStarts[1001] = 99999
	ops.ifindices["veth9"] = 21
	ops.failChannels = true

	j2, err := NewJournal(path, ops)
	if err != nil {
		t.Fatalf("NewJournal j2: %v", err)
	}
	j2.pidFn = func() int { return 3003 }
	reports := j2.RecoverStale()

	got := map[string]RestoreAction{}
	for _, r := range reports {
		got[r.Ifname] = r.Action
	}
	if got["eth0"] != ActionFailed {
		t.Fatalf("expected eth0 partial failure, got %+v", reports)
	}
	if got["eth1"] != ActionSkippedAlive || got["veth9"] != ActionDroppedRecreated {
		t.Fatalf("unexpected recovery actions: %+v", reports)
	}
	// Partial failure MUST keep eth0.Channels in journal while clearing already-restored fields.
	rem := j2.Snapshot()["eth0"]
	if rem.Channels == nil || rem.Channels.Combined != 8 || rem.Rings != nil || len(rem.FeaturesOn) != 0 {
		t.Fatalf("expected only failed Channels retained in journal, got %+v", rem)
	}
	wantFeat := []string{"rx-gro", "rx-lro", "tx-tcp-segmentation"}
	if !reflect.DeepEqual(ops.restoredFeat["eth0"], wantFeat) {
		t.Fatalf("features mismatch: got %v want %v", ops.restoredFeat["eth0"], wantFeat)
	}

	// Retry once channels recover.
	ops.failChannels = false
	retryReports := j2.RecoverStale()
	if ops.restoredCh["eth0"].Combined != 8 {
		t.Fatalf("expected eth0 channels=8 restored on retry, reports=%+v", retryReports)
	}

	// Clean-shutdown Restore, Forget, and RestoreAll paths.
	if err := j2.Record(NicSnapshot{Ifname: "eth2", Channels: &ChannelState{Combined: 6}}); err != nil {
		t.Fatal(err)
	}
	if err := j2.Forget("eth2"); err != nil {
		t.Fatalf("Forget(eth2): %v", err)
	}
	if _, ok := j2.Snapshot()["eth2"]; ok {
		t.Fatalf("expected eth2 removed after Forget")
	}
	if err := j2.Record(NicSnapshot{Ifname: "eth2", Channels: &ChannelState{Combined: 6}}); err != nil {
		t.Fatal(err)
	}
	if rep := j2.Restore("eth2"); rep.Action != ActionRestored {
		t.Fatalf("Restore(eth2) = %+v", rep)
	}
	if err := j2.Record(NicSnapshot{Ifname: "eth2", Channels: &ChannelState{Combined: 6}}); err != nil {
		t.Fatal(err)
	}
	if reps := j2.RestoreAll(); len(reps) != 1 || reps[0].Action != ActionRestored {
		t.Fatalf("RestoreAll = %+v", reps)
	}
}

func TestParseProcStatStartTimeWithSpacesInComm(t *testing.T) {
	line := "1234 (xpf daemon (v2)) S 1 1234 1234 0 -1 4194304 100 0 0 0 10 5 0 0 20 0 8 0 987654321 123456 42"
	got, err := ParseProcStatStartTime(line)
	if err != nil {
		t.Fatalf("ParseProcStatStartTime: %v", err)
	}
	if got != 987654321 {
		t.Fatalf("got %d want 987654321", got)
	}
}

func TestValidateFeatureName(t *testing.T) {
	for _, ok := range []string{"tx-tcp-segmentation", "rx-gro-hw", "tx_checksum_ipv4", "gro"} {
		if err := validateFeatureName(ok); err != nil {
			t.Fatalf("expected valid feature %q, got %v", ok, err)
		}
	}
	for _, bad := range []string{"", "-tx-gro", "rx/gro", "rx gro", string(make([]byte, 65))} {
		if err := validateFeatureName(bad); err == nil {
			t.Fatalf("expected invalid feature %q to fail", bad)
		}
	}
}

type fakeGROOps struct {
	state map[string]map[string]FeatureState
}

func (f *fakeGROOps) GetFeatures(ifname string) (map[string]FeatureState, error) {
	m := f.state[ifname]
	out := make(map[string]FeatureState, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out, nil
}

func (f *fakeGROOps) SetFeatures(ifname string, features []string, enable bool) error {
	for _, feat := range features {
		st := f.state[ifname][feat]
		st.Active = enable
		f.state[ifname][feat] = st
	}
	return nil
}

func TestLowerGROGuardStackDiscoveryRefCountAndNativeTransition(t *testing.T) {
	sysNet := t.TempDir()
	mk := func(rel string) {
		if err := os.MkdirAll(filepath.Join(sysNet, rel), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	mk("vlan100/lower_bond0")
	mk("vlan200/lower_bond0")
	mk("bond0/lower_eth0")
	mk("bond0/lower_eth1")
	mk("eth0")
	mk("eth1")
	mk("vlan_stranded")
	_ = os.WriteFile(filepath.Join(sysNet, "vlan_stranded/ifindex"), []byte("50\n"), 0o644)
	_ = os.WriteFile(filepath.Join(sysNet, "vlan_stranded/iflink"), []byte("99\n"), 0o644)
	_ = os.WriteFile(filepath.Join(sysNet, "vlan_stranded/uevent"), []byte("DEVTYPE=vlan\n"), 0o644)

	lower, stranded := LowerDevices(sysNet, "vlan100")
	if stranded || !reflect.DeepEqual(lower, []string{"bond0", "eth0", "eth1"}) {
		t.Fatalf("LowerDevices(vlan100) = %v, stranded=%v", lower, stranded)
	}
	if _, isStranded := LowerDevices(sysNet, "vlan_stranded"); !isStranded {
		t.Fatalf("expected vlan_stranded detected as stranded")
	}

	groOps := &fakeGROOps{
		state: map[string]map[string]FeatureState{
			"bond0": {"rx-gro": {Active: true, Changeable: true}},
			"eth0":  {"rx-gro": {Active: true, Changeable: true}, "rx-lro": {Active: true, Changeable: false}},
			"eth1":  {"rx-gro": {Active: false, Changeable: true}},
		},
	}
	nicOps := newFakeNicOps()
	nicOps.ifindices["bond0"] = 3
	nicOps.ifindices["eth0"] = 1
	nicOps.ifindices["eth1"] = 2
	nicOps.procStarts[os.Getpid()] = 1234
	j, err := NewJournal(filepath.Join(t.TempDir(), "nic-journal.json"), nicOps)
	if err != nil {
		t.Fatal(err)
	}
	// Pre-record channels on bond0 — GRO release MUST NOT wipe Channels!
	if err := j.Record(NicSnapshot{Ifname: "bond0", Channels: &ChannelState{Combined: 4}}); err != nil {
		t.Fatal(err)
	}

	guard := NewLowerGROGuard(sysNet, j, groOps)
	guard.Reconcile("vlan100", "generic")
	// Duplicate Reconcile on same port must be idempotent (no refcount leak).
	guard.Reconcile("vlan100", "generic")
	guard.Reconcile("vlan200", "generic")

	// Transitioning vlan100 to native releases its hold; bond0 stays off for vlan200.
	guard.Reconcile("vlan100", "native")
	if groOps.state["bond0"]["rx-gro"].Active {
		t.Fatalf("lower GRO restored prematurely while vlan200 still active")
	}

	// Releasing vlan200 restores GRO AND preserves bond0.Channels in journal.
	guard.Release("vlan200")
	if !groOps.state["bond0"]["rx-gro"].Active || !groOps.state["eth0"]["rx-gro"].Active {
		t.Fatalf("expected lower GRO restored after last upper port closed")
	}
	snap := j.Snapshot()
	if snap["bond0"].Channels == nil || snap["bond0"].Channels.Combined != 4 || len(snap["bond0"].FeaturesOn) != 0 {
		t.Fatalf("ForgetFeatures must preserve bond0 channels while clearing GRO: %+v", snap["bond0"])
	}
	if _, ok := snap["eth0"]; ok {
		t.Fatalf("expected eth0 entry removed once its only GRO field cleared")
	}
}
