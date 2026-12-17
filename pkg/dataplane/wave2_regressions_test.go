package dataplane

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/vishvananda/netlink"
)

// #20682: Ring buffer tuning must parse RX and TX independently, never shrink
// RX when maxTX < curRX, never exceed either maximum, and skip -G when maximal.
func TestTuneRingBuffersAsymmetricNeverShrinksRX(t *testing.T) {
	// TX cur=512/max=2048, RX cur=4096/max=8192 -> must request tx 2048 rx 8192 (NOT rx 2048!).
	ethtoolAsym := `Ring parameters for eth0:
Pre-set maximums:
RX:		8192
TX:		2048
Current hardware settings:
RX:		4096
TX:		512
`
	maxRX, curRX, maxTX, curTX := parseRingParamsAll(ethtoolAsym)
	if maxRX != 8192 || curRX != 4096 || maxTX != 2048 || curTX != 512 {
		t.Fatalf("parseRingParamsAll = (%d,%d,%d,%d), want (8192,4096,2048,512)", maxRX, curRX, maxTX, curTX)
	}
	args := buildRingIncreaseArgs("eth0", maxRX, curRX, maxTX, curTX)
	want := "-G eth0 tx 2048 rx 8192"
	if got := strings.Join(args, " "); got != want {
		t.Fatalf("asymmetric args = %q, want %q (#20682)", got, want)
	}

	// RX already at max 4096 while TX cur=512/max=2048 -> ONLY tx 2048 (must NOT shrink RX to 2048!).
	argsTXOnly := buildRingIncreaseArgs("eth0", 4096, 4096, 2048, 512)
	if got := strings.Join(argsTXOnly, " "); got != "-G eth0 tx 2048" {
		t.Fatalf("RX-at-max args = %q, want %q (#20682)", got, "-G eth0 tx 2048")
	}

	// TX already at max 2048 while RX cur=1024/max=4096 -> ONLY rx 4096.
	argsRXOnly := buildRingIncreaseArgs("eth0", 4096, 1024, 2048, 2048)
	if got := strings.Join(argsRXOnly, " "); got != "-G eth0 rx 4096" {
		t.Fatalf("TX-at-max args = %q, want %q", got, "-G eth0 rx 4096")
	}

	// Both maximal -> nil (no -G call).
	if argsNone := buildRingIncreaseArgs("eth0", 4096, 4096, 2048, 2048); len(argsNone) != 0 {
		t.Fatalf("both-maximal args = %v, want nil", argsNone)
	}
}

// #20826 & #20830: Unsupported ethtool -g must still configure independent
// RPS/RFS/XPS and RSS without attempting -G, and XPS must derive CPU affinity
// from the numeric tx-<N> queue number regardless of lexical/shuffled order.
func TestTuneInterfaceBuffersXPSNumericAndDecoupledFromRingQuery(t *testing.T) {
	origEthtool := runEthtool
	origGlob := tuneQueueGlob
	origWrite := tuneWriteFile
	origNumCPU := tuneNumCPU
	t.Cleanup(func() {
		runEthtool = origEthtool
		tuneQueueGlob = origGlob
		tuneWriteFile = origWrite
		tuneNumCPU = origNumCPU
	})

	tuneNumCPU = func() int { return 12 }

	// Lexical order for 12 queues (tx-0, tx-1, tx-10, tx-11, tx-2, ...) + one malformed entry.
	lexicalTX := []string{
		"/sys/class/net/eth0/queues/tx-0/xps_cpus",
		"/sys/class/net/eth0/queues/tx-1/xps_cpus",
		"/sys/class/net/eth0/queues/tx-10/xps_cpus",
		"/sys/class/net/eth0/queues/tx-11/xps_cpus",
		"/sys/class/net/eth0/queues/tx-2/xps_cpus",
		"/sys/class/net/eth0/queues/tx-bad/xps_cpus",
	}
	shuffledTX := []string{
		"/sys/class/net/eth0/queues/tx-2/xps_cpus",
		"/sys/class/net/eth0/queues/tx-11/xps_cpus",
		"/sys/class/net/eth0/queues/tx-0/xps_cpus",
		"/sys/class/net/eth0/queues/tx-10/xps_cpus",
		"/sys/class/net/eth0/queues/tx-1/xps_cpus",
		"/sys/class/net/eth0/queues/tx-bad/xps_cpus",
	}

	runCase := func(ringErr error, txPaths []string) (writes map[string]string, sawSetRing, sawRSS bool) {
		writes = make(map[string]string)
		runEthtool = func(args ...string) ([]byte, error) {
			if len(args) > 0 && args[0] == "-g" {
				if ringErr != nil {
					return nil, ringErr
				}
				return []byte("Pre-set maximums:\nRX: 4096\nTX: 4096\nCurrent hardware settings:\nRX: 4096\nTX: 4096\n"), nil
			}
			if len(args) > 0 && args[0] == "-G" {
				sawSetRing = true
			}
			if len(args) > 0 && args[0] == "-X" {
				sawRSS = true
			}
			return nil, nil
		}
		tuneQueueGlob = func(pattern string) ([]string, error) {
			if strings.Contains(pattern, "rx-") {
				return []string{"/sys/class/net/eth0/queues/rx-0/rps_cpus"}, nil
			}
			return txPaths, nil
		}
		tuneWriteFile = func(path string, data []byte, _ os.FileMode) error {
			writes[path] = string(data)
			return nil
		}
		res := &CompileResult{ethtoolApplied: make(map[string]bool)}
		res.tuneInterfaceBuffers(&netlink.Device{LinkAttrs: netlink.LinkAttrs{
			Name: "eth0", Index: 5, TxQLen: 10000, EncapType: "ether",
		}})
		return writes, sawSetRing, sawRSS
	}

	// Unsupported -g query: no -G attempted, RPS/RFS/XPS + RSS all programmed (#20830).
	writesLex, sawSetRing, sawRSS := runCase(errors.New("EOPNOTSUPP"), lexicalTX)
	if sawSetRing {
		t.Fatal("must not call ethtool -G when -g fails (#20830)")
	}
	if !sawRSS {
		t.Fatal("must still apply RSS when -g fails (#20830)")
	}
	if writesLex["/proc/sys/net/core/rps_sock_flow_entries"] != "32768" {
		t.Fatalf("missing RFS write when -g fails: %+v (#20830)", writesLex)
	}
	if writesLex["/sys/class/net/eth0/queues/rx-0/rps_cpus"] == "" ||
		writesLex["/sys/class/net/eth0/queues/rx-0/rps_flow_cnt"] != "32768" {
		t.Fatalf("missing RPS/RFS queue writes when -g fails: %+v (#20830)", writesLex)
	}
	// Numeric XPS affinity (#20826): tx-2 -> CPU 2, tx-10 -> CPU 10, tx-bad skipped.
	if got := writesLex["/sys/class/net/eth0/queues/tx-2/xps_cpus"]; got != singleCPUMask(2) {
		t.Fatalf("tx-2 xps_cpus = %q, want %q (#20826)", got, singleCPUMask(2))
	}
	if got := writesLex["/sys/class/net/eth0/queues/tx-10/xps_cpus"]; got != singleCPUMask(10) {
		t.Fatalf("tx-10 xps_cpus = %q, want %q (#20826)", got, singleCPUMask(10))
	}
	if _, wroteBad := writesLex["/sys/class/net/eth0/queues/tx-bad/xps_cpus"]; wroteBad {
		t.Fatal("malformed tx-bad queue path must be skipped (#20826)")
	}

	// Shuffled order + supported -g must yield identical steering plan.
	writesShuf, _, _ := runCase(nil, shuffledTX)
	for path, want := range writesLex {
		if writesShuf[path] != want {
			t.Fatalf("path %s differs between lexical/unsupported-g (%q) and shuffled/supported-g (%q)",
				path, want, writesShuf[path])
		}
	}
}

type fakeMapIter20708 struct {
	limit int
	pos   int
	err   error
}

func (f *fakeMapIter20708) Next(_, _ interface{}) bool {
	if f.pos >= f.limit {
		return false
	}
	f.pos++
	return true
}

func (f *fakeMapIter20708) Err() error { return f.err }

// #20708: countMapEntries must return an error when iter.Err() is non-nil
// after yielding partial keys, while clean 2-key and empty scans succeed.
func TestCountMapEntriesFailsClosedOnIteratorError(t *testing.T) {
	if n, err := countMapEntries(&fakeMapIter20708{limit: 2, err: errors.New("EFAULT")}); err == nil || n != 0 {
		t.Fatalf("errored iter = (%d, %v), want (0, non-nil) (#20708)", n, err)
	}
	if n, err := countMapEntries(&fakeMapIter20708{limit: 2}); err != nil || n != 2 {
		t.Fatalf("clean 2-key iter = (%d, %v), want (2, nil)", n, err)
	}
	if n, err := countMapEntries(&fakeMapIter20708{limit: 0}); err != nil || n != 0 {
		t.Fatalf("clean empty iter = (%d, %v), want (0, nil)", n, err)
	}
}

// #20780: Provisional NAT counter ID assignment uses an O(1) inverse used-ID
// index while keeping final sorted IDs identical across orderings.
func TestAssignNATCounterIDLinearProvisionalAndOrderInvariant(t *testing.T) {
	const count = 1000
	rForward := &CompileResult{NATCounterIDs: make(map[string]uint32, count)}
	for i := 0; i < count; i++ {
		id := assignNATCounterID(rForward, "snat", "rs", fmt.Sprintf("rule-%04d", i))
		if id == 0 {
			t.Fatalf("zero counter ID for rule-%04d", i)
		}
	}
	if len(rForward.natCounterIDsUsed) != count {
		t.Fatalf("natCounterIDsUsed len = %d, want %d (#20780)", len(rForward.natCounterIDsUsed), count)
	}
	finalizeNATCounterIDs(rForward)

	rReverse := &CompileResult{NATCounterIDs: make(map[string]uint32, count)}
	for i := count - 1; i >= 0; i-- {
		assignNATCounterID(rReverse, "snat", "rs", fmt.Sprintf("rule-%04d", i))
	}
	finalizeNATCounterIDs(rReverse)

	for k, id := range rForward.NATCounterIDs {
		if rReverse.NATCounterIDs[k] != id {
			t.Fatalf("key %s ID mismatch across orderings: %d vs %d", k, id, rReverse.NATCounterIDs[k])
		}
	}
}

// #20881: Go ShimMaxInterfaces and parseCDefineIntValue must accept trailing
// C block/line comments on MAX_INTERFACES and reject missing or non-numeric defines.
func TestShimMaxInterfacesParsesTrailingCComments(t *testing.T) {
	for _, tc := range []struct {
		name string
		text string
		want string
		ok   bool
	}{
		{"plain", "#define MAX_INTERFACES 65536\n", "65536", true},
		{"block-comment", "#define MAX_INTERFACES 65536 /* 64k ifaces */\n", "65536", true},
		{"line-comment", "#define MAX_INTERFACES 65536 // max\n", "65536", true},
		{"missing", "#define OTHER 10\n", "", false},
		{"non-numeric", "#define MAX_INTERFACES FOO\n", "", false},
	} {
		got, ok := parseCDefineIntValue(tc.text, "MAX_INTERFACES")
		if ok != tc.ok || got != tc.want {
			t.Fatalf("parseCDefineIntValue(%s) = (%q,%v), want (%q,%v) (#20881)", tc.name, got, ok, tc.want, tc.ok)
		}
	}

	repoRoot := t.TempDir()
	headerDir := filepath.Join(repoRoot, "bpf", "headers")
	if err := os.MkdirAll(headerDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(headerDir, "xpf_common.h"), []byte("#define MAX_INTERFACES 65536 /* trailing comment */\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if mi, err := ShimMaxInterfaces(repoRoot); err != nil || mi != "65536" {
		t.Fatalf("ShimMaxInterfaces(trailing-comment) = (%q, %v), want (65536, nil) (#20881)", mi, err)
	}
}
