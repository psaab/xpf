package configstore

import (
	"path/filepath"
	"strings"
	"testing"
)

// TestStrictCompileSkipsPeerCloneStandalone_19841 pins #19841: standalone strict
// compilation (nodeID < 0, or any nodeID without a cluster peer) must perform
// zero peer-preparation tree clones, while a two-node cluster node (0 or 1)
// performs exactly one isolated peer clone without mutating the candidate tree.
func TestStrictCompileSkipsPeerCloneStandalone_19841(t *testing.T) {
	var prepares int
	prev := strictPeerPrepareHook
	strictPeerPrepareHook = func() { prepares++ }
	t.Cleanup(func() { strictPeerPrepareHook = prev })

	const standaloneCfg = `
system {
    host-name standalone-19841;
}
interfaces {
    ge-0/0/0 {
        unit 0 {
            family inet {
                address 10.198.41.1/24;
            }
        }
    }
}
`
	t.Run("CheckText standalone skips peer clone", func(t *testing.T) {
		prepares = 0
		cfg, err := CheckText(standaloneCfg, -1)
		if err != nil {
			t.Fatalf("CheckText standalone: %v", err)
		}
		if cfg == nil || cfg.System.HostName != "standalone-19841" {
			t.Fatalf("compiled hostname = %v, want standalone-19841", cfg)
		}
		if prepares != 0 {
			t.Fatalf("standalone CheckText prepared peer clone %d times, want 0", prepares)
		}
	})

	t.Run("Store CommitCheck standalone skips peer clone", func(t *testing.T) {
		prepares = 0
		s := newTestStoreAt(t, filepath.Join(t.TempDir(), "standalone"))
		if err := s.EnterConfigure(); err != nil {
			t.Fatalf("EnterConfigure: %v", err)
		}
		if err := s.LoadOverride(standaloneCfg); err != nil {
			t.Fatalf("LoadOverride: %v", err)
		}
		cfg, err := s.CommitCheck()
		if err != nil {
			t.Fatalf("CommitCheck standalone: %v", err)
		}
		if cfg == nil || cfg.System.HostName != "standalone-19841" {
			t.Fatalf("compiled hostname = %v, want standalone-19841", cfg)
		}
		if prepares != 0 {
			t.Fatalf("standalone CommitCheck prepared peer clone %d times, want 0", prepares)
		}
	})

	t.Run("Clustered node prepares exactly one isolated peer clone", func(t *testing.T) {
		prepares = 0
		s := newTestStoreAt(t, filepath.Join(t.TempDir(), "cluster"))
		s.SetNodeID(0)
		if err := s.EnterConfigure(); err != nil {
			t.Fatalf("EnterConfigure: %v", err)
		}
		if err := s.LoadOverride(ipipPeerRetiredPlusIpip); err != nil {
			t.Fatalf("LoadOverride: %v", err)
		}
		candBefore := s.CandidateTree().Format()
		_, err := s.CommitCheck()
		if err == nil || !strings.Contains(err.Error(), "mode ipip") {
			t.Fatalf("clustered CommitCheck err = %v, want peer IPIP rejection", err)
		}
		if prepares != 1 {
			t.Fatalf("clustered CommitCheck prepared peer clone %d times, want 1", prepares)
		}
		if got := s.CandidateTree().Format(); got != candBefore {
			t.Fatalf("peer preparation mutated candidate tree:\nbefore:\n%s\nafter:\n%s", candBefore, got)
		}
	})
}
