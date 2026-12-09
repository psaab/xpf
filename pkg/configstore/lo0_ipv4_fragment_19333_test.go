package configstore

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/config"
)

// TestStoreCommitCheckRejectsLo0IPv4Fragment19333 pins the full configstore
// boundary for #19333:
//   - `commit check` (Store.CommitCheck) and `commit` (Store.Commit) hard-reject an
//     IPv4 lo0 input filter with `from is-fragment` BEFORE store promotion,
//     leaving the active config untouched;
//   - HA peer-effective strict check (#9619) rejects a cluster candidate whose
//     `groups node1` attaches an IPv4 lo0 `from is-fragment` filter even when
//     node0's own effective view has no lo0 filter;
//   - tolerant boot load (Store.Load) succeeds with a warning (#1960 no-brick)
//     when a pre-existing persisted config carries that filter.
//
// FAIL-ON-REVERT: removing the #19333 strict gate lets Check and Commit promote
// the uninstallable config and lets node0 commit a node1-poisoning cluster tree.
func TestStoreCommitCheckRejectsLo0IPv4Fragment19333(t *testing.T) {
	s, err := New(filepath.Join(t.TempDir(), "config.active"))
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	// Seed a valid initial active config so we can prove failed Commit does not
	// overwrite or promote over it.
	if err := s.EnterConfigure(); err != nil {
		t.Fatalf("EnterConfigure: %v", err)
	}
	for _, cmd := range []string{
		"firewall family inet filter protect-re term allow-ssh from protocol tcp",
		"firewall family inet filter protect-re term allow-ssh from destination-port 22",
		"firewall family inet filter protect-re term allow-ssh then accept",
		"firewall family inet filter protect-re term deny-rest then discard",
		"interfaces lo0 unit 0 family inet filter input protect-re",
	} {
		if err := s.SetFromInput(cmd); err != nil {
			t.Fatalf("SetFromInput(%q): %v", cmd, err)
		}
	}
	if _, err := s.Commit(); err != nil {
		t.Fatalf("seed Commit: %v", err)
	}
	seedGen, _ := s.ActiveSnapshot()

	// Candidate adds `from is-fragment` to the IPv4 lo0 input filter.
	for _, cmd := range []string{
		"firewall family inet filter protect-re term drop-frags from is-fragment",
		"firewall family inet filter protect-re term drop-frags then discard",
	} {
		if err := s.SetFromInput(cmd); err != nil {
			t.Fatalf("SetFromInput(%q): %v", cmd, err)
		}
	}

	if _, err := s.CommitCheck(); err == nil {
		t.Fatal("Store.CommitCheck (`commit check`) accepted IPv4 lo0 `from is-fragment` — must reject pre-promotion (#19333)")
	} else {
		for _, want := range []string{"inet", "protect-re", "drop-frags", "is-fragment", "#13955"} {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("Store.CommitCheck error missing %q: %v", want, err)
			}
		}
	}

	if _, err := s.Commit(); err == nil {
		t.Fatal("Store.Commit promoted IPv4 lo0 `from is-fragment` — must reject pre-promotion (#19333)")
	}
	afterGen, _ := s.ActiveSnapshot()
	if afterGen != seedGen {
		t.Fatalf("failed Commit mutated active generation: before=%d after=%d", seedGen, afterGen)
	}

	// HA peer-effective strict gate (#9619): node0 has no lo0 filter, but
	// `groups node1` binds an IPv4 lo0 filter with `from is-fragment`. Checking
	// on node0 must reject so config-sync cannot trap node1 on restart.
	haText := `groups {
    node0 {
        chassis {
            cluster {
                node 0;
            }
        }
    }
    node1 {
        chassis {
            cluster {
                node 1;
            }
        }
        interfaces {
            lo0 {
                unit 0 {
                    family inet {
                        filter {
                            input peer-re;
                        }
                    }
                }
            }
        }
    }
}
chassis {
    cluster {
        cluster-id 1;
        reth-count 2;
        authentication-key "lo0-frag-19333-cluster-psk-long";
    }
}
firewall {
    family inet {
        filter peer-re {
            term drop-peer-frags {
                from {
                    is-fragment;
                }
                then discard;
            }
            term allow-rest {
                then accept;
            }
        }
    }
}
apply-groups "${node}";
`
	if _, err := CheckText(haText, 0); err == nil {
		t.Fatal("node0 CheckText accepted peer-only `groups node1` IPv4 lo0 `from is-fragment` — must reject before sync (#19333/#9619)")
	} else {
		for _, want := range []string{"node1", "peer-re", "drop-peer-frags", "#13955"} {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("peer-effective CheckText error missing %q: %v", want, err)
			}
		}
	}
	// Also pin Store.CommitCheck / Store.Commit on a SetNodeID(0) store directly.
	peerStore, err := New(filepath.Join(t.TempDir(), "xpf.conf"))
	if err != nil {
		t.Fatalf("New(peerStore): %v", err)
	}
	peerStore.SetNodeID(0)
	if err := peerStore.EnterConfigure(); err != nil {
		t.Fatalf("peerStore.EnterConfigure: %v", err)
	}
	if err := peerStore.LoadOverride(haText); err != nil {
		t.Fatalf("peerStore.LoadOverride: %v", err)
	}
	if _, err := peerStore.CommitCheck(); err == nil {
		t.Fatal("node0 Store.CommitCheck accepted peer-only `groups node1` IPv4 lo0 `from is-fragment` (#19333/#9619)")
	} else {
		for _, want := range []string{"node1", "peer-re", "drop-peer-frags", "#13955"} {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("peerStore.CommitCheck error missing %q: %v", want, err)
			}
		}
	}
	if _, err := peerStore.Commit(); err == nil {
		t.Fatal("node0 Store.Commit promoted peer-only `groups node1` IPv4 lo0 `from is-fragment` (#19333/#9619)")
	}
	if peerStore.ActiveConfig() != nil {
		t.Fatal("failed peerStore.Commit must not promote active config")
	}

	// Tolerant boot load (#1960 no-brick): a pre-existing persisted config in
	// configdb with IPv4 lo0 `from is-fragment` still loads on restart with a
	// warning.
	persisted := `firewall {
    family inet {
        filter protect-re {
            term drop-frags {
                from {
                    is-fragment;
                }
                then discard;
            }
            term allow-rest {
                then accept;
            }
        }
    }
}
interfaces {
    lo0 {
        unit 0 {
            family inet {
                filter {
                    input protect-re;
                }
            }
        }
    }
}
`
	persistedTree, errs := config.NewParser(persisted).Parse()
	if len(errs) > 0 {
		t.Fatalf("parse persisted fixture: %v", errs[0])
	}
	loadPath := filepath.Join(t.TempDir(), "xpf.conf")
	loadStore, err := New(loadPath)
	if err != nil {
		t.Fatalf("New(loadStore): %v", err)
	}
	if err := loadStore.db.WriteActive(persistedTree); err != nil {
		t.Fatalf("db.WriteActive: %v", err)
	}
	if err := loadStore.Load(); err != nil {
		t.Fatalf("Store.Load must remain tolerant on pre-existing persisted IPv4 lo0 is-fragment (#1960): %v", err)
	}
	active := loadStore.ActiveConfig()
	if active == nil {
		t.Fatal("Store.Load produced nil ActiveConfig")
	}
	foundWarn := false
	for _, w := range active.Warnings {
		if strings.Contains(w, "protect-re") && strings.Contains(w, "drop-frags") && strings.Contains(w, "#13955") {
			foundWarn = true
			break
		}
	}
	if !foundWarn {
		t.Fatalf("Store.Load missing #19333/#13955 warning; got: %v", active.Warnings)
	}

	// Tolerant HA peer-sync (#1960): SyncApply on a standby receiving a legacy
	// config carrying IPv4 lo0 `from is-fragment` warns without bricking sync.
	syncStore, err := New(filepath.Join(t.TempDir(), "xpf.conf"))
	if err != nil {
		t.Fatalf("New(syncStore): %v", err)
	}
	syncedCfg, err := syncStore.SyncApply(persisted, nil)
	if err != nil {
		t.Fatalf("Store.SyncApply must remain tolerant on legacy IPv4 lo0 is-fragment (#1960): %v", err)
	}
	foundSyncWarn := false
	for _, w := range syncedCfg.Warnings {
		if strings.Contains(w, "protect-re") && strings.Contains(w, "drop-frags") && strings.Contains(w, "#13955") {
			foundSyncWarn = true
			break
		}
	}
	if !foundSyncWarn {
		t.Fatalf("Store.SyncApply missing #19333/#13955 warning; got: %v", syncedCfg.Warnings)
	}
}
