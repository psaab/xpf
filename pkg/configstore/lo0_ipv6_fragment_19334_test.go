package configstore

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/config"
)

// TestStoreCommitCheckRejectsLo0IPv6Fragment19334 pins the full configstore
// boundary for #19334:
//   - `commit check` (Store.CommitCheck) and `commit` (Store.Commit) hard-reject an
//     IPv6 lo0 input filter with `from is-fragment` BEFORE store promotion,
//     leaving the active config untouched;
//   - HA peer-effective strict check (#9619) rejects a cluster candidate whose
//     `groups node1` attaches an IPv6 lo0 `from is-fragment` filter even when
//     node0's own effective view has no lo0 filter;
//   - tolerant boot load (Store.Load) and tolerant HA peer-sync (Store.SyncApply)
//     succeed with a #19334 warning (#1960 no-brick) when a pre-existing
//     persisted or peer-synced config carries that filter.
//
// FAIL-ON-REVERT: removing the #19334 strict gate lets Check and Commit promote
// the uninstallable config and lets node0 commit a node1-poisoning cluster tree.
func TestStoreCommitCheckRejectsLo0IPv6Fragment19334(t *testing.T) {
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
		"firewall family inet6 filter protect-re6 term allow-ssh from protocol tcp",
		"firewall family inet6 filter protect-re6 term allow-ssh from destination-port 22",
		"firewall family inet6 filter protect-re6 term allow-ssh then accept",
		"firewall family inet6 filter protect-re6 term deny-rest then discard",
		"interfaces lo0 unit 0 family inet6 filter input protect-re6",
	} {
		if err := s.SetFromInput(cmd); err != nil {
			t.Fatalf("SetFromInput(%q): %v", cmd, err)
		}
	}
	if _, err := s.Commit(); err != nil {
		t.Fatalf("seed Commit: %v", err)
	}
	seedGen, _ := s.ActiveSnapshot()

	// Candidate adds `from is-fragment` to the IPv6 lo0 input filter.
	for _, cmd := range []string{
		"firewall family inet6 filter protect-re6 term drop-frags6 from is-fragment",
		"firewall family inet6 filter protect-re6 term drop-frags6 then discard",
	} {
		if err := s.SetFromInput(cmd); err != nil {
			t.Fatalf("SetFromInput(%q): %v", cmd, err)
		}
	}

	if _, err := s.CommitCheck(); err == nil {
		t.Fatal("Store.CommitCheck (`commit check`) accepted IPv6 lo0 `from is-fragment` — must reject pre-promotion (#19334)")
	} else {
		for _, want := range []string{"inet6", "protect-re6", "drop-frags6", "is-fragment", "#19334"} {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("Store.CommitCheck error missing %q: %v", want, err)
			}
		}
	}

	if _, err := s.Commit(); err == nil {
		t.Fatal("Store.Commit promoted IPv6 lo0 `from is-fragment` — must reject pre-promotion (#19334)")
	}
	afterGen, _ := s.ActiveSnapshot()
	if afterGen != seedGen {
		t.Fatalf("failed Commit mutated active generation: before=%d after=%d", seedGen, afterGen)
	}

	// HA peer-effective strict gate (#9619): node0 has no lo0 filter, but
	// `groups node1` binds an IPv6 lo0 filter with `from is-fragment`. Checking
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
                    family inet6 {
                        filter {
                            input peer-re6;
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
        authentication-key "lo0-frag-19334-cluster-psk-long";
    }
}
firewall {
    family inet6 {
        filter peer-re6 {
            term drop-peer-frags6 {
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
		t.Fatal("node0 CheckText accepted peer-only `groups node1` IPv6 lo0 `from is-fragment` — must reject before sync (#19334/#9619)")
	} else {
		for _, want := range []string{"node1", "peer-re6", "drop-peer-frags6", "#19334"} {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("peer-effective CheckText error missing %q: %v", want, err)
			}
		}
	}

	// Pin Store.CommitCheck / Store.Commit on a SetNodeID(0) store directly.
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
		t.Fatal("node0 Store.CommitCheck accepted peer-only `groups node1` IPv6 lo0 `from is-fragment` (#19334/#9619)")
	} else {
		for _, want := range []string{"node1", "peer-re6", "drop-peer-frags6", "#19334"} {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("peerStore.CommitCheck error missing %q: %v", want, err)
			}
		}
	}
	if _, err := peerStore.Commit(); err == nil {
		t.Fatal("node0 Store.Commit promoted peer-only `groups node1` IPv6 lo0 `from is-fragment` (#19334/#9619)")
	}
	if peerStore.ActiveConfig() != nil {
		t.Fatal("failed peerStore.Commit must not promote active config")
	}

	// Tolerant boot load (#1960 no-brick): a pre-existing persisted config in
	// configdb with IPv6 lo0 `from is-fragment` still loads on restart with a
	// warning.
	persisted := `firewall {
    family inet6 {
        filter protect-re6 {
            term drop-frags6 {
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
            family inet6 {
                filter {
                    input protect-re6;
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
		t.Fatalf("Store.Load must remain tolerant on pre-existing persisted IPv6 lo0 is-fragment (#1960): %v", err)
	}
	active := loadStore.ActiveConfig()
	if active == nil {
		t.Fatal("Store.Load produced nil ActiveConfig")
	}
	foundWarn := false
	for _, w := range active.Warnings {
		if strings.Contains(w, "protect-re6") && strings.Contains(w, "drop-frags6") && strings.Contains(w, "#19334") {
			foundWarn = true
			break
		}
	}
	if !foundWarn {
		t.Fatalf("Store.Load missing #19334 warning; got: %v", active.Warnings)
	}

	// Tolerant HA peer-sync (#1960): SyncApply on a standby receiving a legacy
	// config carrying IPv6 lo0 `from is-fragment` warns without bricking sync.
	syncStore, err := New(filepath.Join(t.TempDir(), "xpf.conf"))
	if err != nil {
		t.Fatalf("New(syncStore): %v", err)
	}
	syncedCfg, err := syncStore.SyncApply(persisted, nil)
	if err != nil {
		t.Fatalf("Store.SyncApply must remain tolerant on legacy IPv6 lo0 is-fragment (#1960): %v", err)
	}
	foundSyncWarn := false
	for _, w := range syncedCfg.Warnings {
		if strings.Contains(w, "protect-re6") && strings.Contains(w, "drop-frags6") && strings.Contains(w, "#19334") {
			foundSyncWarn = true
			break
		}
	}
	if !foundSyncWarn {
		t.Fatalf("Store.SyncApply missing #19334 warning; got: %v", syncedCfg.Warnings)
	}
}
