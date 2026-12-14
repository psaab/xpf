package grpcapi

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/config"
	pb "github.com/psaab/xpf/pkg/grpcapi/xpfv1"
)

// #19607: scoped remote ShowCompare{Path: ["interfaces"], Impact: true} must
// expand complete snapshots (including top-level groups definitions) BEFORE
// scoping to path so an inherited interface MTU change on an unchanged explicit
// interface stanza matches local PlanConfigImpactAtPath and omits unrelated
// out-of-scope edits.
func TestShowCompareImpactScopedPreservesInheritedGroupChanges_19607(t *testing.T) {
	store := newConfigStore(t, filepath.Join(t.TempDir(), "xpf.conf"))
	if err := store.EnterConfigure(); err != nil {
		t.Fatalf("EnterConfigure: %v", err)
	}
	baseCfg := `
groups {
    iface-defaults {
        interfaces {
            ge-0/0/0 {
                mtu 1500;
            }
        }
    }
}
system {
    host-name grp-box;
    login {
        class iface-ops {
            permissions [ view configure ];
            deny-configuration "^system";
        }
        class deny-ge1 {
            permissions [ view configure ];
            deny-configuration "^interfaces ge-0/0/1";
        }
    }
}
interfaces {
    apply-groups iface-defaults;
    ge-0/0/0 {
        unit 0 {
            family inet {
                address 10.0.0.1/24;
            }
        }
    }
}
`
	if err := store.LoadOverride(baseCfg); err != nil {
		t.Fatalf("LoadOverride: %v", err)
	}
	if _, err := store.Commit(); err != nil {
		t.Fatalf("Commit: %v", err)
	}

	// Stage an inherited MTU edit inside top-level `groups` (leaving explicit
	// `interfaces ge-0/0/0` untouched) plus an out-of-scope system edit.
	if err := store.Set([]string{"groups", "iface-defaults", "interfaces", "ge-0/0/0", "mtu", "9000"}); err != nil {
		t.Fatalf("Set group mtu: %v", err)
	}
	if err := store.Set([]string{"system", "host-name", "grp-box-v2"}); err != nil {
		t.Fatalf("Set host-name: %v", err)
	}

	srv := &Server{store: store}

	// 1. Global impact sees both inherited MTU and system host-name.
	globalResp, err := srv.ShowCompare(context.Background(), &pb.ShowCompareRequest{Impact: true})
	if err != nil {
		t.Fatalf("global ShowCompare(Impact): %v", err)
	}
	if !strings.Contains(globalResp.Output, "port mtu changed") || !strings.Contains(globalResp.Output, "system host-name") {
		t.Fatalf("global impact missing expected changes:\n%s", globalResp.Output)
	}

	// 2. Scoped `interfaces` impact MUST see inherited MTU, match local scoped
	// planning byte-for-byte, and NOT leak out-of-scope system changes.
	scopedResp, err := srv.ShowCompare(context.Background(), &pb.ShowCompareRequest{
		Path:   []string{"interfaces"},
		Impact: true,
	})
	if err != nil {
		t.Fatalf("scoped ShowCompare(Impact): %v", err)
	}
	activeTree, candTree := store.CompareTrees()
	wantScoped := config.RenderImpactPlan(config.PlanConfigImpactAtPath(activeTree, candTree, []string{"interfaces"}))
	if scopedResp.Output != wantScoped {
		t.Fatalf("#19607: scoped remote impact diverged from local:\ngot:\n%s\nwant:\n%s", scopedResp.Output, wantScoped)
	}
	if !strings.Contains(scopedResp.Output, "port-restart") || !strings.Contains(scopedResp.Output, "port mtu changed") {
		t.Fatalf("#19607: scoped remote impact dropped inherited MTU change:\n%s", scopedResp.Output)
	}
	if strings.Contains(scopedResp.Output, "system host-name") {
		t.Fatalf("#19607: scoped remote impact leaked out-of-scope system change:\n%s", scopedResp.Output)
	}

	// 3. Restricted class (deny-configuration "^system") is authorized for
	// scoped `interfaces` impact and gets the inherited MTU change via captured snaps.
	req := &pb.ShowCompareRequest{Path: []string{"interfaces"}, Impact: true}
	snaps, err := srv.authorizeRPCConfigRead(store.ActiveConfig(), "iface-ops", "/"+serviceName+"/ShowCompare", req)
	if err != nil {
		t.Fatalf("iface-ops scoped impact should be authorized, got err: %v", err)
	}
	ctx := context.WithValue(context.Background(), configReadSnapshotsKey{}, snaps)
	gatedResp, err := srv.ShowCompare(ctx, req)
	if err != nil {
		t.Fatalf("gated ShowCompare(Impact): %v", err)
	}
	if gatedResp.Output != wantScoped {
		t.Fatalf("gated scoped impact diverged:\ngot:\n%s\nwant:\n%s", gatedResp.Output, wantScoped)
	}

	// 4. Expanded-descendant RBAC: if the group injects a denied interface
	// (`ge-0/0/1`), class `deny-ge1` must be denied for scoped `interfaces` impact.
	if err := store.Set([]string{"groups", "iface-defaults", "interfaces", "ge-0/0/1", "mtu", "1500"}); err != nil {
		t.Fatalf("Set group ge-0/0/1: %v", err)
	}
	if _, err := srv.authorizeRPCConfigRead(store.ActiveConfig(), "deny-ge1", "/"+serviceName+"/ShowCompare", req); err == nil {
		t.Fatalf("#19607: deny-ge1 should be denied when top-level group injects ge-0/0/1 under interfaces")
	}
}

// #19606 + #19607: remote ShowCompare{Path: ["interfaces"], Impact: true} on a
// node1 store expands `${node}` as node1 before scoping.
func TestShowCompareImpactRemoteExpandsNode1BeforeScoping_19607(t *testing.T) {
	store := newConfigStore(t, filepath.Join(t.TempDir(), "xpf.conf"))
	store.SetNodeID(1)
	if err := store.EnterConfigure(); err != nil {
		t.Fatalf("EnterConfigure: %v", err)
	}
	baseCfg := `
groups {
    node0 {
        interfaces {
            ge-0/0/0 {
                mtu 1500;
            }
        }
    }
    node1 {
        interfaces {
            ge-0/0/0 {
                mtu 1500;
            }
        }
    }
}
apply-groups "${node}";
`
	if err := store.LoadOverride(baseCfg); err != nil {
		t.Fatalf("LoadOverride: %v", err)
	}
	if _, err := store.Commit(); err != nil {
		t.Fatalf("Commit: %v", err)
	}

	srv := &Server{store: store}
	if err := store.Set([]string{"groups", "node1", "interfaces", "ge-0/0/0", "mtu", "9000"}); err != nil {
		t.Fatalf("Set node1 mtu: %v", err)
	}
	respNode1, err := srv.ShowCompare(context.Background(), &pb.ShowCompareRequest{
		Path:   []string{"interfaces"},
		Impact: true,
	})
	if err != nil {
		t.Fatalf("ShowCompare(node1 edit): %v", err)
	}
	if !strings.Contains(respNode1.Output, "port-restart") || !strings.Contains(respNode1.Output, "port mtu changed") {
		t.Fatalf("#19606/#19607: remote node1 scoped impact missed node1 MTU change:\n%s", respNode1.Output)
	}

	if err := store.Rollback(0); err != nil {
		t.Fatalf("Rollback(0): %v", err)
	}
	if err := store.Set([]string{"groups", "node0", "interfaces", "ge-0/0/0", "mtu", "9000"}); err != nil {
		t.Fatalf("Set node0 mtu: %v", err)
	}
	respNode0, err := srv.ShowCompare(context.Background(), &pb.ShowCompareRequest{
		Path:   []string{"interfaces"},
		Impact: true,
	})
	if err != nil {
		t.Fatalf("ShowCompare(node0 edit): %v", err)
	}
	if !strings.Contains(respNode0.Output, "impact: none") {
		t.Fatalf("#19606/#19607: remote node1 scoped impact raised false alarm for node0-only edit:\n%s", respNode0.Output)
	}
}

// #19607: unscoped ShowCompare{Impact: true, Path: nil} when s.store == nil
// must fail closed for a restricted login class (never short-circuiting through
// AuthorizeExpandedConfigShowPathRendered with empty path).
func TestShowCompareImpactUnscopedNilStoreFailsClosed_19607(t *testing.T) {
	tree, errs := config.NewParser(`
system {
    login {
        class restricted-ops {
            permissions [ view configure ];
            deny-configuration "^system";
        }
    }
}
`).Parse()
	if len(errs) > 0 {
		t.Fatalf("Parse: %v", errs)
	}
	cfg, err := config.CompileConfig(tree)
	if err != nil {
		t.Fatalf("CompileConfig: %v", err)
	}
	srv := &Server{store: nil}
	req := &pb.ShowCompareRequest{Impact: true}
	if _, err := srv.authorizeRPCConfigRead(cfg, "restricted-ops", "/"+serviceName+"/ShowCompare", req); err == nil {
		t.Fatal("#19607: unscoped ShowCompare{Impact:true} with nil store allowed restricted class, want fail-closed denial")
	}
}
