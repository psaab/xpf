package grpcapi

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/psaab/xpf/pkg/config"
	pb "github.com/psaab/xpf/pkg/grpcapi/xpfv1"
)

// #19605: remote ShowCompare{Impact: true} must compute impact server-side from
// unredacted snapshot pairs so credential-only rotations (e.g., encrypted-password,
// BGP authentication-key, web-management api-auth) match local planning while
// never exposing old or new credential values in the returned summary.
func TestShowCompareImpactDetectsCredentialOnlyRotationWithoutLeaking_19605(t *testing.T) {
	store := newConfigStore(t, filepath.Join(t.TempDir(), "xpf.conf"))
	if err := store.EnterConfigure(); err != nil {
		t.Fatalf("EnterConfigure: %v", err)
	}

	oldRootHash := "$6$oldsaltsalt$" + strings.Repeat("a", 86)
	newRootHash := "$6$newsaltsalt$" + strings.Repeat("b", 86)
	oldBGPKey := "super-secret-bgp-key-alpha"
	newBGPKey := "super-secret-bgp-key-beta"

	baseCfg := `
system {
    host-name cred-box;
    root-authentication {
        encrypted-password "` + oldRootHash + `";
    }
}
protocols {
    bgp {
        local-as 65001;
        group ext {
            type external;
            authentication-key "` + oldBGPKey + `";
            neighbor 198.51.100.2 {
                peer-as 65002;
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

	srv := &Server{store: store}

	// Control 1: unchanged credentials -> impact: none.
	respNone, err := srv.ShowCompare(context.Background(), &pb.ShowCompareRequest{Impact: true})
	if err != nil {
		t.Fatalf("ShowCompare(Impact, unchanged): %v", err)
	}
	if !strings.Contains(respNone.Output, "impact: none") {
		t.Fatalf("unchanged credentials output = %q, want impact: none", respNone.Output)
	}

	// Case 1: rotate only root-authentication encrypted-password.
	if err := store.Set([]string{"system", "root-authentication", "encrypted-password", newRootHash}); err != nil {
		t.Fatalf("Set root encrypted-password: %v", err)
	}
	respRoot, err := srv.ShowCompare(context.Background(), &pb.ShowCompareRequest{Impact: true})
	if err != nil {
		t.Fatalf("ShowCompare(Impact, root rotation): %v", err)
	}
	if !respRoot.GetImpactComputed() {
		t.Fatalf("#19605: ShowCompare(Impact=true) returned ImpactComputed=false, want true")
	}
	activeTree, candTree := store.CompareTrees()
	wantRoot := config.RenderImpactPlan(config.PlanConfigImpact(activeTree, candTree))
	if respRoot.Output != wantRoot {
		t.Fatalf("#19605: remote root-credential impact diverged from local:\ngot:\n%s\nwant:\n%s", respRoot.Output, wantRoot)
	}
	if !strings.Contains(respRoot.Output, "system root-authentication") {
		t.Fatalf("#19605: root-credential rotation reported no system root-authentication delta:\n%s", respRoot.Output)
	}
	if strings.Contains(respRoot.Output, oldRootHash) || strings.Contains(respRoot.Output, newRootHash) {
		t.Fatalf("#19605: impact output leaked root credential material:\n%s", respRoot.Output)
	}

	// Case 2: revert root and rotate only BGP authentication-key (service-restart).
	if err := store.Rollback(0); err != nil {
		t.Fatalf("Rollback(0): %v", err)
	}
	if err := store.Set([]string{"protocols", "bgp", "group", "ext", "authentication-key", newBGPKey}); err != nil {
		t.Fatalf("Set bgp auth key: %v", err)
	}
	respBGP, err := srv.ShowCompare(context.Background(), &pb.ShowCompareRequest{Impact: true})
	if err != nil {
		t.Fatalf("ShowCompare(Impact, bgp key rotation): %v", err)
	}
	if !strings.Contains(respBGP.Output, "service-restart") || !strings.Contains(respBGP.Output, "protocols bgp") {
		t.Fatalf("#19605: BGP credential-only rotation missing service-restart/protocols bgp:\n%s", respBGP.Output)
	}
	if strings.Contains(respBGP.Output, oldBGPKey) || strings.Contains(respBGP.Output, newBGPKey) {
		t.Fatalf("#19605: impact output leaked BGP credential material:\n%s", respBGP.Output)
	}

	// Control 2: negative rollback_n with Impact=true still fails closed with InvalidArgument.
	if _, err := srv.ShowCompare(context.Background(), &pb.ShowCompareRequest{RollbackN: -1, Impact: true}); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("negative rollback_n with Impact=true: code = %v, want InvalidArgument", status.Code(err))
	}
}
