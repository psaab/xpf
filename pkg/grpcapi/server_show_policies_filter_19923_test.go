package grpcapi

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/configstore"
	pb "github.com/psaab/xpf/pkg/grpcapi/xpfv1"
)

func TestShowTextPoliciesRejectsAdjacentSelectorKeyword19923(t *testing.T) {
	store, err := configstore.New(filepath.Join(t.TempDir(), "xpf.conf"))
	if err != nil {
		t.Fatalf("configstore.New: %v", err)
	}
	if err := store.EnterConfigure(); err != nil {
		t.Fatalf("EnterConfigure: %v", err)
	}
	for _, cmd := range []string{
		"security zones security-zone trust",
		"security zones security-zone untrust",
		"security policies from-zone trust to-zone untrust policy p1 match source-address any",
		"security policies from-zone trust to-zone untrust policy p1 match destination-address any",
		"security policies from-zone trust to-zone untrust policy p1 match application any",
		"security policies from-zone trust to-zone untrust policy p1 then permit",
	} {
		if err := store.SetFromInput(cmd); err != nil {
			t.Fatalf("SetFromInput(%q): %v", cmd, err)
		}
	}
	if _, err := store.Commit(); err != nil {
		t.Fatalf("Commit: %v", err)
	}

	srv := &Server{store: store}
	for _, topic := range []string{"policies-detail", "policies-hit-count"} {
		for _, badFilter := range []string{"from-zone to-zone", "to-zone from-zone", "from-zone trust to-zone"} {
			resp, err := srv.ShowText(context.Background(), &pb.ShowTextRequest{
				Topic:  topic,
				Filter: badFilter,
			})
			if err != nil {
				t.Fatalf("ShowText(%q, %q) transport error: %v", topic, badFilter, err)
			}
			if !strings.Contains(resp.Output, "invalid filter:") || !strings.Contains(resp.Output, "missing zone name") {
				t.Errorf("ShowText(%q, %q) did not return invalid-filter response (#19923):\n%s", topic, badFilter, resp.Output)
			}
		}
	}
}
