package grpcapi

import (
	"path/filepath"
	"testing"

	"github.com/psaab/xpf/pkg/configstore"
	pb "github.com/psaab/xpf/pkg/grpcapi/xpfv1"
)

// #19258: gRPC coverage proving a [view configure] class without PermAll is
// refused mutations to `system archival`, `security ssh-known-hosts`, and
// their ancestors across Set/Delete/Load/Rollback/Commit, while built-in
// super-user and non-fenced security subtrees stay allowed.

func TestGRPCArchivalAndSSHKnownHostsFenced19258(t *testing.T) {
	store, err := configstore.New(filepath.Join(t.TempDir(), "xpf.conf"))
	if err != nil {
		t.Fatalf("New store: %v", err)
	}
	if err := store.EnterConfigure(); err != nil {
		t.Fatalf("EnterConfigure: %v", err)
	}
	for _, line := range []string{
		"system login class limited permissions [ configure view ]",
		"system host-name base-19258",
	} {
		if err := store.SetFromInput(line); err != nil {
			t.Fatalf("seed %q: %v", line, err)
		}
	}
	if _, err := store.Commit(); err != nil {
		t.Fatalf("seed commit: %v", err)
	}
	store.ExitConfigure()
	if err := store.EnterConfigure(); err != nil {
		t.Fatalf("re-enter configure: %v", err)
	}

	cfg := store.ActiveConfig()
	s := &Server{store: store}

	denied := []struct {
		name, label string
		req         any
	}{
		{"set archival transfer-on-commit", "Set", &pb.SetRequest{Input: "set system archival configuration transfer-on-commit"}},
		{"set archival archive-sites", "Set", &pb.SetRequest{Input: `system archival configuration archive-sites "scp://drop@h/in"`}},
		{"set ssh-known-hosts", "Set", &pb.SetRequest{Input: "security ssh-known-hosts host h ed25519-key AAAAC3NzaC1lZDI1NTE5AAAAITest"}},
		{"delete system archival", "Delete", &pb.DeleteRequest{Input: "system archival"}},
		{"delete security ssh-known-hosts", "Delete", &pb.DeleteRequest{Input: "security ssh-known-hosts"}},
		{"delete security ancestor", "Delete", &pb.DeleteRequest{Input: "security"}},
		{"deactivate security via Set", "Set", &pb.SetRequest{Input: "deactivate security"}},
		{"load merge archival", "Load", &pb.LoadRequest{Mode: "merge", Content: "set system archival configuration transfer-on-commit"}},
		{"load set known-hosts", "Load", &pb.LoadRequest{Mode: "set", Content: "set security ssh-known-hosts host h ed25519-key AAAAC3NzaC1lZDI1NTE5AAAAITest"}},
		{"load group-expanded archival", "Load", &pb.LoadRequest{Mode: "merge", Content: "groups { G { system { archival { configuration { transfer-on-commit; } } } } } apply-groups G;"}},
		{"load override", "Load", &pb.LoadRequest{Mode: "override", Content: "set system host-name ok"}},
		{"rollback 1", "Rollback", &pb.RollbackRequest{N: 1}},
	}
	for _, tc := range denied {
		if err := s.authorizeRPCConfigMutation(cfg, "limited", method9633(tc.label), tc.req); err == nil {
			t.Errorf("gRPC %s ALLOWED for [view configure] (#19258)", tc.name)
		}
		if err := s.authorizeRPCConfigMutation(cfg, "super-user", method9633(tc.label), tc.req); err != nil {
			t.Errorf("gRPC super-user refused %s: %v", tc.name, err)
		}
	}

	// Non-fenced sibling stays allowed.
	if err := s.authorizeRPCConfigMutation(cfg, "limited", method9633("Set"),
		&pb.SetRequest{Input: "security zones security-zone trust description ok"}); err != nil {
		t.Fatalf("gRPC non-fenced security zones refused: %v", err)
	}

	// Group-expanded commit carrying archival is refused for limited, allowed for super-user.
	if err := store.SetFromInput("groups G system archival configuration transfer-on-commit"); err != nil {
		t.Fatalf("stage group: %v", err)
	}
	if err := store.SetFromInput("apply-groups G"); err != nil {
		t.Fatalf("stage apply-groups: %v", err)
	}
	if err := s.authorizeRPCConfigMutation(cfg, "limited", method9633("Commit"), &pb.CommitRequest{}); err == nil {
		t.Error("gRPC Commit of group-expanded archival ALLOWED for [view configure] (#19258)")
	}
	if err := s.authorizeRPCConfigMutation(cfg, "super-user", method9633("Commit"), &pb.CommitRequest{}); err != nil {
		t.Errorf("gRPC super-user Commit refused: %v", err)
	}
}
