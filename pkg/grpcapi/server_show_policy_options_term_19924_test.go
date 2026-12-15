package grpcapi

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/configstore"
	pb "github.com/psaab/xpf/pkg/grpcapi/xpfv1"
)

func TestGRPCShowPolicyOptionsNamedTermActions19924(t *testing.T) {
	store, err := configstore.New(filepath.Join(t.TempDir(), "xpf.conf"))
	if err != nil {
		t.Fatalf("configstore.New: %v", err)
	}
	if err := store.EnterConfigure(); err != nil {
		t.Fatalf("EnterConfigure: %v", err)
	}
	for _, cmd := range []string{
		"policy-options community c-add members 65000:100",
		"policy-options community c-del members 65000:200",
		"policy-options policy-statement ps-mod term t-cont then local-preference 200",
		"policy-options policy-statement ps-mod term t-cont then metric 0",
		"policy-options policy-statement ps-mod term t-cont then metric-type 2",
		"policy-options policy-statement ps-mod term t-cont then origin igp",
		"policy-options policy-statement ps-mod term t-cont then as-path-prepend \"65001 65001\"",
		"policy-options policy-statement ps-mod term t-cont then community delete c-del",
		"policy-options policy-statement ps-mod term t-cont then community add c-add",
		"policy-options policy-statement ps-mod term t-cont then next term",
		"policy-options policy-statement ps-mod term t-zero then local-preference 0",
		"policy-options policy-statement ps-mod term t-zero then next policy",
		"policy-options policy-statement ps-mod term t-term then accept",
	} {
		if err := store.SetFromInput(cmd); err != nil {
			t.Fatalf("SetFromInput(%q): %v", cmd, err)
		}
	}
	if _, err := store.Commit(); err != nil {
		t.Fatalf("Commit: %v", err)
	}

	srv := &Server{store: store}
	resp, err := srv.ShowText(context.Background(), &pb.ShowTextRequest{Topic: "policy-options"})
	if err != nil {
		t.Fatalf("ShowText(policy-options): %v", err)
	}
	out := resp.Output

	for _, want := range []string{
		"    term t-cont:\n",
		"      then next term\n",
		"      then local-preference 200\n",
		"      then metric 0\n",
		"      then metric-type 2\n",
		"      then origin igp\n",
		"      then as-path-prepend 65001 65001\n",
		"      then community delete c-del\n",
		"      then community add 65000:100\n",
		"    term t-zero:\n",
		"      then next policy\n",
		"      then local-preference 0\n",
		"    term t-term:\n",
		"      then accept\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("gRPC ShowText(policy-options) missing %q:\n%s", want, out)
		}
	}
}
