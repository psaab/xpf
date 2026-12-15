package grpcapi

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/configstore"
	pb "github.com/psaab/xpf/pkg/grpcapi/xpfv1"
)

func TestGRPCShowPoliciesDetailSteeringOverrides19921(t *testing.T) {
	store, err := configstore.New(filepath.Join(t.TempDir(), "xpf.conf"))
	if err != nil {
		t.Fatalf("configstore.New: %v", err)
	}
	if err := store.EnterConfigure(); err != nil {
		t.Fatalf("EnterConfigure: %v", err)
	}
	cmds := []string{
		"security zones security-zone trust",
		"security zones security-zone untrust",
		"routing-instances wan-alt instance-type virtual-router",
		"class-of-service forwarding-classes queue 2 expedited-forwarding",
	}
	for _, scope := range []struct{ prefix, tag string }{
		{"security policies from-zone trust to-zone untrust", "zp"},
		{"security policies global", "gl"},
	} {
		for _, spec := range []struct {
			name string
			fc   string
			ri   string
		}{
			{scope.tag + "-plain", "", ""},
			{scope.tag + "-both", "expedited-forwarding", "wan-alt"},
			{scope.tag + "-fc-only", "expedited-forwarding", ""},
			{scope.tag + "-ri-only", "", "wan-alt"},
		} {
			cmds = append(cmds,
				scope.prefix+" policy "+spec.name+" match source-address any",
				scope.prefix+" policy "+spec.name+" match destination-address any",
				scope.prefix+" policy "+spec.name+" match application any",
				scope.prefix+" policy "+spec.name+" then permit",
			)
			if spec.fc != "" {
				cmds = append(cmds, scope.prefix+" policy "+spec.name+" then forwarding-class "+spec.fc)
			}
			if spec.ri != "" {
				cmds = append(cmds, scope.prefix+" policy "+spec.name+" then routing-instance "+spec.ri)
			}
		}
	}
	for _, cmd := range cmds {
		if err := store.SetFromInput(cmd); err != nil {
			t.Fatalf("SetFromInput(%q): %v", cmd, err)
		}
	}
	if _, err := store.Commit(); err != nil {
		t.Fatalf("Commit: %v", err)
	}

	srv := &Server{store: store}
	resp, err := srv.ShowText(context.Background(), &pb.ShowTextRequest{Topic: "policies-detail"})
	if err != nil {
		t.Fatalf("ShowText(policies-detail): %v", err)
	}
	out := resp.Output

	blockFor := func(name string) string {
		marker := "  Policy: " + name + ", "
		idx := strings.Index(out, marker)
		if idx < 0 {
			t.Fatalf("policy %q missing:\n%s", name, out)
		}
		rest := out[idx+len(marker):]
		if next := strings.Index(rest, "\n  Policy: "); next >= 0 {
			rest = rest[:next]
		}
		if next := strings.Index(rest, "\nGlobal policies:"); next >= 0 {
			rest = rest[:next]
		}
		return rest
	}

	for _, tag := range []string{"zp", "gl"} {
		plain := blockFor(tag + "-plain")
		if strings.Contains(plain, "Forwarding class:") || strings.Contains(plain, "Routing instance:") {
			t.Errorf("%s-plain unexpectedly showed steering lines:\n%s", tag, plain)
		}
		both := blockFor(tag + "-both")
		if !strings.Contains(both, "      Forwarding class: expedited-forwarding\n") || !strings.Contains(both, "      Routing instance: wan-alt\n") {
			t.Errorf("%s-both missing steering lines:\n%s", tag, both)
		}
		fcOnly := blockFor(tag + "-fc-only")
		if !strings.Contains(fcOnly, "      Forwarding class: expedited-forwarding\n") || strings.Contains(fcOnly, "Routing instance:") {
			t.Errorf("%s-fc-only wrong steering lines:\n%s", tag, fcOnly)
		}
		riOnly := blockFor(tag + "-ri-only")
		if strings.Contains(riOnly, "Forwarding class:") || !strings.Contains(riOnly, "      Routing instance: wan-alt\n") {
			t.Errorf("%s-ri-only wrong steering lines:\n%s", tag, riOnly)
		}
	}
}
