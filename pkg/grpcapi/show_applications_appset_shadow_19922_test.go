package grpcapi

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/configstore"
	pb "github.com/psaab/xpf/pkg/grpcapi/xpfv1"
)

func TestShowApplicationsShadowedPredefinedSetRetainsBuiltinMembers19922(t *testing.T) {
	store, err := configstore.New(filepath.Join(t.TempDir(), "xpf.conf"))
	if err != nil {
		t.Fatalf("configstore.New: %v", err)
	}
	if err := store.EnterConfigure(); err != nil {
		t.Fatalf("EnterConfigure: %v", err)
	}
	if err := store.SetFromInput("applications application-set junos-cifs application junos-ssh"); err != nil {
		t.Fatalf("SetFromInput: %v", err)
	}
	if _, err := store.Commit(); err != nil {
		t.Fatalf("Commit: %v", err)
	}

	srv := &Server{store: store}
	resp, err := srv.ShowText(context.Background(), &pb.ShowTextRequest{Topic: "applications"})
	if err != nil {
		t.Fatalf("ShowText(applications): %v", err)
	}
	out := resp.Output

	userIdx := strings.Index(out, "Application sets:")
	preIdx := strings.Index(out, "Predefined application sets:")
	if userIdx < 0 || preIdx < 0 || preIdx <= userIdx {
		t.Fatalf("missing expected section headers:\n%s", out)
	}
	userSec := out[userIdx:preIdx]
	preSec := out[preIdx:]

	// Active user override row must contain junos-ssh only.
	if !strings.Contains(userSec, "junos-cifs") || !strings.Contains(userSec, "members: junos-ssh\n") {
		t.Fatalf("user override section missing junos-ssh:\n%s", userSec)
	}
	// Shadowed predefined row must retain its two built-in members, never junos-ssh.
	var preLine string
	for _, ln := range strings.Split(preSec, "\n") {
		if strings.Contains(ln, "junos-cifs") {
			preLine = ln
			break
		}
	}
	if preLine == "" {
		t.Fatalf("junos-cifs missing from predefined section:\n%s", preSec)
	}
	if !strings.Contains(preLine, "junos-netbios-session") || !strings.Contains(preLine, "junos-smb-session") {
		t.Fatalf("predefined junos-cifs row lost built-in members: %q", preLine)
	}
	if strings.Contains(preLine, "junos-ssh") {
		t.Fatalf("predefined junos-cifs row borrowed user override member: %q", preLine)
	}
}
