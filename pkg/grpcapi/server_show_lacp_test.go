package grpcapi

import (
	"context"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/configstore"
	pb "github.com/psaab/xpf/pkg/grpcapi/xpfv1"
)

func TestGRPCShowTextLACP_20932(t *testing.T) {
	store, err := configstore.New(t.TempDir())
	if err != nil {
		t.Fatalf("configstore.New: %v", err)
	}
	if err := store.EnterConfigure(); err != nil {
		t.Fatalf("EnterConfigure: %v", err)
	}
	for _, line := range []string{
		"interfaces ae0 aggregated-ether-options lacp active",
		"interfaces ae0 aggregated-ether-options lacp periodic fast",
		"interfaces ae0 aggregated-ether-options minimum-links 2",
		"interfaces ge-0/0/1 gigether-options 802.3ad ae0",
		"interfaces ge-0/0/2 gigether-options 802.3ad ae0",
	} {
		if err := store.SetFromInput(line); err != nil {
			t.Fatalf("SetFromInput(%q): %v", line, err)
		}
	}
	if _, err := store.Commit(); err != nil {
		t.Fatalf("Commit: %v", err)
	}

	srv := &Server{store: store}
	for _, tc := range []struct {
		topic string
		want  string
	}{
		{"lacp-interfaces", "Aggregated interface: ae0"},
		{"lacp-interfaces", "ge-0/0/1"},
		{"lacp-interfaces:ae0", "min-links: 2"},
		{"lacp-statistics", "RX-PDU"},
		{"lacp-statistics:ae0", "ge-0/0/2"},
	} {
		resp, err := srv.ShowText(context.Background(), &pb.ShowTextRequest{Topic: tc.topic})
		if err != nil {
			t.Fatalf("ShowText(%q): %v", tc.topic, err)
		}
		if !strings.Contains(resp.Output, tc.want) {
			t.Errorf("ShowText(%q) missing %q:\n%s", tc.topic, tc.want, resp.Output)
		}
	}
}
