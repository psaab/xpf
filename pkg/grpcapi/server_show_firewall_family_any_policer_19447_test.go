package grpcapi

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/dataplane"
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
	pb "github.com/psaab/xpf/pkg/grpcapi/xpfv1"
)

// #19447: `show firewall` and `show firewall filter <name> [family inet|inet6]`
// must surface the shared `"any"`-scoped policer status for a `family any`
// filter (instead of losing visibility when looking up by "inet"/"inet6"),
// while keeping separately authored `family inet` and `family inet6` filters
// scoped to their independent per-family status rows.
func TestShowFirewallSurfacesSharedFamilyAnyPolicerStatus19447(t *testing.T) {
	store := newConfigStore(t, filepath.Join(t.TempDir(), "xpf.conf"))
	if err := store.EnterConfigure(); err != nil {
		t.Fatalf("EnterConfigure() error = %v", err)
	}
	for _, cmd := range []string{
		"firewall three-color-policer shared-p single-rate color-blind",
		"firewall three-color-policer shared-p single-rate committed-information-rate 1m",
		"firewall three-color-policer shared-p single-rate committed-burst-size 15k",
		"firewall three-color-policer shared-p single-rate excess-burst-size 30k",
		"firewall family any filter edge-any term meter then policer shared-p",
		"firewall family any filter edge-any term meter then accept",
		"firewall family inet filter edge-sep term meter then policer shared-p",
		"firewall family inet filter edge-sep term meter then accept",
		"firewall family inet6 filter edge-sep term meter then policer shared-p",
		"firewall family inet6 filter edge-sep term meter then accept",
	} {
		if err := store.SetFromInput(cmd); err != nil {
			t.Fatalf("SetFromInput(%q) error = %v", cmd, err)
		}
	}
	if _, err := store.Commit(); err != nil {
		t.Fatalf("Commit() error = %v", err)
	}

	s := &Server{
		store: store,
		dp: &firewallFilterShowUserspaceDP{
			Manager: dataplane.New(),
			status: dpuserspace.ProcessStatus{
				ThreeColorPolicerCounters: []dpuserspace.ThreeColorPolicerStatus{
					{
						ID:           10,
						Name:         "shared-p",
						Family:       "any",
						FilterName:   "edge-any",
						TermName:     "meter",
						Mode:         "single-rate",
						ColorBlind:   true,
						GreenPackets: 42,
						GreenBytes:   4200,
						RedPackets:   9,
						RedBytes:     900,
						DropPackets:  9,
						DropBytes:    900,
					},
					{
						ID:           11,
						Name:         "shared-p",
						Family:       "inet",
						FilterName:   "edge-sep",
						TermName:     "meter",
						Mode:         "single-rate",
						ColorBlind:   true,
						GreenPackets: 11,
						GreenBytes:   1100,
					},
					{
						ID:           12,
						Name:         "shared-p",
						Family:       "inet6",
						FilterName:   "edge-sep",
						TermName:     "meter",
						Mode:         "single-rate",
						ColorBlind:   true,
						GreenPackets: 22,
						GreenBytes:   2200,
					},
				},
			},
		},
	}

	for _, topic := range []string{"firewall-filter:edge-any:inet", "firewall-filter:edge-any:inet6"} {
		resp, err := s.ShowText(context.Background(), &pb.ShowTextRequest{Topic: topic})
		if err != nil {
			t.Fatalf("ShowText(%q) error = %v", topic, err)
		}
		out := resp.GetOutput()
		for _, want := range []string{
			"Policer shared-p (single-rate, color-blind, shared family any):",
			"green (conform):  42 packets, 4200 bytes",
			"dropped:          9 packets, 900 bytes",
		} {
			if !strings.Contains(out, want) {
				t.Fatalf("ShowText(%q) missing %q:\n%s", topic, want, out)
			}
		}
	}

	// Negative control: separately authored inet / inet6 filters keep their
	// own independent counts and are not labelled shared family any.
	v4Resp, err := s.ShowText(context.Background(), &pb.ShowTextRequest{Topic: "firewall-filter:edge-sep:inet"})
	if err != nil {
		t.Fatalf("ShowText(edge-sep:inet) error = %v", err)
	}
	if !strings.Contains(v4Resp.GetOutput(), "Policer shared-p (single-rate, color-blind):") ||
		!strings.Contains(v4Resp.GetOutput(), "green (conform):  11 packets, 1100 bytes") ||
		strings.Contains(v4Resp.GetOutput(), "22 packets") {
		t.Fatalf("edge-sep inet rendered wrong policer counters:\n%s", v4Resp.GetOutput())
	}
	v6Resp, err := s.ShowText(context.Background(), &pb.ShowTextRequest{Topic: "firewall-filter:edge-sep:inet6"})
	if err != nil {
		t.Fatalf("ShowText(edge-sep:inet6) error = %v", err)
	}
	if !strings.Contains(v6Resp.GetOutput(), "Policer shared-p (single-rate, color-blind):") ||
		!strings.Contains(v6Resp.GetOutput(), "green (conform):  22 packets, 2200 bytes") ||
		strings.Contains(v6Resp.GetOutput(), "11 packets") {
		t.Fatalf("edge-sep inet6 rendered wrong policer counters:\n%s", v6Resp.GetOutput())
	}

	// All-filters view surfaces both shared family-any and independent rows.
	var buf strings.Builder
	s.showFirewall(store.ActiveConfig(), &buf)
	allOut := buf.String()
	if strings.Count(allOut, "Policer shared-p (single-rate, color-blind, shared family any):") != 2 {
		t.Fatalf("showFirewall should surface shared family-any policer on both compiled arms:\n%s", allOut)
	}
	if !strings.Contains(allOut, "11 packets, 1100 bytes") || !strings.Contains(allOut, "22 packets, 2200 bytes") {
		t.Fatalf("showFirewall missing independent inet/inet6 policer counts:\n%s", allOut)
	}
}
