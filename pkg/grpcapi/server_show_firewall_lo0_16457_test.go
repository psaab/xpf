package grpcapi

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/dataplane"
	pb "github.com/psaab/xpf/pkg/grpcapi/xpfv1"
	xnft "github.com/psaab/xpf/pkg/nftables"
)

// #16457: gRPC `show firewall filter <lo0-filter>` and `show firewall`
// render the kernel inet xpf_lo0 count; non-lo0 filters are unchanged.
func TestShowTextFirewallFilterLo0KernelCounter16457(t *testing.T) {
	orig := readLo0CountersGRPC
	defer func() { readLo0CountersGRPC = orig }()
	calls := 0
	readLo0CountersGRPC = func() ([]xnft.Lo0Count, error) {
		calls++
		return []xnft.Lo0Count{{Counter: "ssh-deny", Packets: 42, Bytes: 4200}}, nil
	}

	store := newConfigStore(t, filepath.Join(t.TempDir(), "xpf.conf"))
	if err := store.EnterConfigure(); err != nil {
		t.Fatalf("EnterConfigure: %v", err)
	}
	for _, cmd := range []string{
		"firewall family inet filter protect-re term ssh from protocol tcp",
		"firewall family inet filter protect-re term ssh from destination-port 22",
		"firewall family inet filter protect-re term ssh then count ssh-deny",
		"firewall family inet filter protect-re term ssh then discard",
		"firewall family inet filter edge term t1 then accept",
		"interfaces lo0 unit 0 family inet filter input protect-re",
	} {
		if err := store.SetFromInput(cmd); err != nil {
			t.Fatalf("SetFromInput(%q): %v", cmd, err)
		}
	}
	if _, err := store.Commit(); err != nil {
		t.Fatalf("Commit: %v", err)
	}

	s := &Server{store: store, dp: &firewallFilterShowUserspaceDP{Manager: dataplane.New()}}

	resp, err := s.ShowText(context.Background(), &pb.ShowTextRequest{Topic: "firewall-filter:protect-re"})
	if err != nil {
		t.Fatalf("ShowText: %v", err)
	}
	if out := resp.GetOutput(); !strings.Contains(out, "Kernel lo0 counter ssh-deny: 42 packets, 4200 bytes") {
		t.Fatalf("output = %q, want kernel lo0 ssh-deny 42", out)
	}
	if calls == 0 {
		t.Fatal("kernel lo0 lookup never invoked for lo0 filter")
	}

	resp, err = s.ShowText(context.Background(), &pb.ShowTextRequest{Topic: "firewall"})
	if err != nil {
		t.Fatalf("ShowText firewall: %v", err)
	}
	if out := resp.GetOutput(); !strings.Contains(out, "Kernel lo0 counter ssh-deny: 42 packets, 4200 bytes") {
		t.Fatalf("all-filters output = %q, want kernel lo0 ssh-deny 42", out)
	}

	before := calls
	resp, err = s.ShowText(context.Background(), &pb.ShowTextRequest{Topic: "firewall-filter:edge"})
	if err != nil {
		t.Fatalf("ShowText edge: %v", err)
	}
	if out := resp.GetOutput(); strings.Contains(out, "Kernel lo0 counter") {
		t.Fatalf("edge output = %q, non-lo0 filter must not render kernel line", out)
	}
	if calls != before {
		t.Fatalf("lookup calls for non-lo0 = %d, want %d (unchanged)", calls, before)
	}
}

// #18729: gRPC `show firewall` and `show firewall filter <name>` must render
// the lo0 internal-traffic exemption BEFORE the first authored term for lo0
// filters (including cluster control/fabric links) and omit it for non-lo0
// filters.
func TestShowTextFirewallLo0InternalExemption18729(t *testing.T) {
	orig := readLo0CountersGRPC
	defer func() { readLo0CountersGRPC = orig }()
	readLo0CountersGRPC = func() ([]xnft.Lo0Count, error) { return nil, nil }

	store := newConfigStore(t, filepath.Join(t.TempDir(), "xpf.conf"))
	if err := store.EnterConfigure(); err != nil {
		t.Fatalf("EnterConfigure: %v", err)
	}
	for _, cmd := range []string{
		"chassis cluster cluster-id 1 node 0",
		"chassis cluster authentication-key test-cluster-secret-key-18729",
		"chassis cluster control-interface em0",
		"interfaces em0 unit 0 family inet address 10.99.0.1/24",
		"interfaces fab0 fabric-options member-interfaces ge-0/0/0",
		"firewall family inet filter protect-re term deny-all then discard",
		"firewall family inet filter edge term t1 then accept",
		"interfaces lo0 unit 0 family inet filter input protect-re",
	} {
		if err := store.SetFromInput(cmd); err != nil {
			t.Fatalf("SetFromInput(%q): %v", cmd, err)
		}
	}
	if _, err := store.Commit(); err != nil {
		t.Fatalf("Commit: %v", err)
	}

	s := &Server{store: store, dp: &firewallFilterShowUserspaceDP{Manager: dataplane.New()}}
	want := "  Internal exemption (lo0 input, evaluated before all terms): accept iif lo, em0, fab0, ge-0-0-0 (loopback and cluster control/fabric links; VRF-aware)"

	for _, topic := range []string{"firewall", "firewall-filter:protect-re"} {
		resp, err := s.ShowText(context.Background(), &pb.ShowTextRequest{Topic: topic})
		if err != nil {
			t.Fatalf("ShowText(%q): %v", topic, err)
		}
		out := resp.GetOutput()
		if !strings.Contains(out, want) {
			t.Fatalf("ShowText(%q) missing internal exemption %q:\n%s", topic, want, out)
		}
		if strings.Index(out, want) > strings.Index(out, "  Term: deny-all") {
			t.Fatalf("ShowText(%q) must render internal exemption BEFORE Term: deny-all:\n%s", topic, out)
		}
	}

	resp, err := s.ShowText(context.Background(), &pb.ShowTextRequest{Topic: "firewall-filter:edge"})
	if err != nil {
		t.Fatalf("ShowText edge: %v", err)
	}
	if strings.Contains(resp.GetOutput(), "Internal exemption") {
		t.Fatalf("non-lo0 filter must not render internal exemption:\n%s", resp.GetOutput())
	}
}
