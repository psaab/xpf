package cli

import (
	"bytes"
	"io"
	"net/netip"
	"os"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/bmp"
	"github.com/psaab/xpf/pkg/forwarding"
)

func captureStdout19579(t *testing.T, fn func() error) string {
	t.Helper()
	old := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	os.Stdout = w
	runErr := fn()
	_ = w.Close()
	os.Stdout = old
	var buf bytes.Buffer
	_, _ = io.Copy(&buf, r)
	_ = r.Close()
	if runErr != nil {
		t.Fatalf("command returned error: %v", runErr)
	}
	return buf.String()
}

func TestCLIShowBMPForwardingGroupsAndTestForwarding(t *testing.T) {
	mgr := forwarding.NewManager()
	if err := mgr.ApplyConfig(forwarding.ProgramConfig{
		Groups: []forwarding.GroupSpec{{
			Name:           "wan",
			RoutingTable:   forwarding.DefaultTable,
			Fallback:       forwarding.FallbackFIB,
			BGPEligibility: true,
			Members: []forwarding.MemberSpec{
				{Name: "isp-a", NextHop: netip.MustParseAddr("192.0.2.1"), Interface: "ge-0/0/0.0", Weight: 70},
				{Name: "isp-b", NextHop: netip.MustParseAddr("192.0.2.2"), Interface: "ge-0/0/1.0", Weight: 30},
			},
		}},
		Policies: []forwarding.PolicySpec{{
			Name:       "lan-steer",
			Interfaces: []string{"ge-0/0/2.0"},
			Terms:      []forwarding.TermSpec{{Name: "all", Group: "wan"}},
		}},
	}); err != nil {
		t.Fatalf("ApplyConfig: %v", err)
	}
	targets := mgr.EligibilityTargets(forwarding.DefaultTable)
	eb := forwarding.NewEligBuilder(1)
	eb.Add(netip.MustParsePrefix("203.0.113.0/24"), targets[netip.MustParseAddr("192.0.2.1")])
	mgr.SetEligibility(forwarding.DefaultTable, eb.Build(), forwarding.EligFresh)

	c := &CLI{}
	c.SetForwardingMgrFn(func() *forwarding.Manager { return mgr })
	c.SetBMPStatusFn(func(includeProv bool, limit int) bmp.StatusSnapshot {
		st := bmp.StatusSnapshot{
			Configured:  true,
			Listen:      "127.0.0.1:11019",
			Table:       "inet.0",
			State:       "fresh",
			PrefixCount: 1,
			Stats:       bmp.Stats{Connected: true, Messages: 12, Routes: 1, SysName: "frr-1"},
			Peers:       []bmp.PeerInfo{{Addr: netip.MustParseAddr("192.0.2.1"), AS: 65001, Up: true, Bound: true, Prefixes: 1}},
		}
		if includeProv {
			st.Provenance = []bmp.ProvenanceEntry{{Prefix: "203.0.113.0/24", Peers: []string{"192.0.2.1"}}}
		}
		return st
	})

	out := captureStdout19579(t, func() error { return c.dispatchOperational("show routing bmp") })
	if !strings.Contains(out, "127.0.0.1:11019") || !strings.Contains(out, "192.0.2.1") {
		t.Fatalf("unexpected `show routing bmp` output:\n%s", out)
	}

	out = captureStdout19579(t, func() error { return c.dispatchOperational("show bmp provenance") })
	if !strings.Contains(out, "203.0.113.0/24") {
		t.Fatalf("unexpected `show bmp provenance` output:\n%s", out)
	}

	out = captureStdout19579(t, func() error { return c.dispatchOperational("show forwarding-groups") })
	if !strings.Contains(out, "wan") || !strings.Contains(out, "isp-a") || !strings.Contains(out, "isp-b") {
		t.Fatalf("unexpected `show forwarding-groups` output:\n%s", out)
	}

	out = captureStdout19579(t, func() error { return c.dispatchOperational("show forwarding-policy") })
	if !strings.Contains(out, "lan-steer") || !strings.Contains(out, "all") {
		t.Fatalf("unexpected `show forwarding-policy` output:\n%s", out)
	}

	out = captureStdout19579(t, func() error {
		return c.dispatchOperational("test forwarding interface ge-0/0/2.0 source-ip 10.0.0.1 destination-ip 203.0.113.5 protocol tcp source-port 40000 destination-port 443")
	})
	if !strings.Contains(out, "Decision:  member -> isp-a") {
		t.Fatalf("unexpected `test forwarding` output:\n%s", out)
	}
}
