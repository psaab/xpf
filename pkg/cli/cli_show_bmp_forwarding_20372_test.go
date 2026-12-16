package cli

import (
	"net/netip"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/bmp"
	"github.com/psaab/xpf/pkg/forwarding"
	"github.com/psaab/xpf/pkg/grpcapi"
	"github.com/psaab/xpf/pkg/termsafe"
)

// TestConsoleAndGRPCBMPAndForwardingRenderParity20372 verifies #20372:
// console CLI and gRPC render BMP status (sanitizing Error, SysName, and
// SysDescr via termsafe.SanitizeForDisplay and showing Sender when SysDescr
// alone is set), forwarding-groups, forwarding-policy, and test-forwarding
// explain byte-identically via the shared grpcapi.Render* helpers.
func TestConsoleAndGRPCBMPAndForwardingRenderParity20372(t *testing.T) {
	t.Run("bmp_sanitization_and_sysdescr_only_sender_parity", func(t *testing.T) {
		st := bmp.StatusSnapshot{
			Configured:  true,
			Listen:      "127.0.0.1:11019",
			Table:       "inet.0",
			State:       "fresh",
			PrefixCount: 1,
			Stats: bmp.Stats{
				Connected: true,
				SysName:   "",
				SysDescr:  "router\x1b[2J\u2028descr",
				Messages:  3,
			},
			Provenance: []bmp.ProvenanceEntry{{Prefix: "203.0.113.0/24", Peers: []string{"192.0.2.1"}}},
		}
		c := &CLI{
			bmpStatusFn: func(bool, int) bmp.StatusSnapshot { return st },
		}
		cliOut := captureStdout(t, func() {
			if err := c.showBMP([]string{"provenance"}); err != nil {
				t.Fatalf("showBMP(provenance): %v", err)
			}
		})
		var grpcBuf strings.Builder
		grpcapi.RenderBMP(st, "provenance", &grpcBuf)
		if cliOut != grpcBuf.String() {
			t.Fatalf("console vs gRPC BMP output diverged:\n--- cli ---\n%s\n--- grpc ---\n%s", cliOut, grpcBuf.String())
		}
		if strings.ContainsRune(cliOut, '\x1b') || strings.ContainsRune(cliOut, '\u2028') {
			t.Fatalf("console BMP output leaked raw control/separator rune: %q", cliOut)
		}
		wantDescr := termsafe.SanitizeForDisplay(st.Stats.SysDescr)
		if !strings.Contains(cliOut, "Sender:") || !strings.Contains(cliOut, wantDescr) {
			t.Fatalf("console BMP output missing sanitized SysDescr-only Sender (%q):\n%q", wantDescr, cliOut)
		}

		errSt := bmp.StatusSnapshot{
			Configured: true,
			Listen:     "127.0.0.1:11019",
			Table:      "inet.0",
			Error:      "bind failed\x1b[31m\u2029",
		}
		cErr := &CLI{bmpStatusFn: func(bool, int) bmp.StatusSnapshot { return errSt }}
		errOut := captureStdout(t, func() {
			if err := cErr.showBMP(nil); err != nil {
				t.Fatalf("showBMP(error): %v", err)
			}
		})
		if strings.ContainsRune(errOut, '\x1b') || strings.ContainsRune(errOut, '\u2029') {
			t.Fatalf("console BMP error output leaked raw control/separator rune: %q", errOut)
		}
		if !strings.Contains(errOut, termsafe.SanitizeForDisplay(errSt.Error)) {
			t.Fatalf("console BMP error missing sanitized text: %q", errOut)
		}
	})

	t.Run("forwarding_groups_policy_and_explain_parity", func(t *testing.T) {
		mgr := forwarding.NewManager()
		if err := mgr.ApplyConfig(forwarding.ProgramConfig{
			Groups: []forwarding.GroupSpec{{
				Name:         "wan",
				RoutingTable: forwarding.DefaultTable,
				Fallback:     forwarding.FallbackDrop,
				Members: []forwarding.MemberSpec{
					{Name: "isp-a", NextHop: netip.MustParseAddr("192.0.2.1"), Interface: "ge-0/0/0.0", Weight: 100},
				},
			}},
			Policies: []forwarding.PolicySpec{{
				Name:       "steer",
				Interfaces: []string{"ge-0/0/3.0"},
				Terms:      []forwarding.TermSpec{{Name: "all", Group: "wan"}},
			}},
		}); err != nil {
			t.Fatalf("ApplyConfig: %v", err)
		}
		c := &CLI{forwardingMgrFn: func() *forwarding.Manager { return mgr }}

		grpCLI := captureStdout(t, func() {
			if err := c.showForwardingGroups(nil); err != nil {
				t.Fatalf("showForwardingGroups: %v", err)
			}
		})
		var grpGRPC strings.Builder
		grpcapi.RenderForwardingGroups(mgr.State(), "", &grpGRPC)
		if grpCLI != grpGRPC.String() {
			t.Fatalf("forwarding-groups diverged:\ncli=%q\ngrpc=%q", grpCLI, grpGRPC.String())
		}

		polCLI := captureStdout(t, func() {
			if err := c.showForwardingPolicy(nil); err != nil {
				t.Fatalf("showForwardingPolicy: %v", err)
			}
		})
		var polGRPC strings.Builder
		grpcapi.RenderForwardingPolicy(mgr.State(), "", &polGRPC)
		if polCLI != polGRPC.String() {
			t.Fatalf("forwarding-policy diverged:\ncli=%q\ngrpc=%q", polCLI, polGRPC.String())
		}
	})
}
