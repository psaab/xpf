package api

import (
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/firewallshow"
)

// #15173 (B18-02): the REST show-text `firewall` topic rendered only
// protocol / destination-port / source-address / dscp and omitted the
// action entirely for empty-action terms. It must now be byte-equal to
// the shared raw renderer the gRPC surface uses.

func TestAPIShowTextFirewallRawByteEqual15173(t *testing.T) {
	s := stageShowTextConfig(t, []string{
		"set firewall family inet filter edge term ssh-only from protocol tcp",
		"set firewall family inet filter edge term ssh-only from destination-port-except 22",
		"set firewall family inet filter edge term ssh-only then discard",
		"set firewall family inet filter edge term pass-on from protocol tcp",
		"set firewall family inet filter edge term pass-on then count hits",
		"set firewall family inet filter edge term pass-on then next term",
		"set firewall family inet filter edge term count-only from protocol udp",
		"set firewall family inet filter edge term count-only then count hits",
		"set firewall family inet filter edge term frag from is-fragment",
		"set firewall family inet filter edge term frag then reject tcp-reset",
	})
	out := renderShowTextBody(t, s, "firewall")

	var want strings.Builder
	firewallshow.WriteAllFilters(&want, s.store.ActiveConfig())
	if out != want.String() {
		t.Fatalf("REST firewall output is not byte-equal to the shared renderer.\nREST:\n%s\nwant:\n%s", out, want.String())
	}
	for _, needle := range []string{
		"    from destination-port-except 22\n",
		"    then next term\n",
		"    from is-fragment\n",
		"    then reject tcp-reset\n",
	} {
		if !strings.Contains(out, needle) {
			t.Errorf("REST firewall missing %q:\n%s", needle, out)
		}
	}
	// The fall-through term must not read as an accept.
	passIdx := strings.Index(out, "  Term: pass-on\n")
	if passIdx < 0 {
		t.Fatalf("pass-on term missing:\n%s", out)
	}
	passBlock := out[passIdx:]
	if idx := strings.Index(passBlock, "\n  Term: "); idx >= 0 {
		passBlock = passBlock[:idx]
	}
	if strings.Contains(passBlock, "then accept") {
		t.Errorf("REST fall-through term rendered as accept:\n%s", passBlock)
	}
}

// #18729: REST show-text `firewall` renders the lo0 internal-traffic exemption
// strictly ahead of the first authored term for lo0 filters and omits it for
// non-lo0 filters.
func TestAPIShowTextFirewallLo0InternalExemption18729(t *testing.T) {
	s := stageShowTextConfig(t, []string{
		"set chassis cluster cluster-id 1 node 0",
		"set chassis cluster authentication-key test-cluster-secret-key-18729",
		"set chassis cluster control-interface em0",
		"set interfaces em0 unit 0 family inet address 10.99.0.1/24",
		"set interfaces fab0 fabric-options member-interfaces ge-0/0/0",
		"set firewall family inet filter protect-re term deny-all then discard",
		"set firewall family inet filter edge term t1 then accept",
		"set interfaces lo0 unit 0 family inet filter input protect-re",
	})
	out := renderShowTextBody(t, s, "firewall")
	want := "  Internal exemption (lo0 input, evaluated before all terms): accept iif lo, em0, fab0, ge-0-0-0 (loopback and cluster control/fabric links; VRF-aware)\n"
	if !strings.Contains(out, want) {
		t.Fatalf("REST firewall missing internal exemption %q:\n%s", want, out)
	}
	if strings.Index(out, want) > strings.Index(out, "  Term: deny-all\n") {
		t.Fatalf("REST firewall must render internal exemption BEFORE Term: deny-all:\n%s", out)
	}
	edgeIdx := strings.Index(out, "Filter: edge (family inet)\n")
	if edgeIdx < 0 {
		t.Fatalf("missing edge filter:\n%s", out)
	}
	if strings.Contains(out[edgeIdx:edgeIdx+strings.Index(out[edgeIdx:], "\n\n")], "Internal exemption") {
		t.Fatalf("REST non-lo0 filter must not render internal exemption:\n%s", out)
	}
}
