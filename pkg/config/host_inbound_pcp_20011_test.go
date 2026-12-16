package config

import (
	"strings"
	"testing"
)

// TestHostInboundPCPServiceTokenAndAllExclusion_20011 pins the #20011 contract:
//   - "pcp" is a recognized xpf-only system-service token (commits cleanly)
//   - "pcp" is excluded from Junos `system-services all` (does not open UDP/5351 under `all`)
//   - "pcp" admits UDP/5351 by default and honors a custom PCP listen-port via
//     HostInboundServiceMatchWithPCPPort
func TestHostInboundPCPServiceTokenAndAllExclusion_20011(t *testing.T) {
	if !KnownHostInboundSystemServices["pcp"] {
		t.Fatal(`"pcp" must be in KnownHostInboundSystemServices (#20011)`)
	}
	if !HostInboundNonJunosSystemServices["pcp"] {
		t.Fatal(`"pcp" must be in HostInboundNonJunosSystemServices so system-services all stays Junos-scoped (#20011)`)
	}

	for _, fam := range []string{"ip", "ip6"} {
		// Default port UDP/5351.
		got := HostInboundServiceMatch("pcp", fam)
		if len(got) != 1 || got[0].Proto != HostInboundProtoUDP || len(got[0].Ports) != 1 ||
			got[0].Ports[0].Lo != 5351 || got[0].Ports[0].Hi != 5351 {
			t.Fatalf("HostInboundServiceMatch(pcp, %s) = %+v, want single UDP/5351 match", fam, got)
		}

		// Custom listen-port override UDP/5555.
		custom := HostInboundServiceMatchWithPCPPort("pcp", fam, 5555)
		if len(custom) != 1 || custom[0].Proto != HostInboundProtoUDP || len(custom[0].Ports) != 1 ||
			custom[0].Ports[0].Lo != 5555 || custom[0].Ports[0].Hi != 5555 {
			t.Fatalf("HostInboundServiceMatchWithPCPPort(pcp, %s, 5555) = %+v, want single UDP/5555 match", fam, custom)
		}

		// `system-services all` must NOT open UDP/5351.
		for _, m := range HostInboundServiceMatch("all", fam) {
			if m.Proto != HostInboundProtoUDP {
				continue
			}
			for _, pr := range m.Ports {
				if pr.Lo <= 5351 && 5351 <= pr.Hi {
					t.Fatalf("system-services all (%s) must NOT open UDP/5351 (got %+v)", fam, m)
				}
			}
		}
	}

	// Commit with explicit `system-services pcp` must succeed with zero PCP warnings.
	tree := buildTree(t, []string{
		"set interfaces ge-0/0/0 unit 0 family inet address 192.0.2.1/24",
		"set interfaces ge-0/0/1 unit 0 family inet address 10.0.0.1/24",
		"set security nat pcp listen-port 5555",
		"set security zones security-zone trust interfaces ge-0/0/1.0",
		"set security zones security-zone trust host-inbound-traffic system-services pcp",
		"set security nat source rule-set rs1 from zone trust",
		"set security nat source rule-set rs1 to zone untrust",
		"set security nat source rule-set rs1 rule r1 match source-address 10.0.0.0/24",
		"set security nat source rule-set rs1 rule r1 then source-nat interface",
		"set security zones security-zone untrust interfaces ge-0/0/0.0",
	})
	cfg, err := CompileConfig(tree)
	if err != nil {
		t.Fatalf("strict commit rejected explicit system-services pcp: %v", err)
	}
	for _, w := range ValidateConfig(cfg) {
		if strings.Contains(w, "security nat pcp:") {
			t.Fatalf("unexpected PCP host-inbound warning when zone admits pcp: %q", w)
		}
	}
}

// TestHostInboundPCPCommitWarningWhenOmitted_20011 asserts that enabling PCP
// when an inside zone has only `system-services all` (or omits `pcp`) emits a
// clear commit warning naming the zone and configured UDP port.
func TestHostInboundPCPCommitWarningWhenOmitted_20011(t *testing.T) {
	tree := buildTree(t, []string{
		"set interfaces ge-0/0/0 unit 0 family inet address 192.0.2.1/24",
		"set interfaces ge-0/0/1 unit 0 family inet address 10.0.0.1/24",
		"set security nat pcp listen-port 5555",
		"set security zones security-zone trust interfaces ge-0/0/1.0",
		"set security zones security-zone trust host-inbound-traffic system-services all",
		"set security zones security-zone untrust interfaces ge-0/0/0.0",
		"set security nat source rule-set rs1 from zone trust",
		"set security nat source rule-set rs1 to zone untrust",
		"set security nat source rule-set rs1 rule r1 match source-address 10.0.0.0/24",
		"set security nat source rule-set rs1 rule r1 then source-nat interface",
	})
	cfg, err := CompileConfig(tree)
	if err != nil {
		t.Fatalf("compile failed: %v", err)
	}
	warnings := ValidateConfig(cfg)
	found := false
	for _, w := range warnings {
		if strings.Contains(w, "security nat pcp:") &&
			strings.Contains(w, `zone "trust"`) &&
			strings.Contains(w, "udp/5555") {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("expected PCP host-inbound warning for zone trust (udp/5555) when only system-services all is set; got warnings: %v", warnings)
	}
}

// TestHostInboundPCPCommitWarningOnInterfaceOverrideDroppingPCP_20011 asserts
// that Case 2 inspects per-interface host-inbound overrides instead of
// short-circuiting on zone-level `system-services pcp`.
func TestHostInboundPCPCommitWarningOnInterfaceOverrideDroppingPCP_20011(t *testing.T) {
	tree := buildTree(t, []string{
		"set interfaces ge-0/0/0 unit 0 family inet address 192.0.2.1/24",
		"set interfaces ge-0/0/1 unit 0 family inet address 10.0.0.1/24",
		"set security nat pcp listen-port 5555",
		"set security zones security-zone trust host-inbound-traffic system-services pcp",
		"set security zones security-zone trust interfaces ge-0/0/1.0 host-inbound-traffic system-services ssh",
		"set security zones security-zone untrust interfaces ge-0/0/0.0",
		"set security nat source rule-set rs1 from zone trust",
		"set security nat source rule-set rs1 to zone untrust",
		"set security nat source rule-set rs1 rule r1 match source-address 10.0.0.0/24",
		"set security nat source rule-set rs1 rule r1 then source-nat interface",
	})
	cfg, err := CompileConfig(tree)
	if err != nil {
		t.Fatalf("compile failed: %v", err)
	}
	warnings := ValidateConfig(cfg)
	found := false
	for _, w := range warnings {
		if strings.Contains(w, "security nat pcp:") &&
			strings.Contains(w, `zone "trust"`) &&
			strings.Contains(w, "udp/5555") {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("expected PCP warning when interface override drops pcp despite zone-level pcp; got warnings: %v", warnings)
	}
}
