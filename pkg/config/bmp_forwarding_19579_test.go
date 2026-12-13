package config

import (
	"fmt"
	"strings"
	"testing"
)

func TestBMPAndForwardingGroupsCompileHierarchicalAndFlat(t *testing.T) {
	hier := `
routing-options {
	bmp {
		listen 127.0.0.1:11019;
		table inet.0;
		allow 127.0.0.0/8;
		settle-ms 1500;
		expiry-seconds 120;
		idle-seconds 30;
		max-routes-per-peer 500000;
	}
}
forwarding-options {
	forwarding-group wan-upstreams {
		routing-table inet.0;
		fallback drop;
		bgp-eligibility;
		degraded-weight 40;
		member isp-a {
			next-hop 192.0.2.1;
			interface ge-0/0/0.0;
			weight 80;
		}
		member isp-b {
			next-hop 192.0.2.2;
			interface ge-0/0/1.0;
			weight 20;
			drain;
			bgp-neighbor 198.51.100.2;
		}
	}
	forwarding-policy lan-steer {
		attach-interface ge-0/0/2.0;
		term video {
			from {
				source-address 10.0.0.0/8;
				destination-address 203.0.113.0/24;
				protocol tcp;
				destination-port 443;
				application youtube;
			}
			then {
				forwarding-group wan-upstreams;
			}
		}
		term default-fib {
			then {
				fib;
			}
		}
	}
}
`
	tree := parseHierText(t, hier)
	cfg, err := CompileConfig(tree)
	if err != nil {
		t.Fatalf("CompileConfig(hier): %v", err)
	}
	assertBMPForwardingCfg(t, cfg)

	// Replay via display-set to prove flat-set parity.
	flat := &ConfigTree{}
	for _, line := range strings.Split(tree.FormatSet(), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		path, err := ParseSetCommand(line)
		if err != nil {
			t.Fatalf("ParseSetCommand(%q): %v", line, err)
		}
		if err := flat.SetPath(path); err != nil {
			t.Fatalf("SetPath(%q): %v", line, err)
		}
	}
	cfgFlat, err := CompileConfig(flat)
	if err != nil {
		t.Fatalf("CompileConfig(flat): %v", err)
	}
	assertBMPForwardingCfg(t, cfgFlat)
}

func assertBMPForwardingCfg(t *testing.T, cfg *Config) {
	t.Helper()
	bm := cfg.RoutingOptions.BMP
	if bm == nil || bm.Listen != "127.0.0.1:11019" || bm.Table != "inet.0" || bm.SettleMS != 1500 ||
		bm.ExpirySeconds != 120 || bm.IdleSeconds != 30 || bm.MaxRoutesPerPeer != 500000 ||
		len(bm.Allow) != 1 || bm.Allow[0] != "127.0.0.0/8" {
		t.Fatalf("unexpected BMP config: %+v", bm)
	}
	g := cfg.ForwardingOptions.ForwardingGroups["wan-upstreams"]
	if g == nil || g.Fallback != "drop" || !g.BGPEligibility || g.DegradedWeight != 40 || len(g.Members) != 2 {
		t.Fatalf("unexpected forwarding-group: %+v", g)
	}
	if m := g.Members["isp-b"]; m == nil || !m.Drain || m.BGPNeighbor != "198.51.100.2" || m.Weight != 20 {
		t.Fatalf("unexpected member isp-b: %+v", m)
	}
	p := cfg.ForwardingOptions.ForwardingPolicies["lan-steer"]
	if p == nil || len(p.AttachInterfaces) != 1 || len(p.Terms) != 2 {
		t.Fatalf("unexpected forwarding-policy: %+v", p)
	}
	if p.Terms[0].ForwardingGroup != "wan-upstreams" || len(p.Terms[0].Applications) != 1 || !p.Terms[1].ForwardFIB {
		t.Fatalf("unexpected policy terms: %+v / %+v", p.Terms[0], p.Terms[1])
	}
}

func TestBMPAndForwardingValidationErrors(t *testing.T) {
	// Non-loopback BMP listener without allow list must fail.
	_, err := CompileConfig(parseHierText(t, `
routing-options {
	bmp { listen 192.0.2.10:11019; }
}`))
	if err == nil || !strings.Contains(err.Error(), "allow") {
		t.Fatalf("expected non-loopback allow error, got %v", err)
	}

	// Policy referencing undefined forwarding group must fail.
	_, err = CompileConfig(parseHierText(t, `
forwarding-options {
	forwarding-policy p1 {
		term t1 { then { forwarding-group does-not-exist; } }
	}
}`))
	if err == nil || !strings.Contains(err.Error(), "does-not-exist") {
		t.Fatalf("expected undefined group error, got %v", err)
	}

	// Exceeding 31 BGP eligibility targets in one table must fail.
	var sb strings.Builder
	sb.WriteString("forwarding-options { forwarding-group big { bgp-eligibility;\n")
	for i := 1; i <= EligMaxTargets+1; i++ {
		sb.WriteString(fmt.Sprintf("member m%d { next-hop 192.0.2.%d; weight 1; }\n", i, i))
	}
	sb.WriteString("} }")
	_, err = CompileConfig(parseHierText(t, sb.String()))
	if err == nil || !strings.Contains(err.Error(), "31") {
		t.Fatalf("expected max-31 eligibility target error, got %v", err)
	}

	// Duplicate policy attachment on the same interface must fail.
	_, err = CompileConfig(parseHierText(t, `
forwarding-options {
	forwarding-group g1 { member m1 { next-hop 192.0.2.1; weight 10; } }
	forwarding-policy p1 { attach-interface ge-0/0/0.0; term t1 { then { forwarding-group g1; } } }
	forwarding-policy p2 { attach-interface ge-0/0/0.0; term t1 { then { forwarding-group g1; } } }
}`))
	if err == nil || !strings.Contains(err.Error(), "ge-0/0/0.0") {
		t.Fatalf("expected duplicate attach-interface error, got %v", err)
	}
}
