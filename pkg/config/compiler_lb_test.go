package config

import (
	"strings"
	"testing"
)

func TestCompileLoadBalancerVIPsAndValidation(t *testing.T) {
	input := `
chassis {
	cluster {
		cluster-id 1;
		authentication-key test-cluster-psk-lb;
		node 0;
		no-private-rg-election;
		redundancy-group 1 {
			node 0 priority 200;
		}
	}
}
services {
	load-balancer {
		vip web-dsr {
			address 203.0.113.10;
			protocol tcp;
			port 443;
			mode dsr-l2;
			redundancy-group 1;
			backend 10.0.1.11 {
				weight 100;
				mac 02:00:00:00:00:11;
			}
			backend 10.0.1.12 {
				weight 200;
				drain;
			}
		}
		vip api-encap {
			address 2001:db8:2::10;
			protocol udp;
			port 53;
			mode dsr-encap;
			encap-source 2001:db8:fe::1;
			backend 2001:db8:be::11 {
				weight 150;
			}
		}
		vip app-dnat {
			address 203.0.113.20;
			protocol tcp;
			port 80;
			mode dnat;
			snat-source 10.0.99.1;
			backend 10.0.2.21 {
				weight 100;
				target-port 8080;
			}
		}
	}
}
`
	p := NewParser(input)
	tree, errs := p.Parse()
	if len(errs) > 0 {
		t.Fatalf("parse errors: %v", errs)
	}
	if err := SchemaValidate(tree); err != nil {
		t.Fatalf("SchemaValidate failed: %v", err)
	}
	cfg, err := CompileConfig(tree)
	if err != nil {
		t.Fatalf("CompileConfig failed: %v", err)
	}
	lb := cfg.Services.LoadBalancer
	if lb == nil || len(lb.VIPs) != 3 {
		t.Fatalf("expected 3 VIPs, got %+v", lb)
	}

	web := lb.VIPs["web-dsr"]
	if web == nil || web.Address != "203.0.113.10" || web.Protocol != "tcp" || web.Port != 443 || web.Mode != "dsr-l2" || web.RedundancyGroup != 1 {
		t.Fatalf("unexpected web-dsr VIP: %+v", web)
	}
	if len(web.Backends) != 2 {
		t.Fatalf("expected 2 backends on web-dsr, got %d", len(web.Backends))
	}
	if web.Backends[0].EffectiveWeight() != 100 || web.Backends[0].MAC != "02:00:00:00:00:11" {
		t.Fatalf("unexpected backend[0]: %+v", web.Backends[0])
	}
	if !web.Backends[1].Drain || web.Backends[1].EffectiveWeight() != 0 {
		t.Fatalf("expected drained backend[1] with weight 0: %+v", web.Backends[1])
	}

	api := lb.VIPs["api-encap"]
	if api == nil || api.Mode != "dsr-encap" || api.EncapSource != "2001:db8:fe::1" {
		t.Fatalf("unexpected api-encap VIP: %+v", api)
	}

	dnat := lb.VIPs["app-dnat"]
	if dnat == nil || dnat.Mode != "dnat" || dnat.SNATSource != "10.0.99.1" || dnat.Backends[0].TargetPort != 8080 {
		t.Fatalf("unexpected app-dnat VIP: %+v", dnat)
	}
}

func TestCompileLoadBalancerSetFormatAndRejectsInvalid(t *testing.T) {
	tree := &ConfigTree{}
	setLines := []string{
		"services load-balancer vip web address 203.0.113.10",
		"services load-balancer vip web protocol tcp",
		"services load-balancer vip web port 80",
		"services load-balancer vip web mode dnat",
		"services load-balancer vip web backend 10.0.0.1 weight 100",
		"services load-balancer vip web backend 10.0.0.1 target-port 8080",
	}
	for _, line := range setLines {
		if err := tree.SetPath(strings.Fields(line)); err != nil {
			t.Fatalf("SetPath(%q): %v", line, err)
		}
	}
	if err := SchemaValidate(tree); err != nil {
		t.Fatalf("SchemaValidate(set): %v", err)
	}
	cfg, err := CompileConfig(tree)
	if err != nil {
		t.Fatalf("CompileConfig(set): %v", err)
	}
	vip := cfg.Services.LoadBalancer.VIPs["web"]
	if vip == nil || len(vip.Backends) != 1 || vip.Backends[0].TargetPort != 8080 {
		t.Fatalf("unexpected compiled set VIP: %+v", vip)
	}

	// Reject family mismatch (IPv6 backend on IPv4 VIP).
	badFamily := `
services {
	load-balancer {
		vip bad {
			address 203.0.113.10;
			protocol tcp;
			port 80;
			backend 2001:db8::1 { weight 100; }
		}
	}
}
`
	pt, errs := NewParser(badFamily).Parse()
	if len(errs) > 0 {
		t.Fatalf("parse badFamily: %v", errs)
	}
	if _, err := CompileConfig(pt); err == nil || !strings.Contains(err.Error(), "address family") {
		t.Fatalf("expected family mismatch error, got %v", err)
	}

	// Reject dsr-encap without encap-source.
	missingEncap := `
services {
	load-balancer {
		vip bad {
			address 203.0.113.10;
			protocol tcp;
			port 80;
			mode dsr-encap;
		}
	}
}
`
	pt2, errs := NewParser(missingEncap).Parse()
	if len(errs) > 0 {
		t.Fatalf("parse missingEncap: %v", errs)
	}
	if _, err := CompileConfig(pt2); err == nil || !strings.Contains(err.Error(), "encap-source") {
		t.Fatalf("expected encap-source required error, got %v", err)
	}
}

func TestCompileLoadBalancerRejectsDuplicateServiceTuples19722(t *testing.T) {
	// 1. Duplicate IPv4 tuple in braced hierarchical spelling is rejected at strict compile.
	dupV4 := `
services {
	load-balancer {
		vip web-a {
			address 203.0.113.10;
			protocol tcp;
			port 443;
		}
		vip web-b {
			address 203.0.113.10;
			protocol tcp;
			port 443;
		}
	}
}
`
	pt, errs := NewParser(dupV4).Parse()
	if len(errs) > 0 {
		t.Fatalf("parse dupV4: %v", errs)
	}
	if _, err := CompileConfig(pt); err == nil || !strings.Contains(err.Error(), "duplicate service tuple") {
		t.Fatalf("expected duplicate service tuple error for dupV4, got %v", err)
	}
	// Tolerant compile warns instead of aborting (#1960 no-brick).
	lenientCfg, err := CompileConfigLenient(pt)
	if err != nil {
		t.Fatalf("CompileConfigLenient(dupV4) must not abort: %v", err)
	}
	foundWarn := false
	for _, w := range lenientCfg.Warnings {
		if strings.Contains(w, "duplicate service tuple") {
			foundWarn = true
		}
	}
	if !foundWarn {
		t.Fatalf("expected lenient warning for duplicate service tuple, got %v", lenientCfg.Warnings)
	}

	// 2. Equivalent IPv6 spellings (uncompressed vs compressed) collide on canonical tuple.
	dupV6 := `
services {
	load-balancer {
		vip v6-a {
			address 2001:0db8:0000:0000::1;
			protocol tcp;
			port 443;
		}
		vip v6-b {
			address 2001:db8::1;
			protocol tcp;
			port 443;
		}
	}
}
`
	ptV6, errs := NewParser(dupV6).Parse()
	if len(errs) > 0 {
		t.Fatalf("parse dupV6: %v", errs)
	}
	if _, err := CompileConfig(ptV6); err == nil || !strings.Contains(err.Error(), "duplicate service tuple") {
		t.Fatalf("expected duplicate service tuple error for equivalent IPv6 spellings, got %v", err)
	}

	// 3. IPv4-mapped IPv6 alias collides with IPv4 spelling in flat set format.
	treeMapped := &ConfigTree{}
	for _, line := range []string{
		"services load-balancer vip a address 203.0.113.10",
		"services load-balancer vip a protocol tcp",
		"services load-balancer vip a port 80",
		"services load-balancer vip b address ::ffff:203.0.113.10",
		"services load-balancer vip b protocol tcp",
		"services load-balancer vip b port 80",
	} {
		if err := treeMapped.SetPath(strings.Fields(line)); err != nil {
			t.Fatalf("SetPath(%q): %v", line, err)
		}
	}
	if _, err := CompileConfig(treeMapped); err == nil || !strings.Contains(err.Error(), "duplicate service tuple") {
		t.Fatalf("expected duplicate service tuple error for IPv4-mapped alias, got %v", err)
	}

	// 4. Same address and port with distinct protocols (TCP vs UDP) MUST remain allowed.
	distinctProto := `
services {
	load-balancer {
		vip dns-tcp {
			address 203.0.113.53;
			protocol tcp;
			port 53;
		}
		vip dns-udp {
			address 203.0.113.53;
			protocol udp;
			port 53;
		}
	}
}
`
	ptOK, errs := NewParser(distinctProto).Parse()
	if len(errs) > 0 {
		t.Fatalf("parse distinctProto: %v", errs)
	}
	cfgOK, err := CompileConfig(ptOK)
	if err != nil {
		t.Fatalf("distinct TCP/UDP services on same address+port must be allowed, got: %v", err)
	}
	if cfgOK.Services.LoadBalancer == nil || len(cfgOK.Services.LoadBalancer.VIPs) != 2 {
		t.Fatalf("expected both TCP and UDP VIPs compiled, got %+v", cfgOK.Services.LoadBalancer)
	}
}

func TestCompileLoadBalancerRejectsIncompleteVIP19723(t *testing.T) {
	cases := []struct {
		name        string
		hier        string
		setLines    []string
		wantMissing []string
	}{
		{
			name: "missing-port",
			hier: `
services {
	load-balancer {
		vip web {
			address 203.0.113.10;
			protocol tcp;
		}
	}
}
`,
			setLines: []string{
				"services load-balancer vip web address 203.0.113.10",
				"services load-balancer vip web protocol tcp",
			},
			wantMissing: []string{"port"},
		},
		{
			name: "missing-address",
			hier: `
services {
	load-balancer {
		vip web {
			protocol tcp;
			port 443;
		}
	}
}
`,
			setLines: []string{
				"services load-balancer vip web protocol tcp",
				"services load-balancer vip web port 443",
			},
			wantMissing: []string{"address"},
		},
		{
			name: "missing-protocol",
			hier: `
services {
	load-balancer {
		vip web {
			address 203.0.113.10;
			port 443;
		}
	}
}
`,
			setLines: []string{
				"services load-balancer vip web address 203.0.113.10",
				"services load-balancer vip web port 443",
			},
			wantMissing: []string{"protocol"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ptHier, errs := NewParser(tc.hier).Parse()
			if len(errs) > 0 {
				t.Fatalf("parse hier: %v", errs)
			}
			ptSet := &ConfigTree{}
			for _, line := range tc.setLines {
				if err := ptSet.SetPath(strings.Fields(line)); err != nil {
					t.Fatalf("SetPath(%q): %v", line, err)
				}
			}

			for label, tree := range map[string]*ConfigTree{"hier": ptHier, "set": ptSet} {
				_, err := CompileConfig(tree)
				if err == nil {
					t.Fatalf("%s: strict CompileConfig must reject incomplete VIP", label)
				}
				if !strings.Contains(err.Error(), "incomplete service key") {
					t.Fatalf("%s: expected incomplete service key error, got %v", label, err)
				}
				for _, field := range tc.wantMissing {
					if !strings.Contains(err.Error(), field) {
						t.Fatalf("%s: error %q must name missing field %q", label, err.Error(), field)
					}
				}

				lenientCfg, lerr := CompileConfigLenient(tree)
				if lerr != nil {
					t.Fatalf("%s: CompileConfigLenient must warn rather than abort: %v", label, lerr)
				}
				found := false
				for _, w := range lenientCfg.Warnings {
					if strings.Contains(w, "incomplete service key") {
						allFields := true
						for _, field := range tc.wantMissing {
							if !strings.Contains(w, field) {
								allFields = false
							}
						}
						if allFields {
							found = true
						}
					}
				}
				if !found {
					t.Fatalf("%s: expected lenient diagnostic warning naming %v, got %v",
						label, tc.wantMissing, lenientCfg.Warnings)
				}
			}
		})
	}
}
