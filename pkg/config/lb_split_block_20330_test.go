package config

import (
	"strings"
	"testing"
)

func TestLoadBalancerSplitBlockVIPMatchesSingleBlock20330(t *testing.T) {
	// 1. Default mode + snat-source split across two load-balancer blocks must
	// infer mode dnat identically to the single-block form.
	singleSNAT := `
services {
	load-balancer {
		vip web {
			address 203.0.113.10;
			protocol tcp;
			port 80;
			snat-source 10.0.99.1;
			backend 10.0.1.11 { weight 100; }
		}
	}
}
`
	splitSNAT := `
services {
	load-balancer {
		vip web {
			address 203.0.113.10;
			protocol tcp;
			port 80;
		}
	}
	load-balancer {
		vip web {
			snat-source 10.0.99.1;
			backend 10.0.1.11 { weight 100; }
		}
	}
}
`
	splitServicesSNAT := `
services {
	load-balancer {
		vip web {
			address 203.0.113.10;
			protocol tcp;
			port 80;
		}
	}
}
services {
	load-balancer {
		vip web {
			snat-source 10.0.99.1;
			backend 10.0.1.11 { weight 100; }
		}
	}
}
`
	for name, src := range map[string]string{
		"single-snat":         singleSNAT,
		"split-lb-snat":       splitSNAT,
		"split-services-snat": splitServicesSNAT,
	} {
		cfg, err := CompileConfig(hierTree(t, src))
		if err != nil {
			t.Fatalf("%s: strict compile failed: %v", name, err)
		}
		vip := cfg.Services.LoadBalancer.VIPs["web"]
		if vip == nil || vip.Mode != "dnat" || vip.SNATSource != "10.0.99.1" {
			t.Fatalf("%s: unexpected VIP: %+v", name, vip)
		}
	}

	// 2. mode dsr-encap in block 1 + encap-source in block 2 must compile identically
	// to the single-block form.
	singleEncap := `
services {
	load-balancer {
		vip api {
			address 2001:db8:2::10;
			protocol udp;
			port 53;
			mode dsr-encap;
			encap-source 2001:db8:fe::1;
			backend 2001:db8:be::11 { weight 100; }
		}
	}
}
`
	splitEncap := `
services {
	load-balancer {
		vip api {
			address 2001:db8:2::10;
			protocol udp;
			port 53;
			mode dsr-encap;
		}
	}
}
services {
	load-balancer {
		vip api {
			encap-source 2001:db8:fe::1;
			backend 2001:db8:be::11 { weight 100; }
		}
	}
}
`
	for name, src := range map[string]string{
		"single-encap": singleEncap,
		"split-encap":  splitEncap,
	} {
		cfg, err := CompileConfig(hierTree(t, src))
		if err != nil {
			t.Fatalf("%s: strict compile failed: %v", name, err)
		}
		vip := cfg.Services.LoadBalancer.VIPs["api"]
		if vip == nil || vip.Mode != "dsr-encap" || vip.EncapSource != "2001:db8:fe::1" {
			t.Fatalf("%s: unexpected VIP: %+v", name, vip)
		}
	}

	// 3. Controls: explicit mode dsr-l2 + snat-source (split or single) and genuinely
	// missing encap-source must still reject in strict mode and warn in lenient mode.
	badSplitMode := `
services {
	load-balancer {
		vip web {
			address 203.0.113.10;
			protocol tcp;
			port 80;
			mode dsr-l2;
		}
	}
	load-balancer {
		vip web {
			snat-source 10.0.99.1;
		}
	}
}
`
	if _, err := CompileConfig(hierTree(t, badSplitMode)); err == nil || !strings.Contains(err.Error(), "snat-source is only valid in mode dnat") {
		t.Fatalf("explicit dsr-l2 + snat-source split: expected mode conflict error, got %v", err)
	}
	if cfg, err := CompileConfigLenient(hierTree(t, badSplitMode)); err != nil {
		t.Fatalf("lenient badSplitMode must not brick: %v", err)
	} else {
		found := false
		for _, w := range cfg.Warnings {
			if strings.Contains(w, "snat-source is only valid in mode dnat") {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("lenient badSplitMode missing warning; warnings=%v", cfg.Warnings)
		}
	}

	badMissingEncap := `
services {
	load-balancer {
		vip api {
			address 2001:db8:2::10;
			protocol udp;
			port 53;
			mode dsr-encap;
		}
	}
}
`
	if _, err := CompileConfig(hierTree(t, badMissingEncap)); err == nil || !strings.Contains(err.Error(), "encap-source") {
		t.Fatalf("missing encap-source: expected strict error, got %v", err)
	}
}
