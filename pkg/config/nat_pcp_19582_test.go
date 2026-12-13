package config

import (
	"encoding/json"
	"testing"
)

func TestCompileSecurityNATPCP(t *testing.T) {
	cfgText := `
security {
    nat {
        pcp {
            listen-port 5351;
            listen-interface [ trust0 trust1 ];
            listen-vrf [ vrf-a ];
            min-lifetime 180;
            max-lifetime 7200;
            allow-third-party;
            third-party-allowed-prefix [ 100.64.0.10/32 100.64.1.0/24 ];
            disable-peer;
            max-mappings-per-subscriber 64;
            rate-limit-per-client 10;
            rate-limit-global 5000;
        }
    }
}
`
	p := NewParser(cfgText)
	tree, errs := p.Parse()
	if len(errs) > 0 {
		t.Fatalf("parse errors: %v", errs)
	}
	cfg, err := CompileConfig(tree)
	if err != nil {
		t.Fatalf("CompileConfig: %v", err)
	}
	pcpCfg := cfg.Security.NAT.PCP
	if pcpCfg == nil {
		t.Fatal("expected non-nil PCPConfig")
	}
	if !pcpCfg.Enabled || pcpCfg.ListenPort != 5351 {
		t.Fatalf("unexpected enabled/port: %+v", pcpCfg)
	}
	if pcpCfg.MinLifetime != 180 || pcpCfg.MaxLifetime != 7200 {
		t.Fatalf("unexpected lifetimes: %+v", pcpCfg)
	}
	if !pcpCfg.AllowThirdParty || len(pcpCfg.ThirdPartyPrefixes) != 2 {
		t.Fatalf("unexpected third-party config: %+v", pcpCfg)
	}
	if pcpCfg.AllowPeer || !pcpCfg.DisablePeer {
		t.Fatalf("expected peer disabled: %+v", pcpCfg)
	}
	if pcpCfg.MaxMappings != 64 || pcpCfg.RatePerClient != 10 || pcpCfg.RateGlobal != 5000 {
		t.Fatalf("unexpected limits: %+v", pcpCfg)
	}
	if len(pcpCfg.ListenInterfaces) != 2 || len(pcpCfg.ListenVRFs) != 1 {
		t.Fatalf("unexpected listen bindings: if=%v vrf=%v", pcpCfg.ListenInterfaces, pcpCfg.ListenVRFs)
	}
}

func TestCompileSecurityNATPCPZeroRatesJSONRoundTripAndDisable(t *testing.T) {
	cfgText := `
security {
    nat {
        pcp {
            rate-limit-per-client 0;
            rate-limit-global 0;
        }
    }
}
`
	p := NewParser(cfgText)
	tree, errs := p.Parse()
	if len(errs) > 0 {
		t.Fatalf("parse errors: %v", errs)
	}
	cfg, err := CompileConfig(tree)
	if err != nil {
		t.Fatalf("CompileConfig: %v", err)
	}
	raw, err := json.Marshal(cfg.Security.NAT.PCP)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	var decoded PCPConfig
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("json.Unmarshal: %v", err)
	}
	if !decoded.RatePerClientSet || decoded.RatePerClient != 0 {
		t.Fatalf("RatePerClientSet lost across JSON round-trip: %+v", decoded)
	}
	if !decoded.RateGlobalSet || decoded.RateGlobal != 0 {
		t.Fatalf("RateGlobalSet lost across JSON round-trip: %+v", decoded)
	}

	// Verify `disable` sets Enabled=false, Disable=true.
	p2 := NewParser(`security { nat { pcp { disable; } } }`)
	tree2, errs := p2.Parse()
	if len(errs) > 0 {
		t.Fatalf("parse errors: %v", errs)
	}
	cfg2, err := CompileConfig(tree2)
	if err != nil {
		t.Fatalf("CompileConfig disable: %v", err)
	}
	if cfg2.Security.NAT.PCP == nil || cfg2.Security.NAT.PCP.Enabled || !cfg2.Security.NAT.PCP.Disable {
		t.Fatalf("expected disabled PCPConfig, got %+v", cfg2.Security.NAT.PCP)
	}
}

func TestCompileSecurityNATPCPValidationErrors(t *testing.T) {
	t.Run("min exceeds max", func(t *testing.T) {
		p := NewParser(`security { nat { pcp { min-lifetime 600; max-lifetime 300; } } }`)
		tree, errs := p.Parse()
		if len(errs) > 0 {
			t.Fatalf("parse errors: %v", errs)
		}
		if _, err := CompileConfig(tree); err == nil {
			t.Fatal("expected error when min-lifetime > max-lifetime")
		}
	})

	t.Run("invalid third-party prefix", func(t *testing.T) {
		p := NewParser(`security { nat { pcp { allow-third-party; third-party-allowed-prefix not-a-cidr; } } }`)
		tree, errs := p.Parse()
		if len(errs) > 0 {
			t.Fatalf("parse errors: %v", errs)
		}
		if _, err := CompileConfig(tree); err == nil {
			t.Fatal("expected error on invalid third-party-allowed-prefix")
		}
	})

	t.Run("unknown child rejected", func(t *testing.T) {
		p := NewParser(`security { nat { pcp { bogus-knob 1; } } }`)
		tree, errs := p.Parse()
		if len(errs) > 0 {
			t.Fatalf("parse errors: %v", errs)
		}
		if _, err := CompileConfig(tree); err == nil {
			t.Fatal("expected error on unknown PCP child statement")
		}
	})

	t.Run("trailing token rejected", func(t *testing.T) {
		p := NewParser(`security { nat { pcp { listen-port 5351 extra; } } }`)
		tree, errs := p.Parse()
		if len(errs) > 0 {
			t.Fatalf("parse errors: %v", errs)
		}
		if _, err := CompileConfig(tree); err == nil {
			t.Fatal("expected error on trailing token in integer leaf")
		}
	})
}
