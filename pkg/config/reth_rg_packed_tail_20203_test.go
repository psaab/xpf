package config

import (
	"strings"
	"testing"
)

func TestRethRGPackedInterfaceLineTailGate20203(t *testing.T) {
	badTokens := []struct {
		name string
		tok  string
	}{
		{"rg-zero", "0"},
		{"rg-negative", "-1"},
		{"rg-nonnumeric", "abc"},
		{"rg-overflow", "256"},
	}

	for _, tc := range badTokens {
		packedSrc := `
interfaces {
	reth0 redundant-ether-options redundancy-group ` + tc.tok + ` {
		unit 0 {
			family inet {
				address 10.0.0.1/24;
			}
		}
	}
}
`
		nestedSrc := `
interfaces {
	reth0 {
		redundant-ether-options {
			redundancy-group ` + tc.tok + `;
		}
		unit 0 {
			family inet {
				address 10.0.0.1/24;
			}
		}
	}
}
`
		t.Run("strict-"+tc.name, func(t *testing.T) {
			_, nestedErr := CompileConfig(hierTree(t, nestedSrc))
			if nestedErr == nil {
				t.Fatalf("%s: nested control unexpectedly succeeded", tc.name)
			}
			_, packedErr := CompileConfig(hierTree(t, packedSrc))
			if packedErr == nil {
				t.Fatalf("%s: packed interface-line RETH RG bypassed #6782 strict gate", tc.name)
			}
			if !strings.Contains(packedErr.Error(), "#6782") || !strings.Contains(packedErr.Error(), "reth0") {
				t.Fatalf("%s: unexpected packed error %q", tc.name, packedErr.Error())
			}
		})

		t.Run("lenient-"+tc.name, func(t *testing.T) {
			cfg, err := CompileConfigLenient(hierTree(t, packedSrc))
			if err != nil {
				t.Fatalf("%s: lenient compile must not brick: %v", tc.name, err)
			}
			found := false
			for _, w := range cfg.Warnings {
				if strings.Contains(w, "#6782") && strings.Contains(w, "reth0") {
					found = true
					break
				}
			}
			if !found {
				t.Fatalf("%s: lenient compile missing #6782 warning; warnings=%v", tc.name, cfg.Warnings)
			}
			if ifc := cfg.Interfaces.Interfaces["reth0"]; ifc != nil {
				if u := ifc.Units[0]; u != nil && len(u.Addresses) != 0 {
					t.Fatalf("%s: lenient compile must suppress invalid RETH addresses, got %v", tc.name, u.Addresses)
				}
			}
		})
	}

	// Valid positive packed interface-line RG must compile cleanly and retain addresses.
	validSrc := `
chassis {
	cluster {
		cluster-id 1;
		authentication-key test-cluster-psk-20203;
		node 0;
		no-private-rg-election;
		redundancy-group 1 {
			node 0 priority 200;
		}
	}
}
interfaces {
	reth0 redundant-ether-options redundancy-group 1 {
		unit 0 {
			family inet {
				address 10.0.0.1/24;
			}
		}
	}
}
`
	cfg, err := CompileConfig(hierTree(t, validSrc))
	if err != nil {
		t.Fatalf("valid packed interface-line RG failed strict compile: %v", err)
	}
	ifc := cfg.Interfaces.Interfaces["reth0"]
	if ifc == nil || ifc.RedundancyGroup != 1 || ifc.Units[0] == nil || len(ifc.Units[0].Addresses) != 1 {
		t.Fatalf("valid packed interface-line RG compiled unexpectedly: %+v", ifc)
	}
}
