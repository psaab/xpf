package config

import (
	"strings"
	"testing"
)

// TestApplicationSetPackedTypoPreservesUnknownMemberValues20200 proves #20200:
// a misspelled application-set member keyword after `description` or in a
// brace-elided body must populate UnknownMemberValues just like the braced
// statement path so #9595 tolerant-path refusal (ApplicationReferenceMatchDrops)
// triggers identically across all three spellings.
func TestApplicationSetPackedTypoPreservesUnknownMemberValues20200(t *testing.T) {
	basePolicy := `
interfaces {
    ge-0/0/0 { unit 0 { family inet { address 10.0.0.1/24; } } }
    ge-0/0/1 { unit 0 { family inet { address 10.0.1.1/24; } } }
}
security {
    zones {
        security-zone trust { interfaces { ge-0/0/0.0; } }
        security-zone untrust { interfaces { ge-0/0/1.0; } }
    }
    policies {
        from-zone trust to-zone untrust {
            policy block-set {
                match {
                    source-address any;
                    destination-address any;
                    application S;
                }
                then { deny; }
            }
        }
    }
}
`
	cases := []struct {
		name      string
		appsBlock string
		wantVals  []string
		wantApps  []string
	}{
		{
			name: "braced-control",
			appsBlock: `applications {
    application-set S {
        description "d";
        applicaton junos-ssh;
        application junos-http;
    }
}`,
			wantVals: []string{"junos-ssh"},
			wantApps: []string{"junos-http"},
		},
		{
			name: "post-description-packed",
			appsBlock: `applications {
    application-set S {
        description "d" applicaton junos-ssh application junos-http;
    }
}`,
			wantVals: []string{"junos-ssh"},
			wantApps: []string{"junos-http"},
		},
		{
			name: "brace-elided-tail",
			appsBlock: `applications {
    application-set S description "d" applicaton junos-ssh application junos-http;
}`,
			wantVals: []string{"junos-ssh"},
			wantApps: []string{"junos-http"},
		},
		{
			name: "post-description-packed-bracketed-values",
			appsBlock: `applications {
    application-set S {
        description "d" applicaton [ junos-ssh junos-https ] application junos-http;
    }
}`,
			wantVals: []string{"junos-ssh", "junos-https"},
			wantApps: []string{"junos-http"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tree, perrs := NewParser(tc.appsBlock + basePolicy).Parse()
			if len(perrs) > 0 {
				t.Fatalf("NewParser.Parse: %v", perrs)
			}
			// Strict commit must reject every spelling.
			if _, err := CompileConfig(tree); err == nil {
				t.Fatalf("expected strict CompileConfig to reject misspelled member")
			}

			// Tolerant load must preserve UnknownMemberValues and trigger #9595 drops.
			cfg, err := CompileConfigLenient(tree)
			if err != nil {
				t.Fatalf("CompileConfigLenient: %v", err)
			}
			as := cfg.Applications.ApplicationSets["S"]
			if as == nil {
				t.Fatalf("missing application-set S")
			}
			for _, want := range tc.wantVals {
				if !sliceContainsString(as.UnknownMemberValues, want) {
					t.Fatalf("UnknownMemberValues=%v missing %q (UnknownMembers=%v)", as.UnknownMemberValues, want, as.UnknownMembers)
				}
			}
			for _, want := range tc.wantApps {
				if !sliceContainsString(as.Applications, want) {
					t.Fatalf("Applications=%v missing surviving valid member %q", as.Applications, want)
				}
			}
			drops := ApplicationReferenceMatchDrops("S", &cfg.Applications)
			if len(drops) == 0 {
				t.Fatalf("expected non-empty #9595 ApplicationReferenceMatchDrops for S, got empty")
			}
			joined := strings.Join(drops, "; ")
			if !strings.Contains(joined, "junos-ssh") {
				t.Fatalf("ApplicationReferenceMatchDrops=%v does not name dropped real application junos-ssh", drops)
			}
		})
	}
}
