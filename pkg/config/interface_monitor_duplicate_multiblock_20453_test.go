package config

import (
	"strings"
	"testing"
)

func TestMonitorDuplicateAcrossMultiBlockAndCanonicalRG20453(t *testing.T) {
	cases := []struct {
		name string
		src  string
		want string
	}{
		{
			name: "repeated-rg-1-interface-monitor",
			src: `
chassis {
	cluster {
		cluster-id 1;
		authentication-key test-cluster-psk-20453;
		node 0;
		no-private-rg-election;
		redundancy-group 1 {
			node 0 priority 200;
			interface-monitor ge-0/0/1 weight 100;
		}
		redundancy-group 1 {
			interface-monitor ge-0/0/1 weight 255;
		}
	}
}
`,
			want: "ge-0/0/1",
		},
		{
			name: "canonical-alias-1-and-01-interface-monitor",
			src: `
chassis {
	cluster {
		cluster-id 1;
		authentication-key test-cluster-psk-20453;
		node 0;
		no-private-rg-election;
		redundancy-group 1 {
			node 0 priority 200;
			interface-monitor ge-0/0/1 weight 100;
		}
		redundancy-group 01 {
			interface-monitor ge-0/0/1 weight 200;
		}
	}
}
`,
			want: "ge-0/0/1",
		},
		{
			name: "repeated-rg-1-ip-monitoring",
			src: `
chassis {
	cluster {
		cluster-id 1;
		authentication-key test-cluster-psk-20453;
		node 0;
		no-private-rg-election;
		redundancy-group 1 {
			node 0 priority 200;
			ip-monitoring {
				global-weight 255;
				global-threshold 255;
				family {
					inet {
						192.0.2.1 weight 100;
					}
				}
			}
		}
		redundancy-group 01 {
			ip-monitoring {
				family {
					inet {
						192.0.2.1 weight 200;
					}
				}
			}
		}
	}
}
`,
			want: "192.0.2.1",
		},
		{
			name: "split-chassis-blocks-interface-monitor",
			src: `
chassis {
	cluster {
		cluster-id 1;
		authentication-key test-cluster-psk-20453;
		node 0;
		no-private-rg-election;
		redundancy-group 1 {
			node 0 priority 200;
			interface-monitor ge-0/0/1 weight 100;
		}
	}
}
chassis {
	cluster {
		redundancy-group 1 {
			interface-monitor ge-0/0/1 weight 200;
		}
	}
}
`,
			want: "ge-0/0/1",
		},
	}

	for _, tc := range cases {
		t.Run("strict-"+tc.name, func(t *testing.T) {
			_, err := CompileConfig(hierTree(t, tc.src))
			if err == nil {
				t.Fatalf("%s: expected strict duplicate rejection, got nil", tc.name)
			}
			if !strings.Contains(err.Error(), tc.want) || !strings.Contains(err.Error(), "duplicate") {
				t.Fatalf("%s: unexpected error %q (want %q and duplicate)", tc.name, err.Error(), tc.want)
			}
		})
		t.Run("lenient-"+tc.name, func(t *testing.T) {
			cfg, err := CompileConfigLenient(hierTree(t, tc.src))
			if err != nil {
				t.Fatalf("%s: lenient compile must not brick: %v", tc.name, err)
			}
			found := false
			for _, w := range cfg.Warnings {
				if strings.Contains(w, tc.want) && strings.Contains(w, "duplicate") {
					found = true
					break
				}
			}
			if !found {
				t.Fatalf("%s: lenient compile missing duplicate warning for %q; warnings=%v", tc.name, tc.want, cfg.Warnings)
			}
		})
	}

	// Controls: distinct interfaces across repeated RG 1 blocks, and same interface
	// across distinct RGs (RG 1 vs RG 2), must remain accepted.
	validSrc := `
chassis {
	cluster {
		cluster-id 1;
		authentication-key test-cluster-psk-20453;
		node 0;
		no-private-rg-election;
		redundancy-group 1 {
			node 0 priority 200;
			interface-monitor ge-0/0/1 weight 100;
		}
		redundancy-group 1 {
			interface-monitor ge-0/0/2 weight 150;
		}
		redundancy-group 2 {
			node 0 priority 200;
			interface-monitor ge-0/0/1 weight 100;
		}
	}
}
`
	if _, err := CompileConfig(hierTree(t, validSrc)); err != nil {
		t.Fatalf("valid distinct-interface / distinct-RG control failed: %v", err)
	}
}
