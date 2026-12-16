package config

import (
	"strings"
	"testing"
)

func TestInterfaceUnitAliasPackedTailRejected20455(t *testing.T) {
	cases := []struct {
		name    string
		src     string
		wantErr string
	}{
		{
			name: "packed-group-unit-00-and-braced-unit-0",
			src: `
groups {
	g {
		interfaces {
			ge-0/0/0 unit 00 family inet filter input f1;
		}
	}
}
apply-groups g;
firewall {
	family inet {
		filter f1 { term t { then accept; } }
		filter f2 { term t { then discard; } }
	}
}
interfaces {
	ge-0/0/0 {
		unit 0 {
			family inet {
				filter input f2;
				address 10.0.0.1/24;
			}
		}
	}
}
`,
			wantErr: "#5631",
		},
		{
			name: "two-packed-aliases-on-interface-line",
			src: `
firewall {
	family inet {
		filter f1 { term t { then accept; } }
		filter f2 { term t { then discard; } }
	}
}
interfaces {
	ge-0/0/0 unit 00 family inet filter input f1 unit 0 family inet filter input f2;
}
`,
			wantErr: "#5631",
		},
		{
			name: "same-spelling-two-packed-units-on-interface-line",
			src: `
interfaces {
	ge-0/0/0 unit 0 family inet address 10.0.0.1/24 unit 0 family inet address 10.0.0.2/24;
}
`,
			wantErr: "#8427",
		},
	}

	for _, tc := range cases {
		t.Run("strict-"+tc.name, func(t *testing.T) {
			_, err := CompileConfig(hierTree(t, tc.src))
			if err == nil {
				t.Fatalf("%s: expected strict compile rejection, got nil", tc.name)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("%s: unexpected error %q (want %q)", tc.name, err.Error(), tc.wantErr)
			}
		})
		t.Run("lenient-"+tc.name, func(t *testing.T) {
			cfg, err := CompileConfigLenient(hierTree(t, tc.src))
			if err != nil {
				t.Fatalf("%s: lenient compile must not brick: %v", tc.name, err)
			}
			found := false
			for _, w := range cfg.Warnings {
				if strings.Contains(w, tc.wantErr) {
					found = true
					break
				}
			}
			if !found {
				t.Fatalf("%s: lenient compile missing %q warning; warnings=%v", tc.name, tc.wantErr, cfg.Warnings)
			}
		})
	}

	// Control: single packed unit compiles cleanly.
	singlePacked := `
interfaces {
	ge-0/0/0 unit 0 family inet address 10.0.0.1/24;
}
`
	cfg, err := CompileConfig(hierTree(t, singlePacked))
	if err != nil {
		t.Fatalf("single packed unit control failed: %v", err)
	}
	if u := cfg.Interfaces.Interfaces["ge-0/0/0"].Units[0]; u == nil || len(u.Addresses) != 1 {
		t.Fatalf("single packed unit control compiled unexpectedly: %+v", u)
	}
}
