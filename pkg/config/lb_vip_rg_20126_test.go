package config

import (
	"strings"
	"testing"
)

func TestLoadBalancerVIPRedundancyGroupStrictValidation20126(t *testing.T) {
	clusterHeader := `
chassis {
	cluster {
		cluster-id 1;
		authentication-key test-cluster-psk-20126;
		node 0;
		no-private-rg-election;
		redundancy-group 1 {
			node 0 priority 200;
		}
		redundancy-group 2 {
			node 0 priority 150;
		}
	}
}
`
	makeVIP := func(header string, rgLine string) *ConfigTree {
		src := header + `
services {
	load-balancer {
		vip web {
			address 203.0.113.10;
			protocol tcp;
			port 443;
			` + rgLine + `
			backend 10.0.1.11 { weight 100; }
		}
	}
}
`
		return hierTree(t, src)
	}

	rejectCases := []struct {
		name   string
		header string
		rgLine string
		want   string
	}{
		{
			name:   "undefined-rg-3-in-cluster",
			header: clusterHeader,
			rgLine: "redundancy-group 3;",
			want:   "not defined under `chassis cluster`",
		},
		{
			name:   "out-of-range-rg-16",
			header: clusterHeader,
			rgLine: "redundancy-group 16;",
			want:   "exceeds supported dataplane slot limit",
		},
		{
			name:   "out-of-range-rg-65535",
			header: clusterHeader,
			rgLine: "redundancy-group 65535;",
			want:   "exceeds supported dataplane slot limit",
		},
		{
			name:   "standalone-positive-rg",
			header: "",
			rgLine: "redundancy-group 1;",
			want:   "standalone node",
		},
	}

	for _, tc := range rejectCases {
		t.Run("strict-"+tc.name, func(t *testing.T) {
			_, err := CompileConfig(makeVIP(tc.header, tc.rgLine))
			if err == nil {
				t.Fatalf("%s: expected strict compile rejection, got nil", tc.name)
			}
			if !strings.Contains(err.Error(), tc.want) || !strings.Contains(err.Error(), "#20126") {
				t.Fatalf("%s: unexpected error %q (want %q and #20126)", tc.name, err.Error(), tc.want)
			}
		})
		t.Run("lenient-"+tc.name, func(t *testing.T) {
			cfg, err := CompileConfigLenient(makeVIP(tc.header, tc.rgLine))
			if err != nil {
				t.Fatalf("%s: lenient compile must not brick: %v", tc.name, err)
			}
			found := false
			for _, w := range cfg.Warnings {
				if strings.Contains(w, tc.want) && strings.Contains(w, "#20126") {
					found = true
					break
				}
			}
			if !found {
				t.Fatalf("%s: lenient compile missing warning with %q/#20126; warnings=%v", tc.name, tc.want, cfg.Warnings)
			}
		})
	}

	// SchemaValidate must also reject >= MaxRedundancyGroups.
	if err := SchemaValidate(makeVIP(clusterHeader, "redundancy-group 16;")); err == nil {
		t.Fatalf("SchemaValidate unexpectedly accepted redundancy-group 16")
	}

	// Valid controls: configured cluster RG (1, 2), RG 0 in cluster, RG 0 standalone, omitted RG standalone.
	validCases := []struct {
		name   string
		header string
		rgLine string
		wantRG int
	}{
		{"cluster-defined-rg-1", clusterHeader, "redundancy-group 1;", 1},
		{"cluster-defined-rg-2", clusterHeader, "redundancy-group 2;", 2},
		{"cluster-rg-0", clusterHeader, "redundancy-group 0;", 0},
		{"standalone-rg-0", "", "redundancy-group 0;", 0},
		{"standalone-omitted-rg", "", "", 0},
	}
	for _, tc := range validCases {
		t.Run("accept-"+tc.name, func(t *testing.T) {
			tree := makeVIP(tc.header, tc.rgLine)
			if err := SchemaValidate(tree); err != nil {
				t.Fatalf("%s: SchemaValidate failed: %v", tc.name, err)
			}
			cfg, err := CompileConfig(tree)
			if err != nil {
				t.Fatalf("%s: strict compile failed: %v", tc.name, err)
			}
			if got := cfg.Services.LoadBalancer.VIPs["web"].RedundancyGroup; got != tc.wantRG {
				t.Fatalf("%s: RedundancyGroup=%d, want %d", tc.name, got, tc.wantRG)
			}
		})
	}
}
