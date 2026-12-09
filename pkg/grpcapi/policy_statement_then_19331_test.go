package grpcapi

import (
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/config"
)

func TestShowPolicyOptionsDisplaysStatementLevelDefaultThen19331(t *testing.T) {
	cfg := &config.Config{
		PolicyOptions: config.PolicyOptionsConfig{
			PolicyStatements: map[string]*config.PolicyStatement{
				"P-MODS": {
					Name:          "P-MODS",
					DefaultAction: "accept",
					DefaultThen: &config.PolicyTerm{
						NextHop:            "self",
						LoadBalance:        "consistent-hash",
						LocalPreference:    200,
						HasLocalPreference: true,
						Metric:             50,
						HasMetric:          true,
						MetricType:         1,
						Origin:             "igp",
						ASPathPrepend:      []string{"65001", "65001"},
						CommunityDelete:    []string{"C-DEL"},
						CommunityOp:        "set",
						Community:          "65001:2",
						CommunityAdd:       "65001:3",
					},
				},
				"P-NONE": {
					Name: "P-NONE",
					DefaultThen: &config.PolicyTerm{
						CommunityOp: "none",
						NextPolicy:  true,
					},
				},
			},
		},
	}
	s := &Server{}
	var buf strings.Builder
	s.showPolicyOptions(cfg, &buf)
	out := buf.String()
	for _, want := range []string{
		"    then next-hop self\n",
		"    then load-balance consistent-hash\n",
		"    then local-preference 200\n",
		"    then metric 50\n",
		"    then metric-type 1\n",
		"    then origin igp\n",
		"    then as-path-prepend 65001 65001\n",
		"    then community delete C-DEL\n",
		"    then community set 65001:2\n",
		"    then community add 65001:3\n",
		"    then community none\n",
		"    then next policy\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("gRPC showPolicyOptions output missing %q:\n%s", want, out)
		}
	}
}
