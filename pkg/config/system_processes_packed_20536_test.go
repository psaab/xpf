package config

import (
	"reflect"
	"testing"
)

func TestSystemProcessesPackedDisableMatchesBracedAndFlat20536(t *testing.T) {
	cases := []struct {
		name string
		tree *ConfigTree
		want []string
	}{
		{
			name: "packed-single-snmpd",
			tree: hierTree(t, `
system {
	processes snmpd disable;
}
snmp {
	community public {
		authorization read-only;
	}
}
`),
			want: []string{"snmpd"},
		},
		{
			name: "half-packed-snmpd",
			tree: hierTree(t, `
system {
	processes snmpd {
		disable;
	}
}
`),
			want: []string{"snmpd"},
		},
		{
			name: "packed-multi-snmpd-ntp",
			tree: hierTree(t, `
system {
	processes snmpd disable ntp disable;
}
`),
			want: []string{"snmpd", "ntp"},
		},
		{
			name: "braced-control",
			tree: hierTree(t, `
system {
	processes {
		snmpd disable;
		ntp {
			disable;
		}
	}
}
`),
			want: []string{"snmpd", "ntp"},
		},
		{
			name: "flat-set-control",
			tree: flatTreeFromSets(t,
				"set system processes snmpd disable",
				"set system processes ntp disable",
			),
			want: []string{"snmpd", "ntp"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := CompileConfig(tc.tree)
			if err != nil {
				t.Fatalf("%s: strict compile failed: %v", tc.name, err)
			}
			if !reflect.DeepEqual(cfg.System.DisabledProcesses, tc.want) {
				t.Fatalf("%s: DisabledProcesses = %v, want %v", tc.name, cfg.System.DisabledProcesses, tc.want)
			}
		})
	}
}
