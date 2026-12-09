package daemon

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/frr"
)

func TestConsistentHashConfiguredTermlessDefaultThen19331(t *testing.T) {
	t.Run("non-terminating termless consistent-hash asserts knob with no FRR protocols", func(t *testing.T) {
		p := filepath.Join(t.TempDir(), "fib_multipath_hash_policy")
		if err := os.WriteFile(p, []byte("0\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		orig := fibMultipathHashPolicyPath
		fibMultipathHashPolicyPath = p
		t.Cleanup(func() { fibMultipathHashPolicyPath = orig })

		conf := filepath.Join(t.TempDir(), "frr.conf")
		if err := os.WriteFile(conf, []byte("log syslog informational\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		d := &Daemon{frr: frr.NewForTest(conf, &frr.RecordingExecutor{})}
		t.Cleanup(d.frr.Stop)

		policyOnly := &frr.FullConfig{
			ForwardingTableExport: "lb-termless",
			PolicyOptions: &config.PolicyOptionsConfig{
				PolicyStatements: map[string]*config.PolicyStatement{
					"lb-termless": {
						Name:        "lb-termless",
						DefaultThen: &config.PolicyTerm{LoadBalance: "consistent-hash"},
					},
				},
			},
		}
		if err := d.applyFRRConfig(policyOnly); err != nil {
			t.Fatalf("applyFRRConfig(termless): %v", err)
		}
		if got := readKnob17068(t, p); got != "1" {
			t.Fatalf("termless consistent-hash: knob=%q want asserted 1", got)
		}
		if err := d.applyFRRConfig(&frr.FullConfig{}); err != nil {
			t.Fatalf("applyFRRConfig(removed): %v", err)
		}
		if got := readKnob17068(t, p); got != "0" {
			t.Fatalf("after removal: knob=%q want restored 0", got)
		}
	})

	t.Run("statement-level and term-level reject do not enable consistent-hash", func(t *testing.T) {
		cases := []struct {
			name string
			fc   *frr.FullConfig
			want bool
		}{
			{
				name: "termless accept consistent-hash",
				fc: &frr.FullConfig{
					ForwardingTableExport: "P",
					PolicyOptions: &config.PolicyOptionsConfig{
						PolicyStatements: map[string]*config.PolicyStatement{
							"P": {
								Name:          "P",
								DefaultAction: "accept",
								DefaultThen:   &config.PolicyTerm{LoadBalance: "consistent-hash", Action: "accept"},
							},
						},
					},
				},
				want: true,
			},
			{
				name: "termless reject consistent-hash",
				fc: &frr.FullConfig{
					ForwardingTableExport: "P",
					PolicyOptions: &config.PolicyOptionsConfig{
						PolicyStatements: map[string]*config.PolicyStatement{
							"P": {
								Name:          "P",
								DefaultAction: "reject",
								DefaultThen:   &config.PolicyTerm{LoadBalance: "consistent-hash", Action: "reject"},
							},
						},
					},
				},
				want: false,
			},
			{
				name: "term reject consistent-hash",
				fc: &frr.FullConfig{
					ForwardingTableExport: "P",
					PolicyOptions: &config.PolicyOptionsConfig{
						PolicyStatements: map[string]*config.PolicyStatement{
							"P": {
								Name: "P",
								Terms: []*config.PolicyTerm{
									{Name: "t1", LoadBalance: "consistent-hash", Action: "reject"},
								},
							},
						},
					},
				},
				want: false,
			},
			{
				name: "nil policy statement entry",
				fc: &frr.FullConfig{
					ForwardingTableExport: "P",
					PolicyOptions: &config.PolicyOptionsConfig{
						PolicyStatements: map[string]*config.PolicyStatement{"P": nil},
					},
				},
				want: false,
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				if got := consistentHashConfigured(tc.fc); got != tc.want {
					t.Fatalf("consistentHashConfigured(%s) = %v, want %v", tc.name, got, tc.want)
				}
			})
		}
	})
}
