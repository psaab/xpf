package config

import (
	"math"
	"strconv"
	"strings"
	"testing"
)

// #19485: port-mirroring commit gates must reject (1) missing output
// interface, (2) undefined/unresolvable output interface or logical unit,
// (3) conflicting or malformed scalar `output interface` / `input rate`, and
// (4) `input rate` above math.MaxUint32 (the 32-bit wire field). All of these
// previously committed strict-clean and silently dropped the mirror instance
// at runtime. Lenient load / peer-sync downgrades them to cfg.Warnings so
// already-persisted configs still boot (#1960) while runtime fail-closed
// exclusion & show annotations remain intact.

func TestPortMirroringLenientOptsRegistered19485(t *testing.T) {
	lo := lenientCompileOpts()
	if !lo.lenientPortMirroringOutputRequired19485 {
		t.Fatal("lenientPortMirroringOutputRequired19485 is not set in lenientCompileOpts() (#1960)")
	}
	if !lo.lenientPortMirroringOutputDefined19485 {
		t.Fatal("lenientPortMirroringOutputDefined19485 is not set in lenientCompileOpts() (#1960)")
	}
	if !lo.lenientPortMirroring15256 {
		t.Fatal("lenientPortMirroring15256 is not set in lenientCompileOpts() (#1960)")
	}
	so := strictCompileOpts()
	if so.lenientPortMirroringOutputRequired19485 || so.lenientPortMirroringOutputDefined19485 || so.lenientPortMirroring15256 {
		t.Fatal("strictCompileOpts() must keep all port-mirroring lenient flags false")
	}
}

func TestPortMirroringMissingOutputRejected19485(t *testing.T) {
	t.Run("set_no_output_rejected_strict_warns_lenient", func(t *testing.T) {
		tree := buildTree(t, []string{
			"set interfaces ge-0/0/0 unit 0 family inet address 10.0.0.1/24",
			"set forwarding-options port-mirroring instance pm1 input ingress interface ge-0/0/0.0",
		})
		_, err := CompileConfig(tree)
		if err == nil {
			t.Fatal("CompileConfig accepted port-mirroring instance with no output interface")
		}
		if !strings.Contains(err.Error(), `"pm1"`) || !strings.Contains(err.Error(), "no output interface configured") {
			t.Fatalf("err = %v, want missing-output rejection naming pm1", err)
		}

		lcfg, err := CompileConfigLenient(tree)
		if err != nil {
			t.Fatalf("CompileConfigLenient must boot (#1960): %v", err)
		}
		inst := lcfg.ForwardingOptions.PortMirroring.Instances["pm1"]
		if inst == nil || inst.Output != "" {
			t.Fatalf("lenient inst = %+v, want Output == \"\"", inst)
		}
		if got := PortMirroringInstanceExcludedReason(inst); got != "no output interface configured" {
			t.Fatalf("PortMirroringInstanceExcludedReason = %q, want \"no output interface configured\"", got)
		}
		foundWarn := false
		for _, w := range lcfg.Warnings {
			if strings.Contains(w, `"pm1"`) && strings.Contains(w, "no output interface configured") {
				foundWarn = true
				break
			}
		}
		if !foundWarn {
			t.Fatalf("lenient warnings = %v, want missing-output warning naming pm1", lcfg.Warnings)
		}
	})

	t.Run("hier_empty_output_block_and_empty_interface_leaf_rejected", func(t *testing.T) {
		cases := []struct {
			name    string
			body    string
			wantErr string
		}{
			{"omitted_output", "", "no output interface configured"},
			{"empty_output_block", "output { }", "no output interface configured"},
			{"empty_interface_leaf", "output { interface; }", "`output interface` requires an interface name"},
			{"empty_quoted_interface_leaf", `output { interface ""; }`, "`output interface` requires an interface name"},
			{"empty_interface_block", "output { interface { } }", "`output interface` requires an interface name"},
			{"empty_quoted_interface_block", `output { interface { ""; } }`, "`output interface` requires an interface name"},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				text := `interfaces {
    ge-0/0/0 { unit 0 { family inet { address 10.0.0.1/24; } } }
}
forwarding-options {
    port-mirroring {
        instance pm1 {
            input { ingress { interface ge-0/0/0.0; } }
            ` + tc.body + `
        }
    }
}`
				_, err := CompileConfig(parseHierText(t, text))
				if err == nil {
					t.Fatalf("CompileConfig accepted %s", tc.name)
				}
				if !strings.Contains(err.Error(), `"pm1"`) || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("%s err = %v, want mention of instance pm1 and %q", tc.name, err, tc.wantErr)
				}
				lcfg, err := CompileConfigLenient(parseHierText(t, text))
				if err != nil {
					t.Fatalf("%s CompileConfigLenient must boot (#1960): %v", tc.name, err)
				}
				found := false
				for _, w := range lcfg.Warnings {
					if strings.Contains(w, `"pm1"`) && strings.Contains(w, tc.wantErr) {
						found = true
						break
					}
				}
				if !found {
					t.Fatalf("%s lenient warnings = %v, want warning containing %q", tc.name, lcfg.Warnings, tc.wantErr)
				}
			})
		}
	})

	// Mixed empty + valid `output interface` siblings pin FindChildren("interface")
	// and empty-leaf rejection without validatePortMirroringOutputRequired19485
	// masking it.
	t.Run("mixed_valid_and_empty_output_interface_siblings", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			body string
		}{
			{"valid_then_empty", "output { interface ge-0/0/1.0; interface; }"},
			{"empty_then_valid", "output { interface; interface ge-0/0/1.0; }"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				text := `interfaces {
    ge-0/0/0 { unit 0 { family inet { address 10.0.0.1/24; } } }
    ge-0/0/1 { unit 0 { family inet { address 10.0.1.1/24; } } }
}
forwarding-options {
    port-mirroring {
        instance pm1 {
            input { ingress { interface ge-0/0/0.0; } }
            ` + tc.body + `
        }
    }
}`
				_, err := CompileConfig(parseHierText(t, text))
				if err == nil || !strings.Contains(err.Error(), `"pm1"`) || !strings.Contains(err.Error(), "`output interface` requires an interface name") {
					t.Fatalf("%s err = %v, want empty output interface rejection", tc.name, err)
				}
				lcfg, err := CompileConfigLenient(parseHierText(t, text))
				if err != nil {
					t.Fatalf("%s lenient must boot (#1960): %v", tc.name, err)
				}
				inst := lcfg.ForwardingOptions.PortMirroring.Instances["pm1"]
				if inst == nil || inst.Output != "ge-0/0/1.0" {
					t.Fatalf("%s lenient inst = %+v, want preserved Output=ge-0/0/1.0", tc.name, inst)
				}
				found := false
				for _, w := range lcfg.Warnings {
					if strings.Contains(w, "`output interface` requires an interface name") {
						found = true
						break
					}
				}
				if !found {
					t.Fatalf("%s lenient warnings = %v, want empty output interface warning", tc.name, lcfg.Warnings)
				}
			})
		}
	})

	// Conflicting multiple `output interface` statements must not silently
	// last-write-win on strict commit (including when the first is undefined).
	t.Run("conflicting_multiple_output_interfaces_rejected", func(t *testing.T) {
		for _, tc := range []struct {
			name    string
			body    string
			wantOut string
		}{
			{
				name: "undefined_first_then_defined",
				body: `forwarding-options {
    port-mirroring {
        instance pm1 {
            input { ingress { interface ge-0/0/0.0; } }
            output { interface ge-9/9/9.0; interface ge-0/0/1.0; }
        }
    }
}`,
				wantOut: "ge-0/0/1.0",
			},
			{
				name: "two_defined_same_block",
				body: `forwarding-options {
    port-mirroring {
        instance pm1 {
            input { ingress { interface ge-0/0/0.0; } }
            output { interface ge-0/0/1.0; interface ge-0/0/2.0; }
        }
    }
}`,
				wantOut: "ge-0/0/2.0",
			},
			{
				name: "two_defined_across_split_roots",
				body: `forwarding-options {
    port-mirroring {
        instance pm1 {
            input { ingress { interface ge-0/0/0.0; } }
            output { interface ge-0/0/1.0; }
        }
    }
}
forwarding-options {
    port-mirroring {
        instance pm1 {
            output { interface ge-0/0/2.0; }
        }
    }
}`,
				wantOut: "ge-0/0/2.0",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				text := `interfaces {
    ge-0/0/0 { unit 0 { family inet { address 10.0.0.1/24; } } }
    ge-0/0/1 { unit 0 { family inet { address 10.0.1.1/24; } } }
    ge-0/0/2 { unit 0 { family inet { address 10.0.2.1/24; } } }
}
` + tc.body
				_, err := CompileConfig(parseHierText(t, text))
				if err == nil || !strings.Contains(err.Error(), `"pm1"`) || !strings.Contains(err.Error(), "conflicting output interfaces") {
					t.Fatalf("%s err = %v, want conflicting output interfaces rejection naming pm1", tc.name, err)
				}
				lcfg, err := CompileConfigLenient(parseHierText(t, text))
				if err != nil {
					t.Fatalf("%s lenient must boot (#1960): %v", tc.name, err)
				}
				inst := lcfg.ForwardingOptions.PortMirroring.Instances["pm1"]
				if inst == nil || inst.Output != tc.wantOut {
					t.Fatalf("%s lenient inst = %+v, want last-write-wins Output=%q", tc.name, inst, tc.wantOut)
				}
				found := false
				for _, w := range lcfg.Warnings {
					if strings.Contains(w, "conflicting output interfaces") {
						found = true
						break
					}
				}
				if !found {
					t.Fatalf("%s lenient warnings = %v, want conflicting output warning", tc.name, lcfg.Warnings)
				}
			})
		}

		// Idempotent repeat of the same output interface (Junos + Linux spelling) stays accepted.
		t.Run("idempotent_same_output_accepted", func(t *testing.T) {
			text := `interfaces {
    ge-0/0/0 { unit 0 { family inet { address 10.0.0.1/24; } } }
    ge-0/0/1 { unit 0 { family inet { address 10.0.1.1/24; } } }
}
forwarding-options {
    port-mirroring {
        instance pm1 {
            input { ingress { interface ge-0/0/0.0; } }
            output { interface ge-0/0/1.0; interface ge-0-0-1.0; }
        }
    }
}`
			cfg, err := CompileConfig(parseHierText(t, text))
			if err != nil {
				t.Fatalf("CompileConfig rejected idempotent same output interface: %v", err)
			}
			if got := cfg.ForwardingOptions.PortMirroring.Instances["pm1"].Output; got != "ge-0-0-1.0" {
				t.Fatalf("Output = %q, want ge-0-0-1.0", got)
			}
		})
	})

	// Malformed scalar arity on `output interface` (extra tokens, multi-child
	// block, mixed token+block, nested sub-block) must be refused strict and
	// warn lenient.
	t.Run("malformed_output_scalar_arity_rejected", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			body string
		}{
			{"extra_tokens", "output { interface ge-0/0/1.0 ge-0/0/2.0; }"},
			{"bracket_list", "output { interface [ ge-0/0/1.0 ge-0/0/2.0 ]; }"},
			{"multi_child_block", "output { interface { ge-0/0/1.0; ge-0/0/2.0; } }"},
			{"mixed_token_and_block", "output { interface ge-0/0/1.0 { ge-0/0/2.0; } }"},
			{"nested_sub_block", "output { interface { ge-0/0/1.0 { bogus; } } }"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				text := `interfaces {
    ge-0/0/0 { unit 0 { family inet { address 10.0.0.1/24; } } }
    ge-0/0/1 { unit 0 { family inet { address 10.0.1.1/24; } } }
    ge-0/0/2 { unit 0 { family inet { address 10.0.2.1/24; } } }
}
forwarding-options {
    port-mirroring {
        instance pm1 {
            input { ingress { interface ge-0/0/0.0; } }
            ` + tc.body + `
        }
    }
}`
				_, err := CompileConfig(parseHierText(t, text))
				if err == nil || !strings.Contains(err.Error(), "`output interface` expects a single interface name") {
					t.Fatalf("%s err = %v, want scalar arity rejection", tc.name, err)
				}
				lcfg, err := CompileConfigLenient(parseHierText(t, text))
				if err != nil {
					t.Fatalf("%s lenient must boot (#1960): %v", tc.name, err)
				}
				found := false
				for _, w := range lcfg.Warnings {
					if strings.Contains(w, "`output interface` expects a single interface name") {
						found = true
						break
					}
				}
				if !found {
					t.Fatalf("%s lenient warnings = %v, want scalar arity warning", tc.name, lcfg.Warnings)
				}
			})
		}
	})

	t.Run("multiple_missing_output_deterministic_order", func(t *testing.T) {
		tree := buildTree(t, []string{
			"set interfaces ge-0/0/0 unit 0 family inet address 10.0.0.1/24",
			"set interfaces ge-0/0/1 unit 0 family inet address 10.0.1.1/24",
			"set forwarding-options port-mirroring instance zulu input ingress interface ge-0/0/0.0",
			"set forwarding-options port-mirroring instance alpha input ingress interface ge-0/0/1.0",
		})
		_, err := CompileConfig(tree)
		if err == nil || !strings.Contains(err.Error(), `"alpha"`) {
			t.Fatalf("err = %v, want deterministic first-offender rejection naming alpha", err)
		}
		lcfg, err := CompileConfigLenient(tree)
		if err != nil {
			t.Fatalf("lenient: %v", err)
		}
		var sawAlpha, sawZulu bool
		for _, w := range lcfg.Warnings {
			if strings.Contains(w, `"alpha"`) && strings.Contains(w, "no output interface") {
				sawAlpha = true
			}
			if strings.Contains(w, `"zulu"`) && strings.Contains(w, "no output interface") {
				sawZulu = true
			}
		}
		if !sawAlpha || !sawZulu {
			t.Fatalf("lenient warnings = %v, want warnings for both alpha and zulu", lcfg.Warnings)
		}
	})

	t.Run("split_roots_supplying_output_in_second_root_still_accepted", func(t *testing.T) {
		text := `interfaces {
    ge-0/0/0 { unit 0 { family inet { address 10.0.0.1/24; } } }
    ge-0/0/1 { unit 0 { family inet { address 10.0.1.1/24; } } }
}
forwarding-options {
    port-mirroring {
        instance span1 { input { ingress { interface ge-0/0/0.0; } } }
    }
}
forwarding-options {
    port-mirroring {
        instance span1 { output { interface ge-0/0/1.0; } }
    }
}`
		tree := parseHierText(t, text)
		if err := SchemaValidate(tree); err != nil {
			t.Fatalf("SchemaValidate: %v", err)
		}
		cfg, err := CompileConfig(tree)
		if err != nil {
			t.Fatalf("CompileConfig rejected valid split input+output: %v", err)
		}
		inst := cfg.ForwardingOptions.PortMirroring.Instances["span1"]
		if inst == nil || inst.Output != "ge-0/0/1.0" || len(inst.Input) != 1 {
			t.Fatalf("merged inst = %+v, want Input=[ge-0/0/0.0] Output=ge-0/0/1.0", inst)
		}
		lcfg, err := CompileConfigLenient(parseHierText(t, text))
		if err != nil {
			t.Fatalf("CompileConfigLenient: %v", err)
		}
		for _, w := range lcfg.Warnings {
			if strings.Contains(w, "no output interface") || strings.Contains(w, "no ingress") {
				t.Fatalf("unexpected split-root warning on lenient compile: %s", w)
			}
		}
	})

	t.Run("global_form_and_family_inet6_and_egress_still_rejected", func(t *testing.T) {
		probes := []struct {
			name string
			cmds []string
		}{
			{
				name: "global_default_no_output",
				cmds: []string{
					"set interfaces ge-0/0/0 unit 0 family inet address 10.0.0.1/24",
					"set forwarding-options port-mirroring input ingress interface ge-0/0/0.0",
				},
			},
			{
				name: "global_default_family_inet",
				cmds: []string{
					"set interfaces ge-0/0/0 unit 0 family inet address 10.0.0.1/24",
					"set forwarding-options port-mirroring family inet output interface ge-0/0/0.0",
				},
			},
			{
				name: "global_default_family_inet6",
				cmds: []string{
					"set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8::1/64",
					"set forwarding-options port-mirroring family inet6 output interface ge-0/0/0.0",
				},
			},
			{
				name: "named_instance_family_inet6",
				cmds: []string{
					"set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8::1/64",
					"set interfaces ge-0/0/1 unit 0 family inet6 address 2001:db8:1::1/64",
					"set forwarding-options port-mirroring instance pm1 input ingress interface ge-0/0/0.0",
					"set forwarding-options port-mirroring instance pm1 output interface ge-0/0/1.0",
					"set forwarding-options port-mirroring instance pm1 family inet6",
				},
			},
			{
				name: "named_instance_egress",
				cmds: []string{
					"set interfaces ge-0/0/0 unit 0 family inet address 10.0.0.1/24",
					"set interfaces ge-0/0/1 unit 0 family inet address 10.0.1.1/24",
					"set forwarding-options port-mirroring instance pm1 input ingress interface ge-0/0/0.0",
					"set forwarding-options port-mirroring instance pm1 input egress interface ge-0/0/0.0",
					"set forwarding-options port-mirroring instance pm1 output interface ge-0/0/1.0",
				},
			},
		}
		for _, tc := range probes {
			t.Run(tc.name, func(t *testing.T) {
				tree := buildTree(t, tc.cmds)
				if _, err := CompileConfig(tree); err == nil {
					t.Fatalf("%s: CompileConfig accepted unsupported port-mirroring form", tc.name)
				}
			})
		}
	})
}

func TestPortMirroringUndefinedOutputInterfaceRejected19485(t *testing.T) {
	t.Run("undefined_output_interface_rejected_strict_warns_lenient", func(t *testing.T) {
		tree := buildTree(t, []string{
			"set interfaces ge-0/0/0 unit 0 family inet address 10.0.0.1/24",
			"set forwarding-options port-mirroring instance pm1 input ingress interface ge-0/0/0.0",
			"set forwarding-options port-mirroring instance pm1 output interface ge-9/9/9.0",
		})
		_, err := CompileConfig(tree)
		if err == nil {
			t.Fatal("CompileConfig accepted undefined output interface ge-9/9/9.0")
		}
		if !strings.Contains(err.Error(), "output interface") || !strings.Contains(err.Error(), "ge-9/9/9.0") || !strings.Contains(err.Error(), "is not defined") {
			t.Fatalf("err = %v, want undefined output interface rejection naming ge-9/9/9.0", err)
		}

		lcfg, err := CompileConfigLenient(tree)
		if err != nil {
			t.Fatalf("CompileConfigLenient must boot (#1960): %v", err)
		}
		foundWarn := false
		for _, w := range lcfg.Warnings {
			if strings.Contains(w, "output interface") && strings.Contains(w, "ge-9/9/9.0") {
				foundWarn = true
				break
			}
		}
		if !foundWarn {
			t.Fatalf("lenient warnings = %v, want warning naming output interface ge-9/9/9.0", lcfg.Warnings)
		}
	})

	t.Run("multiple_undefined_outputs_deterministic_order", func(t *testing.T) {
		tree := buildTree(t, []string{
			"set interfaces ge-0/0/0 unit 0 family inet address 10.0.0.1/24",
			"set interfaces ge-0/0/1 unit 0 family inet address 10.0.1.1/24",
			"set forwarding-options port-mirroring instance zulu input ingress interface ge-0/0/0.0",
			"set forwarding-options port-mirroring instance zulu output interface ge-9/9/8.0",
			"set forwarding-options port-mirroring instance alpha input ingress interface ge-0/0/1.0",
			"set forwarding-options port-mirroring instance alpha output interface ge-9/9/9.0",
		})
		_, err := CompileConfig(tree)
		if err == nil || !strings.Contains(err.Error(), `"alpha"`) || !strings.Contains(err.Error(), "ge-9/9/9.0") {
			t.Fatalf("err = %v, want deterministic first-offender rejection naming alpha and ge-9/9/9.0", err)
		}
	})

	t.Run("undefined_output_logical_unit_rejected", func(t *testing.T) {
		tree := buildTree(t, []string{
			"set interfaces ge-0/0/0 unit 0 family inet address 10.0.0.1/24",
			"set interfaces ge-0/0/1 unit 0 family inet address 10.0.1.1/24",
			"set forwarding-options port-mirroring instance pm1 input ingress interface ge-0/0/0.0",
			"set forwarding-options port-mirroring instance pm1 output interface ge-0/0/1.99",
		})
		_, err := CompileConfig(tree)
		if err == nil || !strings.Contains(err.Error(), "ge-0/0/1.99") || !strings.Contains(err.Error(), "is not defined") {
			t.Fatalf("err = %v, want undefined logical unit rejection for ge-0/0/1.99", err)
		}
	})

	t.Run("bare_span_interface_without_unit_rejects_unit_ref", func(t *testing.T) {
		tree := buildTree(t, []string{
			"set interfaces ge-0/0/0 unit 0 family inet address 10.0.0.1/24",
			"set interfaces ge-0/0/9 description analyzer",
			"set forwarding-options port-mirroring instance pm1 input ingress interface ge-0/0/0.0",
			"set forwarding-options port-mirroring instance pm1 output interface ge-0/0/9.0",
		})
		_, err := CompileConfig(tree)
		if err == nil || !strings.Contains(err.Error(), "ge-0/0/9.0") || !strings.Contains(err.Error(), "is not defined") {
			t.Fatalf("err = %v, want rejection when unit 0 is not configured on ge-0/0/9", err)
		}
	})

	ipsecBindSetup := func(bindIf string, extra ...string) []string {
		cmds := []string{
			"set interfaces ge-0/0/0 unit 0 family inet address 10.0.0.1/24",
			"set security ike proposal p1 authentication-method pre-shared-keys",
			"set security ike proposal p1 encryption-algorithm aes-256-cbc",
			"set security ike proposal p1 authentication-algorithm sha-256",
			"set security ike proposal p1 dh-group group14",
			"set security ike policy ike-pol proposals p1",
			"set security ike policy ike-pol pre-shared-key ascii-text secret123",
			"set security ike gateway gw1 ike-policy ike-pol",
			"set security ike gateway gw1 address 198.51.100.1",
			"set security ipsec vpn v ike gateway gw1",
			"set security ipsec vpn v bind-interface " + bindIf,
		}
		return append(cmds, extra...)
	}

	// Shapes that buildInterfaceSnapshotsFrom never materializes with a usable
	// kernel netdev ifindex must be rejected at strict commit rather than
	// dropping silently at runtime with `output interface ... has no ifindex`.
	t.Run("unmaterialized_runtime_output_shapes_rejected", func(t *testing.T) {
		cases := []struct {
			name    string
			setup   []string
			out     string
			wantErr string
		}{
			{
				name: "undeclared_lo0_unit",
				setup: []string{
					"set interfaces ge-0/0/0 unit 0 family inet address 10.0.0.1/24",
				},
				out:     "lo0.0",
				wantErr: "loopback",
			},
			{
				name: "declared_lo0_unit",
				setup: []string{
					"set interfaces ge-0/0/0 unit 0 family inet address 10.0.0.1/24",
					"set interfaces lo0 unit 0 family inet address 127.0.0.1/32",
				},
				out:     "lo0.0",
				wantErr: "loopback",
			},
			{
				name: "declared_irb_unit",
				setup: []string{
					"set interfaces ge-0/0/0 unit 0 family inet address 10.0.0.1/24",
					"set interfaces irb unit 0 family inet address 10.0.10.1/24",
				},
				out:     "irb.0",
				wantErr: "IRB",
			},
			{
				name: "unitless_tunnel_non_zero_unit",
				setup: []string{
					"set interfaces ge-0/0/0 unit 0 family inet address 10.0.0.1/24",
					"set interfaces gr-0/0/0 tunnel source 10.0.0.1",
					"set interfaces gr-0/0/0 tunnel destination 10.0.0.2",
				},
				out:     "gr-0/0/0.1",
				wantErr: "names no configured unit",
			},
			{
				name:    "unzoned_bind_only_st0_unit",
				setup:   ipsecBindSetup("st0.0"),
				out:     "st0.0",
				wantErr: "is not defined",
			},
			{
				name:    "zoned_bind_only_dotted_st0_referenced_bare",
				setup:   ipsecBindSetup("st0.0", "set security zones security-zone vpn interfaces st0.0"),
				out:     "st0",
				wantErr: "is not defined",
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				cmds := append(append([]string{}, tc.setup...),
					"set forwarding-options port-mirroring instance pm1 input ingress interface ge-0/0/0.0",
					"set forwarding-options port-mirroring instance pm1 output interface "+tc.out,
				)
				_, err := CompileConfig(buildTree(t, cmds))
				if err == nil || !strings.Contains(err.Error(), tc.out) || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("%s err = %v, want rejection naming %q and %q", tc.name, err, tc.out, tc.wantErr)
				}
			})
		}
	})

	t.Run("undefined_reth_and_reth_unit_rejected", func(t *testing.T) {
		cases := []struct {
			name string
			out  string
		}{
			{"undefined_reth", "reth9.0"},
			{"undefined_reth_unit", "reth0.99"},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				tree := buildTree(t, []string{
					"set interfaces ge-0/0/0 unit 0 family inet address 10.0.0.1/24",
					"set interfaces ge-0/0/1 gigether-options redundant-parent reth0",
					"set interfaces reth0 unit 0 family inet address 10.0.1.1/24",
					"set forwarding-options port-mirroring instance pm1 input ingress interface ge-0/0/0.0",
					"set forwarding-options port-mirroring instance pm1 output interface " + tc.out,
				})
				_, err := CompileConfig(tree)
				if err == nil || !strings.Contains(err.Error(), tc.out) || !strings.Contains(err.Error(), "is not defined") {
					t.Fatalf("%s err = %v, want undefined output interface rejection naming %s", tc.name, err, tc.out)
				}
			})
		}
	})

	// Defined output TRUE twins: must pass both SchemaValidate and CompileConfig
	// (end-to-end runtime ifindex parity is pinned in
	// pkg/dataplane/userspace/mirror_output_parity_19485_test.go).
	twins := []struct {
		name  string
		setup []string
		inRef string
		out   string
	}{
		{
			name: "junos_unit",
			setup: []string{
				"set interfaces ge-0/0/0 unit 0 family inet address 10.0.0.1/24",
				"set interfaces ge-0/0/1 unit 0 family inet address 10.0.1.1/24",
			},
			inRef: "ge-0/0/0.0",
			out:   "ge-0/0/1.0",
		},
		{
			name: "linux_dash_unit",
			setup: []string{
				"set interfaces ge-0/0/0 unit 0 family inet address 10.0.0.1/24",
				"set interfaces ge-0/0/1 unit 0 family inet address 10.0.1.1/24",
			},
			inRef: "ge-0/0/0.0",
			out:   "ge-0-0-1.0",
		},
		{
			name: "bare_span_interface",
			setup: []string{
				"set interfaces ge-0/0/0 unit 0 family inet address 10.0.0.1/24",
				"set interfaces ge-0/0/9 description analyzer",
			},
			inRef: "ge-0/0/0.0",
			out:   "ge-0/0/9",
		},
		{
			name: "bare_linux_dash_interface",
			setup: []string{
				"set interfaces ge-0/0/0 unit 0 family inet address 10.0.0.1/24",
				"set interfaces ge-0/0/9 description analyzer",
			},
			inRef: "ge-0/0/0.0",
			out:   "ge-0-0-9",
		},
		{
			name: "vlan_unit",
			setup: []string{
				"set interfaces ge-0/0/0 unit 0 family inet address 10.0.0.1/24",
				"set interfaces ge-0/0/1 vlan-tagging",
				"set interfaces ge-0/0/1 unit 100 vlan-id 100",
				"set interfaces ge-0/0/1 unit 100 family inet address 10.0.100.1/24",
			},
			inRef: "ge-0/0/0.0",
			out:   "ge-0/0/1.100",
		},
		{
			name: "reth_unit",
			setup: []string{
				"set interfaces ge-0/0/0 unit 0 family inet address 10.0.0.1/24",
				"set interfaces ge-0/0/1 gigether-options redundant-parent reth0",
				"set interfaces reth0 unit 0 family inet address 10.0.1.1/24",
			},
			inRef: "ge-0/0/0.0",
			out:   "reth0.0",
		},
		{
			name: "reth_bare",
			setup: []string{
				"set interfaces ge-0/0/0 unit 0 family inet address 10.0.0.1/24",
				"set interfaces ge-0/0/1 gigether-options redundant-parent reth0",
				"set interfaces reth0 unit 0 family inet address 10.0.1.1/24",
			},
			inRef: "ge-0/0/0.0",
			out:   "reth0",
		},
		{
			name: "ipv6_only_interfaces",
			setup: []string{
				"set interfaces ge-0/0/0 unit 0 family inet6 address 2001:db8::1/64",
				"set interfaces ge-0/0/1 unit 0 family inet6 address 2001:db8:1::1/64",
			},
			inRef: "ge-0/0/0.0",
			out:   "ge-0/0/1.0",
		},
		{
			name: "bare_interface_level_tunnel",
			setup: []string{
				"set interfaces ge-0/0/0 unit 0 family inet address 10.0.0.1/24",
				"set interfaces gr-0/0/0 tunnel source 10.0.0.1",
				"set interfaces gr-0/0/0 tunnel destination 10.0.0.2",
			},
			inRef: "ge-0/0/0.0",
			out:   "gr-0/0/0",
		},
		{
			name: "unitless_tunnel_implicit_unit_0",
			setup: []string{
				"set interfaces ge-0/0/0 unit 0 family inet address 10.0.0.1/24",
				"set interfaces gr-0/0/0 tunnel source 10.0.0.1",
				"set interfaces gr-0/0/0 tunnel destination 10.0.0.2",
			},
			inRef: "ge-0/0/0.0",
			out:   "gr-0/0/0.0",
		},
		{
			name: "authored_unit_tunnel",
			setup: []string{
				"set interfaces ge-0/0/0 unit 0 family inet address 10.0.0.1/24",
				"set interfaces gr-0/0/0 unit 0 tunnel source 10.0.0.1",
				"set interfaces gr-0/0/0 unit 0 tunnel destination 10.0.0.2",
			},
			inRef: "ge-0/0/0.0",
			out:   "gr-0/0/0.0",
		},
		{
			name:  "zoned_bind_only_st0_unit",
			setup: ipsecBindSetup("st0.0", "set security zones security-zone vpn interfaces st0.0"),
			inRef: "ge-0/0/0.0",
			out:   "st0.0",
		},
		{
			name:  "zoned_bind_only_st0_bare",
			setup: ipsecBindSetup("st0", "set security zones security-zone vpn interfaces st0"),
			inRef: "ge-0/0/0.0",
			out:   "st0",
		},
	}
	for _, tc := range twins {
		t.Run("defined_twin_"+tc.name, func(t *testing.T) {
			cmds := append(append([]string{}, tc.setup...),
				"set forwarding-options port-mirroring instance pm1 input ingress interface "+tc.inRef,
				"set forwarding-options port-mirroring instance pm1 output interface "+tc.out,
			)
			tree := buildTree(t, cmds)
			if err := SchemaValidate(tree); err != nil {
				t.Fatalf("SchemaValidate(%s): %v", tc.name, err)
			}
			cfg, err := CompileConfig(tree)
			if err != nil {
				t.Fatalf("CompileConfig rejected valid %s (%s): %v", tc.name, tc.out, err)
			}
			inst := cfg.ForwardingOptions.PortMirroring.Instances["pm1"]
			if inst == nil || inst.Output != tc.out {
				t.Fatalf("%s: inst = %+v, want Output=%q", tc.name, inst, tc.out)
			}
		})
	}
}

func TestPortMirroringInputRateBounds19485(t *testing.T) {
	base := []string{
		"set interfaces ge-0/0/0 unit 0 family inet address 10.0.0.1/24",
		"set interfaces ge-0/0/1 unit 0 family inet address 10.0.1.1/24",
		"set forwarding-options port-mirroring instance pm1 input ingress interface ge-0/0/0.0",
		"set forwarding-options port-mirroring instance pm1 output interface ge-0/0/1.0",
	}

	t.Run("above_u32_rejected_schema_and_strict_warns_lenient", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			rate string
			num  int
		}{
			{"wrap_to_zero_u32_plus_1", strconv.FormatInt(int64(math.MaxUint32)+1, 10), math.MaxUint32 + 1},
			{"far_above_u32", strconv.FormatInt(1<<40, 10), 1 << 40},
			{"exact_max_int64", strconv.FormatInt(math.MaxInt64, 10), math.MaxInt64},
		} {
			t.Run(tc.name, func(t *testing.T) {
				cmds := append(append([]string{}, base...),
					"set forwarding-options port-mirroring instance pm1 input rate "+tc.rate,
				)
				tree := buildTree(t, cmds)
				if err := SchemaValidate(tree); err == nil {
					t.Fatalf("SchemaValidate accepted rate %s (> maxWireU32)", tc.rate)
				}
				_, err := CompileConfig(tree)
				if err == nil {
					t.Fatalf("CompileConfig accepted rate %s (> maxWireU32)", tc.rate)
				}
				if !strings.Contains(err.Error(), `"pm1"`) || !strings.Contains(err.Error(), "32-bit wire maximum") {
					t.Fatalf("err = %v, want 32-bit wire maximum rejection naming pm1", err)
				}

				lcfg, err := CompileConfigLenient(tree)
				if err != nil {
					t.Fatalf("CompileConfigLenient must boot (#1960): %v", err)
				}
				inst := lcfg.ForwardingOptions.PortMirroring.Instances["pm1"]
				if inst == nil || inst.InputRate != tc.num {
					t.Fatalf("lenient inst = %+v, want preserved InputRate=%d for fail-closed exclusion", inst, tc.num)
				}
				if got := PortMirroringInstanceExcludedReason(inst); got != "input rate above the 32-bit wire field" {
					t.Fatalf("PortMirroringInstanceExcludedReason = %q, want \"input rate above the 32-bit wire field\"", got)
				}
				foundWarn := false
				for _, w := range lcfg.Warnings {
					if strings.Contains(w, `"pm1"`) && strings.Contains(w, "32-bit wire maximum") {
						foundWarn = true
						break
					}
				}
				if !foundWarn {
					t.Fatalf("lenient warnings = %v, want 32-bit wire maximum warning naming pm1", lcfg.Warnings)
				}
			})
		}
	})

	t.Run("int64_overflow_negative_and_non_numeric_rejected", func(t *testing.T) {
		for _, tc := range []struct {
			name    string
			rate    string
			wantErr string
		}{
			{"negative_one", "-1", "must not be negative"},
			{"exact_max_int64_plus_1", "9223372036854775808", "invalid input rate"},
			{"int64_overflow", "99999999999999999999", "invalid input rate"},
			{"non_numeric", "fast", "invalid input rate"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				cmds := append(append([]string{}, base...),
					"set forwarding-options port-mirroring instance pm1 input rate "+tc.rate,
				)
				tree := buildTree(t, cmds)
				if err := SchemaValidate(tree); err == nil {
					t.Fatalf("SchemaValidate accepted invalid rate %q", tc.rate)
				}
				_, err := CompileConfig(tree)
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("CompileConfig(%s) err = %v, want %q", tc.name, err, tc.wantErr)
				}
				if _, lerr := CompileConfigLenient(tree); lerr == nil || !strings.Contains(lerr.Error(), tc.wantErr) {
					t.Fatalf("CompileConfigLenient(%s) err = %v, want hard reject %q", tc.name, lerr, tc.wantErr)
				}
			})
		}
	})

	t.Run("empty_input_rate_rejected_strict_warns_lenient", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			stmt string
		}{
			{"empty_leaf", "rate;"},
			{"empty_quoted", `rate "";`},
			{"empty_block", "rate { }"},
			{"empty_quoted_block", `rate { ""; }`},
		} {
			t.Run(tc.name, func(t *testing.T) {
				text := `interfaces {
    ge-0/0/0 { unit 0 { family inet { address 10.0.0.1/24; } } }
    ge-0/0/1 { unit 0 { family inet { address 10.0.1.1/24; } } }
}
forwarding-options {
    port-mirroring {
        instance pm1 {
            input {
                ` + tc.stmt + `
                ingress { interface ge-0/0/0.0; }
            }
            output { interface ge-0/0/1.0; }
        }
    }
}`
				_, err := CompileConfig(parseHierText(t, text))
				if err == nil || !strings.Contains(err.Error(), `"pm1"`) || !strings.Contains(err.Error(), "`input rate` requires an integer value") {
					t.Fatalf("%s err = %v, want empty input rate rejection naming pm1", tc.name, err)
				}
				lcfg, err := CompileConfigLenient(parseHierText(t, text))
				if err != nil {
					t.Fatalf("%s lenient must boot (#1960): %v", tc.name, err)
				}
				found := false
				for _, w := range lcfg.Warnings {
					if strings.Contains(w, "`input rate` requires an integer value") {
						found = true
						break
					}
				}
				if !found {
					t.Fatalf("%s lenient warnings = %v, want empty input rate warning", tc.name, lcfg.Warnings)
				}
			})
		}
	})

	t.Run("malformed_rate_scalar_arity_rejected", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			stmt string
		}{
			{"extra_tokens", "rate 10 20;"},
			{"bracket_list", "rate [ 10 20 ];"},
			{"multi_child_block", "rate { 10; 20; }"},
			{"mixed_token_and_block", "rate 10 { 20; }"},
			{"nested_sub_block", "rate { 10 { bogus; } }"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				text := `interfaces {
    ge-0/0/0 { unit 0 { family inet { address 10.0.0.1/24; } } }
    ge-0/0/1 { unit 0 { family inet { address 10.0.1.1/24; } } }
}
forwarding-options {
    port-mirroring {
        instance pm1 {
            input {
                ` + tc.stmt + `
                ingress { interface ge-0/0/0.0; }
            }
            output { interface ge-0/0/1.0; }
        }
    }
}`
				_, err := CompileConfig(parseHierText(t, text))
				if err == nil || !strings.Contains(err.Error(), "`input rate` expects a single integer value") {
					t.Fatalf("%s err = %v, want scalar arity rejection", tc.name, err)
				}
				lcfg, err := CompileConfigLenient(parseHierText(t, text))
				if err != nil {
					t.Fatalf("%s lenient must boot (#1960): %v", tc.name, err)
				}
				found := false
				for _, w := range lcfg.Warnings {
					if strings.Contains(w, "`input rate` expects a single integer value") {
						found = true
						break
					}
				}
				if !found {
					t.Fatalf("%s lenient warnings = %v, want scalar arity warning", tc.name, lcfg.Warnings)
				}
			})
		}
	})

	t.Run("repeated_rate_with_first_above_u32_rejected", func(t *testing.T) {
		text := `interfaces {
    ge-0/0/0 { unit 0 { family inet { address 10.0.0.1/24; } } }
    ge-0/0/1 { unit 0 { family inet { address 10.0.1.1/24; } } }
}
forwarding-options {
    port-mirroring {
        instance pm1 {
            input {
                rate 4294967296;
                rate 10;
                ingress { interface ge-0/0/0.0; }
            }
            output { interface ge-0/0/1.0; }
        }
    }
}`
		tree := parseHierText(t, text)
		if err := SchemaValidate(tree); err == nil {
			t.Fatal("SchemaValidate accepted oversized first rate in repeated rate block")
		}
		_, err := CompileConfig(tree)
		if err == nil || !strings.Contains(err.Error(), `"pm1"`) || !strings.Contains(err.Error(), "32-bit wire maximum") {
			t.Fatalf("CompileConfig err = %v, want 32-bit wire maximum rejection naming pm1", err)
		}
	})

	// Pins FindChildren("rate") (not FindChild) — if reverted to FindChild,
	// `rate 10` masks `rate 4294967296` and this subtest goes RED.
	t.Run("repeated_rate_with_second_above_u32_rejected", func(t *testing.T) {
		text := `interfaces {
    ge-0/0/0 { unit 0 { family inet { address 10.0.0.1/24; } } }
    ge-0/0/1 { unit 0 { family inet { address 10.0.1.1/24; } } }
}
forwarding-options {
    port-mirroring {
        instance pm1 {
            input {
                rate 10;
                rate 4294967296;
                ingress { interface ge-0/0/0.0; }
            }
            output { interface ge-0/0/1.0; }
        }
    }
}`
		tree := parseHierText(t, text)
		if err := SchemaValidate(tree); err == nil {
			t.Fatal("SchemaValidate accepted oversized second rate in repeated rate block")
		}
		_, err := CompileConfig(tree)
		if err == nil || !strings.Contains(err.Error(), `"pm1"`) || !strings.Contains(err.Error(), "32-bit wire maximum") {
			t.Fatalf("CompileConfig err = %v, want 32-bit wire maximum rejection naming pm1", err)
		}
		lcfg, err := CompileConfigLenient(tree)
		if err != nil {
			t.Fatalf("CompileConfigLenient must boot (#1960): %v", err)
		}
		inst := lcfg.ForwardingOptions.PortMirroring.Instances["pm1"]
		if inst == nil || inst.InputRate != math.MaxUint32+1 {
			t.Fatalf("lenient inst = %+v, want preserved InputRate=%d", inst, math.MaxUint32+1)
		}
		if got := PortMirroringInstanceExcludedReason(inst); got != "input rate above the 32-bit wire field" {
			t.Fatalf("PortMirroringInstanceExcludedReason = %q, want \"input rate above the 32-bit wire field\"", got)
		}
		found := false
		for _, w := range lcfg.Warnings {
			if strings.Contains(w, `"pm1"`) && strings.Contains(w, "32-bit wire maximum") {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("lenient warnings = %v, want 32-bit wire maximum warning naming pm1", lcfg.Warnings)
		}
	})

	t.Run("valid_boundaries_accepted", func(t *testing.T) {
		for _, rate := range []int{0, 1, 1000, math.MaxUint32} {
			rateStr := strconv.Itoa(rate)
			t.Run("rate_"+rateStr, func(t *testing.T) {
				cmds := append(append([]string{}, base...),
					"set forwarding-options port-mirroring instance pm1 input rate "+rateStr,
				)
				tree := buildTree(t, cmds)
				if err := SchemaValidate(tree); err != nil {
					t.Fatalf("SchemaValidate rejected valid rate %d: %v", rate, err)
				}
				cfg, err := CompileConfig(tree)
				if err != nil {
					t.Fatalf("CompileConfig rejected valid rate %d: %v", rate, err)
				}
				inst := cfg.ForwardingOptions.PortMirroring.Instances["pm1"]
				if inst == nil || inst.InputRate != rate {
					t.Fatalf("inst = %+v, want InputRate=%d", inst, rate)
				}
				if reason := PortMirroringInstanceExcludedReason(inst); reason != "" {
					t.Fatalf("valid rate %d excluded at runtime: %q", rate, reason)
				}
			})
		}
	})
}
