package configstore

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/config"
)

// #19485: end-to-end configstore.CheckText (strict commit) and Store.Load
// (tolerant boot) tests for port-mirroring missing output interface, undefined
// output interface, and input rate above math.MaxUint32.
func TestCheckTextAndLoadPortMirroringOutputRate19485(t *testing.T) {
	t.Run("missing_output_rejected_at_CheckText", func(t *testing.T) {
		_, err := CheckText(`
interfaces {
    ge-0/0/0 { unit 0 { family inet { address 10.0.0.1/24; } } }
}
forwarding-options {
    port-mirroring {
        instance pm1 {
            input { ingress { interface ge-0/0/0.0; } }
        }
    }
}
`, -1)
		if err == nil || !strings.Contains(err.Error(), "no output interface configured") {
			t.Fatalf("err = %v, want missing-output rejection", err)
		}
	})

	t.Run("undefined_output_rejected_at_CheckText", func(t *testing.T) {
		_, err := CheckText(`
interfaces {
    ge-0/0/0 { unit 0 { family inet { address 10.0.0.1/24; } } }
}
forwarding-options {
    port-mirroring {
        instance pm1 {
            input { ingress { interface ge-0/0/0.0; } }
            output { interface ge-9/9/9.0; }
        }
    }
}
`, -1)
		if err == nil || !strings.Contains(err.Error(), "ge-9/9/9.0") || !strings.Contains(err.Error(), "is not defined") {
			t.Fatalf("err = %v, want undefined output interface rejection", err)
		}
	})

	t.Run("rate_above_u32_rejected_at_CheckText", func(t *testing.T) {
		_, err := CheckText(`
interfaces {
    ge-0/0/0 { unit 0 { family inet { address 10.0.0.1/24; } } }
    ge-0/0/1 { unit 0 { family inet { address 10.0.1.1/24; } } }
}
forwarding-options {
    port-mirroring {
        instance pm1 {
            input {
                rate 4294967296;
                ingress { interface ge-0/0/0.0; }
            }
            output { interface ge-0/0/1.0; }
        }
    }
}
`, -1)
		if err == nil || (!strings.Contains(err.Error(), "4294967295") && !strings.Contains(err.Error(), "4294967296")) {
			t.Fatalf("err = %v, want rejection naming 4294967295/4294967296 ceiling for rate > maxWireU32", err)
		}
	})

	t.Run("valid_max_u32_and_defined_output_accepted_at_CheckText", func(t *testing.T) {
		cfg, err := CheckText(`
interfaces {
    ge-0/0/0 { unit 0 { family inet { address 10.0.0.1/24; } } }
    ge-0/0/1 { unit 0 { family inet { address 10.0.1.1/24; } } }
}
forwarding-options {
    port-mirroring {
        instance pm1 {
            input {
                rate 4294967295;
                ingress { interface ge-0/0/0.0; }
            }
            output { interface ge-0/0/1.0; }
        }
    }
}
`, -1)
		if err != nil {
			t.Fatalf("CheckText rejected valid port-mirroring config: %v", err)
		}
		inst := cfg.ForwardingOptions.PortMirroring.Instances["pm1"]
		if inst == nil || inst.Output != "ge-0/0/1.0" || inst.InputRate != 4294967295 {
			t.Fatalf("inst = %+v, want Output=ge-0/0/1.0 InputRate=4294967295", inst)
		}
	})

	t.Run("lenient_store_load_boots_persisted_legacy_configs", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "xpf.conf")
		const legacy = `
interfaces {
    ge-0/0/0 { unit 0 { family inet { address 10.0.0.1/24; } } }
    ge-0/0/1 { unit 0 { family inet { address 10.0.1.1/24; } } }
    ge-0/0/2 { unit 0 { family inet { address 10.0.2.1/24; } } }
    ge-0/0/3 { unit 0 { family inet { address 10.0.3.1/24; } } }
}
forwarding-options {
    port-mirroring {
        instance no_out {
            input { ingress { interface ge-0/0/0.0; } }
        }
        instance undef_out {
            input { ingress { interface ge-0/0/1.0; } }
            output { interface ge-9/9/9.0; }
        }
        instance big_rate {
            input {
                rate 4294967296;
                ingress { interface ge-0/0/2.0; }
            }
            output { interface ge-0/0/3.0; }
        }
    }
}
`
		store := newTestStoreAt(t, path)
		syncCfg, err := store.SyncApply(legacy, nil)
		if err != nil {
			t.Fatalf("lenient SyncApply must boot legacy config (#1960): %v", err)
		}
		assertLegacyWarnings := func(label string, warnings []string) {
			t.Helper()
			if len(warnings) == 0 {
				t.Fatalf("%s emitted no warnings for legacy missing-output/undefined-output/oversized-rate config", label)
			}
			var sawNoOut, sawUndefOut, sawBigRate bool
			for _, w := range warnings {
				if strings.Contains(w, `"no_out"`) && strings.Contains(w, "no output interface") {
					sawNoOut = true
				}
				if strings.Contains(w, `"undef_out"`) && strings.Contains(w, "ge-9/9/9.0") {
					sawUndefOut = true
				}
				if strings.Contains(w, `"big_rate"`) && strings.Contains(w, "32-bit wire maximum") {
					sawBigRate = true
				}
			}
			if !sawNoOut || !sawUndefOut || !sawBigRate {
				t.Fatalf("%s warnings missing expected entries (noOut=%v undefOut=%v bigRate=%v): %v",
					label, sawNoOut, sawUndefOut, sawBigRate, warnings)
			}
		}
		assertLegacyWarnings("SyncApply", syncCfg.Warnings)

		reloaded := newTestStoreAt(t, path)
		if err := reloaded.Load(); err != nil {
			t.Fatalf("lenient Store.Load must boot persisted legacy config (#1960): %v", err)
		}
		cfg := reloaded.ActiveConfig()
		if cfg == nil || cfg.ForwardingOptions.PortMirroring == nil {
			t.Fatal("ActiveConfig missing PortMirroring")
		}
		assertLegacyWarnings("Store.Load", cfg.Warnings)
		pm := cfg.ForwardingOptions.PortMirroring.Instances
		if got := config.PortMirroringInstanceExcludedReason(pm["no_out"]); got != "no output interface configured" {
			t.Fatalf("no_out exclusion = %q, want \"no output interface configured\"", got)
		}
		if pm["undef_out"] == nil || pm["undef_out"].Output != "ge-9/9/9.0" {
			t.Fatalf("undef_out = %+v, want preserved Output=ge-9/9/9.0", pm["undef_out"])
		}
		if got := config.PortMirroringInstanceExcludedReason(pm["big_rate"]); got != "input rate above the 32-bit wire field" {
			t.Fatalf("big_rate exclusion = %q, want \"input rate above the 32-bit wire field\"", got)
		}
	})
}
