package daemon

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/frr"
)

// TestApplyFRRFullPreWriteRenderRefusalNotDegradedRetry_20113 verifies that
// when a tolerant-loaded colliding config hits a deterministic pre-write
// render belt in pkg/frr (such as [A B] vs [A-B] import alias collision),
// applyFRRFull:
//   - wraps frr.ErrFRRRenderRefused (and NOT frr.ErrFRRReloadDegraded);
//   - does NOT claim "degraded retry armed";
//   - leaves d.frr.ReloadDegraded() false and the on-disk frr.conf untouched.
func TestApplyFRRFullPreWriteRenderRefusalNotDegradedRetry_20113(t *testing.T) {
	const initialConf = "log syslog informational\n"
	conf := filepath.Join(t.TempDir(), "frr.conf")
	if err := os.WriteFile(conf, []byte(initialConf), 0644); err != nil {
		t.Fatal(err)
	}

	src := `policy-options {
    policy-statement A {
        term t1 { from { protocol static; } then accept; }
    }
    policy-statement B {
        term t1 { then accept; }
    }
    policy-statement A-B {
        term t1 { from { protocol ospf; } then accept; }
    }
}
protocols {
    bgp {
        local-as 65001;
        group g1 {
            neighbor 10.0.0.2 { peer-as 65002; import [ A B ]; }
            neighbor 10.0.0.3 { peer-as 65003; import [ A-B ]; }
        }
    }
}`
	tree, errs := config.NewParser(src).Parse()
	if len(errs) != 0 {
		t.Fatalf("parse: %v", errs)
	}
	// Strict commit rejects this upfront (#20113).
	if _, err := config.CompileConfig(tree); err == nil {
		t.Fatal("strict CompileConfig accepted colliding import alias chains")
	}
	// Lenient load boots and reaches the render belt backstop.
	lcfg, err := config.CompileConfigLenient(tree)
	if err != nil {
		t.Fatalf("CompileConfigLenient: %v", err)
	}

	rec := &frr.RecordingExecutor{}
	d := &Daemon{frr: frr.NewForTest(conf, rec)}
	err = d.applyFRRFull(lcfg, nil)
	if err == nil {
		t.Fatal("applyFRRFull must refuse colliding BGP import aliases before write")
	}
	if !errors.Is(err, frr.ErrFRRRenderRefused) {
		t.Fatalf("applyFRRFull err = %v, want wrapping frr.ErrFRRRenderRefused", err)
	}
	if errors.Is(err, frr.ErrFRRReloadDegraded) {
		t.Fatalf("pre-write render refusal must not wrap ErrFRRReloadDegraded: %v", err)
	}
	if strings.Contains(err.Error(), "degraded retry armed") {
		t.Fatalf("pre-write render refusal falsely claimed degraded retry armed: %v", err)
	}
	if !strings.Contains(err.Error(), "refused before write") || !strings.Contains(err.Error(), "no retry armed") {
		t.Fatalf("pre-write render refusal missing accurate diagnosis: %v", err)
	}
	if d.frr.ReloadDegraded() {
		t.Fatal("pre-write render refusal must leave ReloadDegraded() false")
	}
	onDisk, rerr := os.ReadFile(conf)
	if rerr != nil {
		t.Fatal(rerr)
	}
	if string(onDisk) != initialConf {
		t.Fatalf("frr.conf was mutated despite pre-write render refusal:\n%s", string(onDisk))
	}
}

// TestApplyFRRFullCarvedImportComposedParityAndDuplicateBGPNeighbors_20113
// verifies that:
//   - carved-only import chain collision (`export [ A-B C ]` vs `import [ A B-C ]`)
//     is refused by BOTH strict CompileConfig AND lenient applyFRRFull;
//   - cross-group duplicate BGP neighbors (checkBGPDuplicates) also wrap
//     frr.ErrFRRRenderRefused (no degraded retry armed, frr.conf untouched).
func TestApplyFRRFullCarvedImportComposedParityAndDuplicateBGPNeighbors_20113(t *testing.T) {
	cases := []struct {
		name string
		src  string
	}{
		{
			name: "carved_only_import_composed_collision",
			src: `policy-options {
    policy-statement A { term t1 { then accept; } }
    policy-statement B-C { term t1 { then accept; } }
    policy-statement A-B { term t1 { from { protocol static; } then accept; } }
    policy-statement C { term t1 { then accept; } }
}
protocols {
    bgp {
        local-as 65001;
        group g1 {
            neighbor 10.0.0.2 { peer-as 65002; export [ A-B C ]; }
            neighbor 10.0.0.3 { peer-as 65003; import [ A B-C ]; }
        }
    }
}`,
		},
		{
			name: "cross_group_duplicate_bgp_neighbor",
			src: `protocols {
    bgp {
        local-as 65001;
        group g1 {
            neighbor 10.0.0.2 { peer-as 65002; }
        }
        group g2 {
            neighbor 10.0.0.2 { peer-as 65003; }
        }
    }
}`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			const initialConf = "log syslog informational\n"
			conf := filepath.Join(t.TempDir(), "frr.conf")
			if err := os.WriteFile(conf, []byte(initialConf), 0644); err != nil {
				t.Fatal(err)
			}

			tree, errs := config.NewParser(tc.src).Parse()
			if len(errs) != 0 {
				t.Fatalf("parse: %v", errs)
			}
			if _, err := config.CompileConfig(tree); err == nil {
				t.Fatalf("%s: strict CompileConfig unexpectedly accepted config", tc.name)
			}
			lcfg, err := config.CompileConfigLenient(tree)
			if err != nil {
				t.Fatalf("%s: CompileConfigLenient: %v", tc.name, err)
			}

			rec := &frr.RecordingExecutor{}
			d := &Daemon{frr: frr.NewForTest(conf, rec)}
			err = d.applyFRRFull(lcfg, nil)
			if err == nil {
				t.Fatalf("%s: applyFRRFull must refuse before write", tc.name)
			}
			if !errors.Is(err, frr.ErrFRRRenderRefused) {
				t.Fatalf("%s: err = %v, want wrapping frr.ErrFRRRenderRefused", tc.name, err)
			}
			if errors.Is(err, frr.ErrFRRReloadDegraded) {
				t.Fatalf("%s: must not wrap ErrFRRReloadDegraded: %v", tc.name, err)
			}
			if strings.Contains(err.Error(), "degraded retry armed") {
				t.Fatalf("%s: falsely claimed degraded retry armed: %v", tc.name, err)
			}
			if d.frr.ReloadDegraded() {
				t.Fatalf("%s: must leave ReloadDegraded() false", tc.name)
			}
			onDisk, rerr := os.ReadFile(conf)
			if rerr != nil {
				t.Fatal(rerr)
			}
			if string(onDisk) != initialConf {
				t.Fatalf("%s: frr.conf was mutated despite refusal:\n%s", tc.name, string(onDisk))
			}
		})
	}
}
