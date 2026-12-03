package config

import (
	"reflect"
	"testing"
)

// #19190: the tolerant load path (boot, HA sync) honors a packed `disable`
// after a flag or a valued statement, in both packed shapes: the hierarchical
// one-line body and the flat-set line.
func TestALGPackedDisableAfterFlagOrValueIsHonoredWhenLoaded19190(t *testing.T) {
	cases := []struct{ proto, stmt string }{
		{"ftp", "allow-mismatch-ip-address"},
		{"dns", "maximum-message-length 1024"},
		{"sip", "bulk-call-mode"},
		{"sip", "hide-via-headers"},
	}
	for _, tc := range cases {
		t.Run(tc.proto+"/"+tc.stmt, func(t *testing.T) {
			for name, tree := range map[string]*ConfigTree{
				"flat-set": parseSetCommands(t, "set security alg "+tc.proto+" "+tc.stmt+" disable"),
				"hier":     parseHierText(t, "security { alg "+tc.proto+" "+tc.stmt+" disable; }"),
				"braced":   parseHierText(t, "security { alg { "+tc.proto+" { "+tc.stmt+"; disable; } } }"),
			} {
				if cfg := compileTreeLenientKit(t, tree); !cfg.Security.ALG.ALGDisabled(tc.proto) {
					t.Fatalf("%s: packed `%s disable` loaded with ALG %s ENABLED", name, tc.stmt, tc.proto)
				}
			}
		})
	}
}

// Control: a `disable` inside a container's braced body stays the body's.
func TestALGInertBodyDisableDoesNotLeak19190(t *testing.T) {
	cfg := compileTreeLenientKit(t, parseHierText(t, "security { alg { ftp { traceoptions { disable; } } } }"))
	if cfg.Security.ALG.ALGDisabled("ftp") {
		t.Fatal("a disable inside the opaque traceoptions body disabled the ftp ALG")
	}
}

// #19190: apply-groups, apply-groups-except, and apply-macro own the rest of
// their line and children, so `apply-* disable` never disables the ALG and
// `apply-* <inert>` never emits a fake inert advisory in lenient loads either.
func TestALGApplyStatementsOwnDisableAndAdvisories19190(t *testing.T) {
	for _, kw := range []string{"apply-macro", "apply-groups-except", "apply-groups"} {
		bracedPrefix := ""
		setCmds := []string{"set security alg ftp " + kw + " disable"}
		if kw == "apply-groups" {
			bracedPrefix = "groups { disable { system { host-name h; } } }\n"
			setCmds = []string{
				"set groups disable system host-name h",
				"set security alg ftp apply-groups disable",
			}
		}
		for name, tree := range map[string]*ConfigTree{
			"packed":   parseHierText(t, "security { alg ftp "+kw+" disable; }"),
			"braced":   parseHierText(t, bracedPrefix+"security { alg { ftp { "+kw+" disable; } } }"),
			"flat-set": parseSetCommands(t, setCmds...),
		} {
			t.Run(kw+"/"+name, func(t *testing.T) {
				cfg := compileTreeLenientKit(t, tree)
				if cfg.Security.ALG.FTPDisable {
					t.Fatalf("%s %s: apply statement argument disabled ftp ALG", kw, name)
				}
				if len(cfg.Security.ALG.InertSubstatements) != 0 {
					t.Fatalf("%s %s: unexpected inert advisories %v", kw, name, cfg.Security.ALG.InertSubstatements)
				}
			})
		}
		t.Run(kw+"/no-fake-advisory", func(t *testing.T) {
			cfg := compileTreeLenientKit(t, parseHierText(t, "security { alg ftp "+kw+" ftps-extension; }"))
			if len(cfg.Security.ALG.InertSubstatements) != 0 {
				t.Fatalf("%s: apply argument emitted fake inert advisories %v", kw, cfg.Security.ALG.InertSubstatements)
			}
		})
	}
}

// #19190: sibling branches under a shared flat-set head (e.g. traceoptions +
// disable) do not bleed ownership across siblings in lenient loads either.
func TestALGSiblingBranchesIsolatedWhenLoaded19190(t *testing.T) {
	for name, cmds := range map[string][]string{
		"traceoptions-then-disable": {
			"set security alg ftp allow-mismatch-ip-address traceoptions flag all",
			"set security alg ftp allow-mismatch-ip-address disable",
		},
		"disable-then-traceoptions": {
			"set security alg ftp allow-mismatch-ip-address disable",
			"set security alg ftp allow-mismatch-ip-address traceoptions flag all",
		},
	} {
		t.Run(name, func(t *testing.T) {
			cfg := compileTreeLenientKit(t, parseSetCommands(t, cmds...))
			if !cfg.Security.ALG.FTPDisable {
				t.Fatalf("%s: sibling traceoptions hid disable", name)
			}
			want := []string{"ftp allow-mismatch-ip-address", "ftp traceoptions"}
			if !reflect.DeepEqual(cfg.Security.ALG.InertSubstatements, want) {
				t.Fatalf("%s: inert advisories = %v, want %v", name, cfg.Security.ALG.InertSubstatements, want)
			}
		})
	}
}
