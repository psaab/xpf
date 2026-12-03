package configstore

import (
	"reflect"
	"strings"
	"testing"
)

// algPackedDisableCases19190: per modeled ALG, a packed `<inert flag or valued
// statement> disable` line. #19190: it used to commit clean and leave the ALG
// ENABLED, because the inert statement "owned" the operator's disable. A flag
// has no body and a valued statement owns only its value, so the disable is
// the class's. tftp and pptp declare only traceoptions (a container) and are
// covered by the control below.
var algPackedDisableCases19190 = []struct{ proto, stmt string }{
	{"ftp", "allow-mismatch-ip-address"},
	{"ftp", "line-break-extension"},
	{"dns", "oversize-message-drop"},
	{"dns", "maximum-message-length 1024"},
	{"sip", "bulk-call-mode"},
	{"sip", "hide-via-headers"},
	{"sip", "c-timeout 5"},
	// A valued statement with its value omitted: `disable` is never a value.
	{"dns", "doctoring"},
}

func TestALGPackedDisableAfterFlagOrValueCommitsDisabled19190(t *testing.T) {
	for _, c := range algPackedDisableCases19190 {
		t.Run(c.proto+" "+c.stmt, func(t *testing.T) {
			spellings := []string{
				"set security alg " + c.proto + " " + c.stmt + " disable",                                   // packed flat-set
				"security { alg " + c.proto + " " + c.stmt + " disable; }",                                  // packed hierarchical
				"set security alg " + c.proto + " " + c.stmt + "\nset security alg " + c.proto + " disable", // split flat-set
				"security { alg { " + c.proto + " { " + c.stmt + "; disable; } } }",                         // braced split
			}
			var want interface{}
			for i, text := range spellings {
				cfg, err := CheckText(text, -1)
				if err != nil {
					t.Fatalf("%q refused: %v", text, err)
				}
				if !cfg.Security.ALG.ALGDisabled(c.proto) {
					t.Fatalf("%q committed with ALG %s ENABLED; the operator's disable was dropped", text, c.proto)
				}
				// The whole compiled ALGConfig, not just the flag: every
				// spelling must compile identically to the braced split.
				if i == 0 {
					want = cfg.Security.ALG
				} else if !reflect.DeepEqual(cfg.Security.ALG, want) {
					t.Fatalf("%q compiled ALGConfig %+v, want %+v (the packed flat-set spelling)", text, cfg.Security.ALG, want)
				}
			}
		})
	}
}

// tftp and pptp declare only traceoptions, a CONTAINER. A flat-set
// `traceoptions disable` has exactly the tree shape of the braced
// `traceoptions { disable; }`, which #16814 pins as an accepted body. So every
// packed or braced spelling keeps the body reading and the ALG ENABLED, while
// the split `disable` disables it. This is the named residual of #19190: a
// change here is a #16814 contract change.
func TestALGContainerOnlyClassesKeepTheBodyReading19190(t *testing.T) {
	for _, proto := range []string{"tftp", "pptp"} {
		for _, text := range []string{
			"set security alg " + proto + " traceoptions disable",
			"security { alg " + proto + " traceoptions disable; }",
			"security { alg { " + proto + " { traceoptions { disable; } } } }",
		} {
			cfg, err := CheckText(text, -1)
			if err != nil {
				t.Fatalf("%q refused: %v", text, err)
			}
			if cfg.Security.ALG.ALGDisabled(proto) {
				t.Fatalf("%q disabled ALG %s; a container's body must not reach the class", text, proto)
			}
		}
		cfg, err := CheckText("set security alg "+proto+" traceoptions\nset security alg "+proto+" disable", -1)
		if err != nil || !cfg.Security.ALG.ALGDisabled(proto) {
			t.Fatalf("split `%s disable` (err=%v) did not disable the ALG", proto, err)
		}
	}
}

// Control (#16814's contract, unchanged): a container such as traceoptions
// owns the rest of its line, so `traceoptions flag disable` and
// `traceoptions disable` are its body and do NOT disable the ALG.
func TestALGContainerStillOwnsItsLine19190(t *testing.T) {
	for _, text := range []string{
		"set security alg tftp traceoptions flag disable",
		"set security alg pptp traceoptions disable",
		"set security alg ftp allow-mismatch-ip-address traceoptions flag disable",
	} {
		cfg, err := CheckText(text, -1)
		if err != nil {
			t.Fatalf("%q refused: %v", text, err)
		}
		if cfg.Security.ALG.TFTPDisable || cfg.Security.ALG.PPTPDisable || cfg.Security.ALG.FTPDisable {
			t.Fatalf("%q disabled an ALG; a container's body must not reach the class: %+v", text, cfg.Security.ALG)
		}
	}
}

// A bodiless flag owns nothing, so a token after it that is not class-level
// is an unknown keyword. It used to be swallowed as the flag's "body".
func TestALGTokenAfterABodilessFlagIsChecked19190(t *testing.T) {
	for _, text := range []string{
		"set security alg ftp allow-mismatch-ip-address xpfbogus",
		"set security alg sip bulk-call-mode xpfbogus",
		"security { alg sip bulk-call-mode xpfbogus; }",
	} {
		t.Run(text, func(t *testing.T) {
			_, err := CheckText(text, -1)
			if err == nil || !strings.Contains(err.Error(), `unknown configuration keyword "xpfbogus"`) {
				t.Fatalf("%q: a token after a bodiless flag committed unchecked (err=%v)", text, err)
			}
		})
	}
}

// After a flag the line is class-level again, so a later inert statement on
// the same packed line is recorded (its advisory) exactly as in the split
// spelling: the whole compiled ALGConfig must match.
func TestALGPackedLineAfterAFlagCompilesLikeSplit19190(t *testing.T) {
	packed, err := CheckText("set security alg ftp allow-mismatch-ip-address disable ftps-extension", -1)
	if err != nil {
		t.Fatalf("packed refused: %v", err)
	}
	split, err := CheckText("set security alg ftp allow-mismatch-ip-address\nset security alg ftp disable\nset security alg ftp ftps-extension", -1)
	if err != nil {
		t.Fatalf("split refused: %v", err)
	}
	if !reflect.DeepEqual(packed.Security.ALG, split.Security.ALG) {
		t.Fatalf("packed ALGConfig %+v, split %+v", packed.Security.ALG, split.Security.ALG)
	}
}

// Repeated `set` of a valued inert statement and multi-line packed valued
// prefixes nest each value as a sibling child under the statement node; each
// child branch must consume the statement's arity independently.
func TestALGRepeatedValuedSetBranchesCommitClean19190(t *testing.T) {
	t.Run("repeated valued set", func(t *testing.T) {
		cfg, err := CheckText(
			"set security alg dns maximum-message-length 1024\nset security alg dns maximum-message-length 2048",
			-1,
		)
		if err != nil {
			t.Fatalf("repeated valued set refused: %v", err)
		}
		if cfg.Security.ALG.DNSDisable {
			t.Fatalf("repeated valued set unexpectedly disabled dns ALG: %+v", cfg.Security.ALG)
		}
		if !reflect.DeepEqual(cfg.Security.ALG.InertSubstatements, []string{"dns maximum-message-length"}) {
			t.Fatalf("inert advisories = %v, want [dns maximum-message-length]", cfg.Security.ALG.InertSubstatements)
		}
	})

	t.Run("multi-line packed valued prefix", func(t *testing.T) {
		cfg, err := CheckText(
			"set security alg dns maximum-message-length 1024 disable\nset security alg dns maximum-message-length 1024 oversize-message-drop",
			-1,
		)
		if err != nil {
			t.Fatalf("multi-line packed valued prefix refused: %v", err)
		}
		if !cfg.Security.ALG.DNSDisable {
			t.Fatalf("multi-line packed valued prefix dropped disable: %+v", cfg.Security.ALG)
		}
		want := []string{"dns maximum-message-length", "dns oversize-message-drop"}
		if !reflect.DeepEqual(cfg.Security.ALG.InertSubstatements, want) {
			t.Fatalf("inert advisories = %v, want %v", cfg.Security.ALG.InertSubstatements, want)
		}
	})
}

// Multi-child sibling branches sharing a flat-set head must never bleed
// container ownership across siblings: a `traceoptions` sibling must not hide
// a sibling `disable`, excuse a sibling typo, or drop a sibling advisory.
func TestALGSiblingBranchesUnderSharedHead19190(t *testing.T) {
	t.Run("traceoptions and disable both orders", func(t *testing.T) {
		for name, text := range map[string]string{
			"traceoptions-first": "set security alg ftp allow-mismatch-ip-address traceoptions flag all\nset security alg ftp allow-mismatch-ip-address disable",
			"disable-first":      "set security alg ftp allow-mismatch-ip-address disable\nset security alg ftp allow-mismatch-ip-address traceoptions flag all",
		} {
			t.Run(name, func(t *testing.T) {
				cfg, err := CheckText(text, -1)
				if err != nil {
					t.Fatalf("%s refused: %v", name, err)
				}
				if !cfg.Security.ALG.FTPDisable {
					t.Fatalf("%s committed with FTPDisable=false: %+v", name, cfg.Security.ALG)
				}
			})
		}
	})

	t.Run("traceoptions and typo rejected both orders", func(t *testing.T) {
		for name, text := range map[string]string{
			"traceoptions-first": "set security alg ftp allow-mismatch-ip-address traceoptions flag all\nset security alg ftp allow-mismatch-ip-address xpfbogus",
			"typo-first":         "set security alg ftp allow-mismatch-ip-address xpfbogus\nset security alg ftp allow-mismatch-ip-address traceoptions flag all",
		} {
			t.Run(name, func(t *testing.T) {
				_, err := CheckText(text, -1)
				if err == nil || !strings.Contains(err.Error(), `unknown configuration keyword "xpfbogus"`) {
					t.Fatalf("%s: expected xpfbogus rejection, got err=%v", name, err)
				}
			})
		}
	})

	t.Run("traceoptions and ftps-extension keep both advisories", func(t *testing.T) {
		cfg, err := CheckText(
			"set security alg ftp allow-mismatch-ip-address traceoptions flag all\nset security alg ftp allow-mismatch-ip-address ftps-extension",
			-1,
		)
		if err != nil {
			t.Fatalf("refused: %v", err)
		}
		if cfg.Security.ALG.FTPDisable {
			t.Fatalf("unexpected FTPDisable=true: %+v", cfg.Security.ALG)
		}
		want := []string{"ftp allow-mismatch-ip-address", "ftp traceoptions", "ftp ftps-extension"}
		if !reflect.DeepEqual(cfg.Security.ALG.InertSubstatements, want) {
			t.Fatalf("inert advisories = %v, want %v", cfg.Security.ALG.InertSubstatements, want)
		}
	})
}

// `apply-macro`, `apply-groups-except`, and `apply-groups` own their line and
// children: `apply-* disable` commits clean with the ALG still ENABLED and no
// fake inert advisories.
func TestALGApplyStatementsNeverDisableOrEmitAdvisories19190(t *testing.T) {
	for _, kw := range []string{"apply-macro", "apply-groups-except", "apply-groups"} {
		bracedPrefix := ""
		setPrefix := ""
		if kw == "apply-groups" {
			// Strict commit checks that `apply-groups <name>` references a
			// defined group; defining an unrelated group named `disable`
			// verifies the group name never leaks into FTPDisable.
			bracedPrefix = "groups { disable { system { host-name h; } } }\n"
			setPrefix = "set groups disable system host-name h\n"
		}
		for name, text := range map[string]string{
			"packed":   "security { alg ftp " + kw + " disable; }",
			"braced":   bracedPrefix + "security { alg { ftp { " + kw + " disable; } } }",
			"flat-set": setPrefix + "set security alg ftp " + kw + " disable",
		} {
			t.Run(kw+"/"+name, func(t *testing.T) {
				cfg, err := CheckText(text, -1)
				if err != nil {
					t.Fatalf("%q refused: %v", text, err)
				}
				if cfg.Security.ALG.FTPDisable {
					t.Fatalf("%q disabled ftp ALG; apply statement argument leaked", text)
				}
				if len(cfg.Security.ALG.InertSubstatements) != 0 {
					t.Fatalf("%q emitted fake inert advisories: %v", text, cfg.Security.ALG.InertSubstatements)
				}
			})
		}
		t.Run(kw+"/no-fake-advisory", func(t *testing.T) {
			cfg, err := CheckText("security { alg ftp "+kw+" ftps-extension; }", -1)
			if err != nil {
				t.Fatalf("refused: %v", err)
			}
			if len(cfg.Security.ALG.InertSubstatements) != 0 {
				t.Fatalf("fake inert advisories: %v", cfg.Security.ALG.InertSubstatements)
			}
		})
	}
}

// Dual-shape advisory and disable parity across container tails, valued
// statement values that collide with inert keywords, and mixed packed-flag +
// braced children.
func TestALGDualShapeAdvisoryAndDisableParity19190(t *testing.T) {
	t.Run("container tail stops recording", func(t *testing.T) {
		cfg, err := CheckText("security { alg ftp traceoptions flag ftps-extension; }", -1)
		if err != nil {
			t.Fatalf("refused: %v", err)
		}
		if cfg.Security.ALG.FTPDisable {
			t.Fatalf("unexpected FTPDisable=true")
		}
		if !reflect.DeepEqual(cfg.Security.ALG.InertSubstatements, []string{"ftp traceoptions"}) {
			t.Fatalf("inert advisories = %v, want [ftp traceoptions]", cfg.Security.ALG.InertSubstatements)
		}
	})

	t.Run("valued argument not recorded as inert statement", func(t *testing.T) {
		for _, text := range []string{
			"security { alg dns doctoring traceoptions; }",
			"set security alg dns doctoring traceoptions",
		} {
			cfg, err := CheckText(text, -1)
			if err != nil {
				t.Fatalf("%q refused: %v", text, err)
			}
			if !reflect.DeepEqual(cfg.Security.ALG.InertSubstatements, []string{"dns doctoring"}) {
				t.Fatalf("%q: inert advisories = %v, want [dns doctoring]", text, cfg.Security.ALG.InertSubstatements)
			}
		}
	})

	t.Run("mixed packed flag with braced children", func(t *testing.T) {
		cfg, err := CheckText("security { alg ftp allow-mismatch-ip-address { disable; ftps-extension; } }", -1)
		if err != nil {
			t.Fatalf("refused: %v", err)
		}
		if !cfg.Security.ALG.FTPDisable {
			t.Fatalf("expected FTPDisable=true, got %+v", cfg.Security.ALG)
		}
		want := []string{"ftp allow-mismatch-ip-address", "ftp ftps-extension"}
		if !reflect.DeepEqual(cfg.Security.ALG.InertSubstatements, want) {
			t.Fatalf("inert advisories = %v, want %v", cfg.Security.ALG.InertSubstatements, want)
		}
	})

	t.Run("mixed packed and braced valued forms", func(t *testing.T) {
		for _, pair := range [][2]string{
			{
				"security { alg dns maximum-message-length { 1024; } }",
				"security { alg { dns { maximum-message-length { 1024; } } } }",
			},
			{
				"security { alg { dns doctoring { none; } } }",
				"security { alg { dns { doctoring { none; } } } }",
			},
		} {
			packed, err := CheckText(pair[0], -1)
			if err != nil {
				t.Fatalf("%q refused: %v", pair[0], err)
			}
			braced, err := CheckText(pair[1], -1)
			if err != nil {
				t.Fatalf("%q refused: %v", pair[1], err)
			}
			if !reflect.DeepEqual(packed.Security.ALG, braced.Security.ALG) {
				t.Fatalf("%q compiled %+v, want %+v", pair[0], packed.Security.ALG, braced.Security.ALG)
			}
		}
	})
}
