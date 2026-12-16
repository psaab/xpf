package config

import (
	"strings"
	"testing"
)

func TestSNMPTwoLevelCommunityClientListNoFalseUnreferencedWarn20537(t *testing.T) {
	// Two communities inside one two-level `community { ... }` container
	// referencing distinct client-lists A and B must emit ZERO unreferenced
	// warnings for either list, while a genuinely unused list C still warns.
	src := `
snmp {
	client-list A {
		10.0.0.0/8;
	}
	client-list B {
		192.168.0.0/16;
	}
	client-list C {
		172.16.0.0/12;
	}
	community {
		c1 {
			authorization read-only;
			client-list-name A;
		}
		c2 {
			authorization read-only;
			client-list-name B;
		}
	}
}
`
	cfg, err := CompileConfig(hierTree(t, src))
	if err != nil {
		t.Fatalf("strict compile failed: %v", err)
	}
	if cfg.System.SNMP == nil || cfg.System.SNMP.Communities["c1"] == nil || cfg.System.SNMP.Communities["c2"] == nil {
		t.Fatalf("expected both c1 and c2 compiled: %+v", cfg.System.SNMP)
	}
	if len(cfg.System.SNMP.Communities["c2"].Clients) != 1 || cfg.System.SNMP.Communities["c2"].Clients[0].Prefix != "192.168.0.0/16" {
		t.Fatalf("c2 clients = %+v, want [192.168.0.0/16]", cfg.System.SNMP.Communities["c2"].Clients)
	}

	warnedC := false
	for _, w := range cfg.Warnings {
		if strings.Contains(w, `client-list "A"`) || strings.Contains(w, `client-list "B"`) {
			t.Fatalf("false-positive unreferenced warning for referenced list: %q", w)
		}
		if strings.Contains(w, `client-list "C"`) && strings.Contains(w, "#15124") {
			warnedC = true
		}
	}
	if !warnedC {
		t.Fatalf("expected genuine unreferenced warning for client-list C; warnings=%v", cfg.Warnings)
	}

	// Packed named community form (`community c2 client-list-name B;`) must also be recognized.
	packedSrc := `
snmp {
	client-list A {
		10.0.0.0/8;
	}
	client-list B {
		192.168.0.0/16;
	}
	community c1 client-list-name A;
	community c2 client-list-name B;
}
`
	cfg2, err := CompileConfig(hierTree(t, packedSrc))
	if err != nil {
		t.Fatalf("packed named strict compile failed: %v", err)
	}
	for _, w := range cfg2.Warnings {
		if strings.Contains(w, `client-list "A"`) || strings.Contains(w, `client-list "B"`) {
			t.Fatalf("packed named false-positive unreferenced warning: %q", w)
		}
	}

	// Named-instance control: still recognizes both lists without false warnings.
	namedSrc := `
snmp {
	client-list A { 10.0.0.0/8; }
	client-list B { 192.168.0.0/16; }
	community c1 { client-list-name A; }
	community c2 { client-list-name B; }
}
`
	cfg3, err := CompileConfig(hierTree(t, namedSrc))
	if err != nil {
		t.Fatalf("named-instance control compile failed: %v", err)
	}
	for _, w := range cfg3.Warnings {
		if strings.Contains(w, "not referenced") {
			t.Fatalf("named-instance control emitted unexpected unreferenced warning: %q", w)
		}
	}
}
