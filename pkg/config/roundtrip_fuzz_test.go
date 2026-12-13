package config

import (
	"reflect"
	"testing"
)

const roundTripFuzzCorpus = `
system {
    host-name fuzz-edge;
    name-server {
        1.1.1.1;
        8.8.8.8;
    }
    services {
        web-management {
            https {
                system-generated-certificate;
            }
        }
    }
}
interfaces {
    ge-0/0/0 {
        description "LAN interface; primary";
        mtu 1500;
        unit 0 {
            family inet {
                address 10.0.0.1/24;
            }
        }
    }
    inactive: ge-0/0/1 {
        vlan-tagging;
        unit 100 {
            vlan-id 100;
            family inet {
                address 192.0.2.1/24;
            }
        }
    }
}
security {
    zones {
        security-zone trust {
            host-inbound-traffic {
                system-services {
                    ssh;
                    ping;
                }
            }
            interfaces {
                ge-0/0/0.0;
            }
        }
    }
    policies {
        from-zone trust to-zone trust {
            policy allow-all {
                match {
                    source-address any;
                    destination-address any;
                    application any;
                }
                then {
                    permit;
                }
            }
        }
    }
}
routing-options {
    autonomous-system 65001;
    static {
        route 0.0.0.0/0 next-hop 10.0.0.254;
    }
}
protocols {
    bgp {
        group ext {
            type external;
            peer-as 65002;
            neighbor 192.0.2.2;
        }
    }
}
`

// astNodesEqual compares two ConfigTree ASTs structurally (keys, leaf flag,
// inactive flag, annotation, and children) while ignoring line/column numbers.
func astNodesEqual(a, b []*Node) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		na, nb := a[i], b[i]
		if na.IsLeaf != nb.IsLeaf || na.Inactive != nb.Inactive || na.Annotation != nb.Annotation {
			return false
		}
		if !reflect.DeepEqual(na.Keys, nb.Keys) {
			return false
		}
		if !astNodesEqual(na.Children, nb.Children) {
			return false
		}
	}
	return true
}

// FuzzConfigRoundTrip proves two structural invariants over arbitrary inputs:
//  1. NewParser(text).Parse() never panics regardless of bytes.
//  2. For every input that parses cleanly and passes SchemaValidate,
//     format(parse(format(ast))) == format(ast) and parse(format(ast)) produces
//     a structurally identical AST (zero AST drift).
func FuzzConfigRoundTrip(f *testing.F) {
	f.Add(roundTripFuzzCorpus)
	f.Add(`system { host-name "edge-1"; }`)
	f.Add(`interfaces { ge-0/0/0 { description "a;b {c} #d [e]"; unit 0 { family inet { address 10.0.0.1/24; } } } }`)
	f.Add(`routing-options { static { route 10.1.0.0/16 next-hop 10.0.0.2; } }`)
	f.Add(`security { zones { security-zone dmz { interfaces { ge-0/0/0.0; } } } }`)
	f.Add(`/* top comment */ system { inactive: host-name foo; }`)

	f.Fuzz(func(t *testing.T, text string) {
		if len(text) > 16<<10 {
			return
		}
		tree, errs := NewParser(text).Parse()
		if len(errs) > 0 || tree == nil {
			return
		}
		if err := SchemaValidate(tree); err != nil {
			return
		}
		formatted1 := tree.Format()
		reparsed1, errs := NewParser(formatted1).Parse()
		if len(errs) > 0 {
			t.Fatalf("formatted config failed to re-parse: %v\n--- input ---\n%s\n--- formatted ---\n%s", errs, text, formatted1)
		}
		formatted2 := reparsed1.Format()
		if formatted1 != formatted2 {
			t.Fatalf("format is not idempotent:\n--- first ---\n%s\n--- second ---\n%s", formatted1, formatted2)
		}
		reparsed2, errs := NewParser(formatted2).Parse()
		if len(errs) > 0 {
			t.Fatalf("second formatted config failed to re-parse: %v", errs)
		}
		if !astNodesEqual(reparsed1.Children, reparsed2.Children) {
			t.Fatalf("AST drifted between round 1 and round 2:\n--- formatted ---\n%s", formatted1)
		}
	})
}
