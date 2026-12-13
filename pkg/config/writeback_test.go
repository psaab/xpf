package config

import (
	"fmt"
	"strings"
	"testing"
)

// TestHostileWordWriteback verifies that hostile characters/keywords inside
// descriptions, annotations, community/policy strings, and quoted values always
// format to text that parses back cleanly to an identical canonical AST
// (`format(parse(format(ast))) == format(ast)`).
func TestHostileWordWriteback(t *testing.T) {
	hostilePayloads := []string{
		`x y`,
		`{`,
		`}`,
		`a;b`,
		`a#b`,
		`a\d`,
		`[x]`,
		`inactive:`,
		`foo "bar" baz`,
		`/* not a comment */`,
		`^65001(_[0-9]+)*\d{2} [x]$`,
		`line with multiple   spaces`,
		`key=val;other=2`,
	}

	for i, payload := range hostilePayloads {
		t.Run(fmt.Sprintf("payload_%d", i), func(t *testing.T) {
			quoted := `"` + keyEscaper.Replace(payload) + `"`
			src := fmt.Sprintf(`
system {
    host-name writeback-host;
}
interfaces {
    ge-0/0/0 {
        description %s;
        unit 0 {
            description %s;
            family inet {
                address 10.0.0.1/24;
            }
        }
    }
}
security {
    zones {
        security-zone trust {
            description %s;
            interfaces {
                ge-0/0/0.0;
            }
        }
    }
}
policy-options {
    as-path ap1 %s;
}
`, quoted, quoted, quoted, quoted)

			tree, errs := NewParser(src).Parse()
			if len(errs) > 0 {
				t.Fatalf("initial parse failed for %q: %v\n%s", payload, errs, src)
			}

			first := tree.Format()
			reparsed, errs := NewParser(first).Parse()
			if len(errs) > 0 {
				t.Fatalf("reparse of formatted output failed for %q: %v\n--- formatted ---\n%s", payload, errs, first)
			}
			second := reparsed.Format()
			if first != second {
				t.Fatalf("format(parse(format(ast))) drifted for %q:\n--- first ---\n%s\n--- second ---\n%s", payload, first, second)
			}

			// Verify exact payload survived roundtrip in interface description.
			ifNode := findTreePath(reparsed, "interfaces", "ge-0/0/0", "description")
			if ifNode == nil || len(ifNode.Keys) < 2 {
				t.Fatalf("missing interfaces ge-0/0/0 description after roundtrip:\n%s", second)
			}
			if ifNode.Keys[1] != payload {
				t.Fatalf("description mutated across writeback: got %q, want %q", ifNode.Keys[1], payload)
			}

			// Also verify flat `set` serialization roundtrips without corruption.
			setText := reparsed.FormatSet()
			rebuilt := &ConfigTree{}
			for _, line := range strings.Split(strings.TrimSpace(setText), "\n") {
				line = strings.TrimSpace(line)
				if line == "" {
					continue
				}
				if err := ApplySetLine(rebuilt, line); err != nil {
					t.Fatalf("ApplySetLine(%q) failed: %v", line, err)
				}
			}
			rebuiltDesc := findTreePath(rebuilt, "interfaces", "ge-0/0/0", "description")
			if rebuiltDesc == nil || len(rebuiltDesc.Keys) < 2 || rebuiltDesc.Keys[1] != payload {
				t.Fatalf("set-format roundtrip lost payload %q: got %+v\nset output:\n%s", payload, rebuiltDesc, setText)
			}
		})
	}
}

func findTreePath(t *ConfigTree, keys ...string) *Node {
	if t == nil || len(keys) == 0 {
		return nil
	}
	cur := t.FindChild(keys[0])
	for _, k := range keys[1:] {
		if cur == nil {
			return nil
		}
		cur = cur.FindChild(k)
	}
	return cur
}

func TestWritebackInactiveAndAnnotationRoundTrip(t *testing.T) {
	src := `
system {
    host-name edge-rt;
}
interfaces {
    /* uplink to peer "alpha" ; keep {safe} */
    inactive: ge-0/0/1 {
        description "deactivated; #1";
        unit 0 {
            family inet {
                address 198.51.100.1/30;
            }
        }
    }
}
`
	t1, errs := NewParser(src).Parse()
	if len(errs) > 0 {
		t.Fatalf("parse: %v", errs)
	}
	f1 := t1.Format()
	t2, errs := NewParser(f1).Parse()
	if len(errs) > 0 {
		t.Fatalf("reparse: %v\n%s", errs, f1)
	}
	f2 := t2.Format()
	if f1 != f2 {
		t.Fatalf("inactive+annotation roundtrip drifted:\n--- f1 ---\n%s\n--- f2 ---\n%s", f1, f2)
	}
	if !strings.Contains(f2, "inactive: ge-0/0/1") {
		t.Fatalf("inactive marker lost:\n%s", f2)
	}
}
