package config

import (
	"encoding/json"
	"reflect"
	"testing"
)

// TestFormatJSONMixedLeafAndNamedContainer20232 verifies that when a bare leaf
// and a braced named container share a keyword (such as BGP `neighbor <ip>;`
// beside `neighbor <ip> { ... }`, or OSPF `interface <if>;` beside
// `interface <if> { ... }`), FormatJSON / FormatPathJSON preserves every
// sibling regardless of AST order and across repeated parent containers
// (#20232).
func TestFormatJSONMixedLeafAndNamedContainer20232(t *testing.T) {
	tests := []struct {
		name string
		cfg  string
		want string
	}{
		{
			name: "bgp neighbor bare leaf before braced container",
			cfg: `protocols {
    bgp {
        group external {
            neighbor 10.0.0.1;
            neighbor 10.0.0.2 {
                peer-as 65002;
            }
        }
    }
}`,
			want: `{"protocols":{"bgp":{"group":{"external":{"neighbor":{"10.0.0.1":{},"10.0.0.2":{"peer-as":"65002"}}}}}}}`,
		},
		{
			name: "bgp neighbor braced container before bare leaf",
			cfg: `protocols {
    bgp {
        group external {
            neighbor 10.0.0.2 {
                peer-as 65002;
            }
            neighbor 10.0.0.1;
        }
    }
}`,
			want: `{"protocols":{"bgp":{"group":{"external":{"neighbor":{"10.0.0.1":{},"10.0.0.2":{"peer-as":"65002"}}}}}}}`,
		},
		{
			name: "multiple bare neighbors before braced neighbor",
			cfg: `protocols {
    bgp {
        group external {
            neighbor 10.0.0.1;
            neighbor 10.0.0.3;
            neighbor 10.0.0.2 {
                peer-as 65002;
            }
        }
    }
}`,
			want: `{"protocols":{"bgp":{"group":{"external":{"neighbor":{"10.0.0.1":{},"10.0.0.2":{"peer-as":"65002"},"10.0.0.3":{}}}}}}}`,
		},
		{
			name: "same neighbor bare leaf and braced container in either order",
			cfg: `protocols {
    bgp {
        group external {
            neighbor 10.0.0.1;
            neighbor 10.0.0.1 {
                peer-as 65001;
            }
        }
    }
}`,
			want: `{"protocols":{"bgp":{"group":{"external":{"neighbor":{"10.0.0.1":{"peer-as":"65001"}}}}}}}`,
		},
		{
			name: "same neighbor braced container then bare leaf keeps attributes",
			cfg: `protocols {
    bgp {
        group external {
            neighbor 10.0.0.1 {
                peer-as 65001;
            }
            neighbor 10.0.0.1;
        }
    }
}`,
			want: `{"protocols":{"bgp":{"group":{"external":{"neighbor":{"10.0.0.1":{"peer-as":"65001"}}}}}}}`,
		},
		{
			name: "ospf interface bare leaf before braced container",
			cfg: `protocols {
    ospf {
        area 0.0.0.0 {
            interface ge-0/0/0.0;
            interface ge-0/0/1.0 {
                passive;
            }
        }
    }
}`,
			want: `{"protocols":{"ospf":{"area":{"0.0.0.0":{"interface":{"ge-0/0/0.0":{},"ge-0/0/1.0":{"passive":true}}}}}}}`,
		},
		{
			name: "ospf interface braced container before bare leaf",
			cfg: `protocols {
    ospf {
        area 0.0.0.0 {
            interface ge-0/0/1.0 {
                passive;
            }
            interface ge-0/0/0.0;
        }
    }
}`,
			want: `{"protocols":{"ospf":{"area":{"0.0.0.0":{"interface":{"ge-0/0/0.0":{},"ge-0/0/1.0":{"passive":true}}}}}}}`,
		},
		{
			name: "split parent containers leaf then braced",
			cfg: `protocols {
    bgp {
        group external {
            neighbor 10.0.0.1;
        }
        group external {
            neighbor 10.0.0.2 {
                peer-as 65002;
            }
        }
    }
}`,
			want: `{"protocols":{"bgp":{"group":{"external":{"neighbor":{"10.0.0.1":{},"10.0.0.2":{"peer-as":"65002"}}}}}}}`,
		},
		{
			name: "split parent containers braced then leaf",
			cfg: `protocols {
    bgp {
        group external {
            neighbor 10.0.0.2 {
                peer-as 65002;
            }
        }
        group external {
            neighbor 10.0.0.1;
        }
    }
}`,
			want: `{"protocols":{"bgp":{"group":{"external":{"neighbor":{"10.0.0.1":{},"10.0.0.2":{"peer-as":"65002"}}}}}}}`,
		},
		{
			name: "pure repeated bare leaves remain ordered array",
			cfg: `protocols {
    bgp {
        group external {
            neighbor 10.0.0.1;
            neighbor 10.0.0.2;
        }
    }
}`,
			want: `{"protocols":{"bgp":{"group":{"external":{"neighbor":["10.0.0.1","10.0.0.2"]}}}}}`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tree, parseErrors := NewParser(tt.cfg).Parse()
			if len(parseErrors) != 0 {
				t.Fatalf("parse: %v", parseErrors)
			}

			var got, want interface{}
			if err := json.Unmarshal([]byte(tree.FormatJSON()), &got); err != nil {
				t.Fatalf("FormatJSON produced invalid JSON: %v", err)
			}
			if err := json.Unmarshal([]byte(tt.want), &want); err != nil {
				t.Fatalf("invalid expected JSON: %v", err)
			}
			if !reflect.DeepEqual(got, want) {
				gb, _ := json.Marshal(got)
				wb, _ := json.Marshal(want)
				t.Fatalf("FormatJSON mismatch:\n got: %s\nwant: %s", gb, wb)
			}
		})
	}
}

// TestFormatPathJSONMixedLeafAndNamedContainer20232 verifies that scoped
// FormatPathJSON / FormatPathJSONRedacted (used by CLI, gRPC, and REST)
// preserves both bare and braced instances under the scoped parent.
func TestFormatPathJSONMixedLeafAndNamedContainer20232(t *testing.T) {
	cfg := `protocols {
    bgp {
        group external {
            neighbor 10.0.0.1;
            neighbor 10.0.0.2 {
                peer-as 65002;
            }
        }
    }
}`
	tree := parseHierText(t, cfg)
	scoped := tree.FormatPathJSONRedacted([]string{"protocols", "bgp", "group", "external"})
	var got map[string]interface{}
	if err := json.Unmarshal([]byte(scoped), &got); err != nil {
		t.Fatalf("FormatPathJSONRedacted invalid JSON: %v\n%s", err, scoped)
	}
	want := map[string]interface{}{
		"group": map[string]interface{}{
			"external": map[string]interface{}{
				"neighbor": map[string]interface{}{
					"10.0.0.1": map[string]interface{}{},
					"10.0.0.2": map[string]interface{}{"peer-as": "65002"},
				},
			},
		},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("scoped JSON mismatch:\n got: %#v\nwant: %#v", got, want)
	}
}
