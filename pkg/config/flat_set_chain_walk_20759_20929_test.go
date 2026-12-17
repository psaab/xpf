package config

import (
	"fmt"
	"sort"
	"strings"
	"testing"
)

const flatSetChainManifestFixture = "testdata/flat_set_chain_manifest_8939.txt"

// flatSetManifestRow records the deterministic identity and verdict of one
// generated #8939 probe row so balanced walked<->unmeasured exchanges cannot
// hide behind unchanged aggregate totals (#20929).
type flatSetManifestRow struct {
	path    string
	leaves  string
	verdict string
}

func formatFlatSetManifest8939(rows []flatSetManifestRow) string {
	cp := make([]flatSetManifestRow, len(rows))
	copy(cp, rows)
	sort.Slice(cp, func(i, j int) bool {
		if cp[i].path != cp[j].path {
			return cp[i].path < cp[j].path
		}
		if cp[i].leaves != cp[j].leaves {
			return cp[i].leaves < cp[j].leaves
		}
		return cp[i].verdict < cp[j].verdict
	})
	var b strings.Builder
	for _, r := range cp {
		fmt.Fprintf(&b, "%s  [%s]  %s\n", r.path, r.leaves, r.verdict)
	}
	return b.String()
}

func flatSetManifestDiff(want, got string) string {
	w := make(map[string]bool)
	for _, l := range strings.Split(want, "\n") {
		if l != "" {
			w[l] = true
		}
	}
	g := make(map[string]bool)
	for _, l := range strings.Split(got, "\n") {
		if l != "" {
			g[l] = true
		}
	}
	var added, removed []string
	for l := range g {
		if !w[l] {
			added = append(added, l)
		}
	}
	for l := range w {
		if !g[l] {
			removed = append(removed, l)
		}
	}
	sort.Strings(added)
	sort.Strings(removed)
	var b strings.Builder
	for _, l := range removed {
		fmt.Fprintf(&b, "  - %s\n", l)
	}
	for _, l := range added {
		fmt.Fprintf(&b, "  + %s\n", l)
	}
	return b.String()
}

// TestFlatSetChainCollectorReachesBridgeDomainWildcard20759 pins #20759:
// wildcard-only parents (such as `bridge-domains`) must be traversed
// independently of direct children so `bridge-domains wname vxlan` enters the
// census at both 2-leaf and 3-leaf widths, while `groups` and depth > 6
// controls stay excluded.
func TestFlatSetChainCollectorReachesBridgeDomainWildcard20759(t *testing.T) {
	rows := flatSetChainPairs()
	widths := map[int]bool{}
	for _, r := range rows {
		p := strings.Join(r.container, " ")
		if strings.HasPrefix(p, "groups") {
			t.Fatalf("root groups container must remain excluded, got row %q", p)
		}
		if p == "bridge-domains wname vxlan" {
			widths[len(r.leaves)] = true
		}
	}
	if !widths[2] || !widths[3] {
		t.Fatalf("bridge-domains wname vxlan widths = %v, want both 2 and 3 (#20759)", widths)
	}

	// Synthetic schema control: wildcard-only parent reachable; groups and depth>6 excluded.
	synth := &schemaNode{
		children: map[string]*schemaNode{
			"groups": {
				wildcard: &schemaNode{
					children: map[string]*schemaNode{
						"a": {args: 1},
						"b": {args: 1},
					},
				},
			},
			"wc-only": {
				wildcard: &schemaNode{
					children: map[string]*schemaNode{
						"sub": {
							children: map[string]*schemaNode{
								"leaf-a": {args: 1},
								"leaf-b": {args: 1},
								"leaf-c": {args: 1},
							},
						},
					},
				},
			},
			"d1": {children: map[string]*schemaNode{
				"d2": {children: map[string]*schemaNode{
					"d3": {children: map[string]*schemaNode{
						"d4": {children: map[string]*schemaNode{
							"d5": {children: map[string]*schemaNode{
								"d6": {children: map[string]*schemaNode{
									"d7": {children: map[string]*schemaNode{
										"x": {args: 1},
										"y": {args: 1},
									}},
								}},
							}},
						}},
					}},
				}},
			}},
		},
	}
	synthRows, _ := collectFlatSetChainPairs(synth)
	synthWidths := map[int]bool{}
	for _, r := range synthRows {
		p := strings.Join(r.container, " ")
		if strings.HasPrefix(p, "groups") {
			t.Fatalf("synthetic groups row admitted: %q", p)
		}
		if strings.Contains(p, "d7") {
			t.Fatalf("over-depth (depth 7) row admitted: %q", p)
		}
		if p == "wc-only wname sub" {
			synthWidths[len(r.leaves)] = true
		}
	}
	if !synthWidths[2] || !synthWidths[3] {
		t.Fatalf("synthetic wildcard-only parent widths = %v, want both 2 and 3", synthWidths)
	}
}

// TestFlatSetManifestDetectsPairedSwap20929 pins #20929: a paired exchange of
// one walked and one unmeasured row (preserving aggregate totals) must produce
// a manifest diff naming both paths, while permuting row iteration order alone
// leaves the manifest byte-identical.
func TestFlatSetManifestDetectsPairedSwap20929(t *testing.T) {
	base := []flatSetManifestRow{
		{path: "bridge-domains wname vxlan", leaves: "dst-port | ingress-node-replication", verdict: "walked"},
		{path: "protocols bgp", leaves: "local-as | multipath", verdict: "unmeasured"},
		{path: "system services ssh", leaves: "port | protocol-version", verdict: "walked"},
	}
	permuted := []flatSetManifestRow{base[2], base[0], base[1]}
	wantStr := formatFlatSetManifest8939(base)
	if gotPerm := formatFlatSetManifest8939(permuted); gotPerm != wantStr {
		t.Fatalf("permuted row order changed manifest bytes:\nwant:\n%s\ngot:\n%s", wantStr, gotPerm)
	}

	swapped := []flatSetManifestRow{
		{path: "bridge-domains wname vxlan", leaves: "dst-port | ingress-node-replication", verdict: "unmeasured"},
		{path: "protocols bgp", leaves: "local-as | multipath", verdict: "walked"},
		{path: "system services ssh", leaves: "port | protocol-version", verdict: "walked"},
	}
	gotSwapped := formatFlatSetManifest8939(swapped)
	if gotSwapped == wantStr {
		t.Fatal("manifest failed to detect paired walked<->unmeasured swap (#20929)")
	}
	diff := flatSetManifestDiff(wantStr, gotSwapped)
	if !strings.Contains(diff, "bridge-domains wname vxlan") || !strings.Contains(diff, "protocols bgp") {
		t.Fatalf("manifest diff must name both swapped paths, got:\n%s", diff)
	}
}
