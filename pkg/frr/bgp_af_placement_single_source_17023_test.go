package frr

import (
	"context"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"log/slog"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/psaab/xpf/pkg/config"
)

type captureWarnHandler17023 struct {
	mu      sync.Mutex
	records []string
}

func (h *captureWarnHandler17023) Enabled(_ context.Context, level slog.Level) bool {
	return level >= slog.LevelWarn
}

func (h *captureWarnHandler17023) Handle(_ context.Context, r slog.Record) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.records = append(h.records, r.Message)
	return nil
}

func (h *captureWarnHandler17023) WithAttrs(_ []slog.Attr) slog.Handler { return h }
func (h *captureWarnHandler17023) WithGroup(_ string) slog.Handler      { return h }

func (h *captureWarnHandler17023) messages() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make([]string, len(h.records))
	copy(out, h.records)
	return out
}

type bgpPlacementCase17023 struct {
	name       string
	emitterKey string
	bgp        *config.BGPConfig
	po         *config.PolicyOptionsConfig
	wantLine   string
	wantDef    string // optional route-map definition checked via buildManagedSection
}

func bgpFamilyLessIPv4PlacementCases17023() []bgpPlacementCase17023 {
	simplePO := &config.PolicyOptionsConfig{
		PolicyStatements: map[string]*config.PolicyStatement{
			"OWN_EXP":  {Name: "OWN_EXP", DefaultAction: "accept"},
			"OWN_IMP":  {Name: "OWN_IMP", DefaultAction: "accept"},
			"GLOB_EXP": {Name: "GLOB_EXP", DefaultAction: "accept"},
			"GLOB_IMP": {Name: "GLOB_IMP", DefaultAction: "accept"},
		},
	}

	origPO := &config.PolicyOptionsConfig{
		PolicyStatements: map[string]*config.PolicyStatement{
			"ORIG_STATIC": {
				Name: "ORIG_STATIC",
				Terms: []*config.PolicyTerm{
					{Name: "t1", FromProtocols: []string{"static"}, Action: "accept"},
				},
			},
		},
	}

	narrowPO := &config.PolicyOptionsConfig{
		PrefixLists: map[string]*config.PrefixList{
			"PL": {Name: "PL", Prefixes: []string{"198.51.100.0/24"}},
		},
		PolicyStatements: map[string]*config.PolicyStatement{
			"ACCEPTER": {
				Name: "ACCEPTER",
				Terms: []*config.PolicyTerm{
					{Name: "t1", PrefixList: []string{"PL"}, Action: "accept"},
				},
			},
		},
	}
	narrowedAlias := narrowedAliasName10129([]string{"ACCEPTER"})

	return []bgpPlacementCase17023{
		{
			name:       "iBGP route-reflector-client",
			emitterKey: "helper:renderBGPRouteReflectorClient14585",
			bgp: &config.BGPConfig{
				LocalAS: 65001,
				Neighbors: []*config.BGPNeighbor{
					{Address: "192.0.2.1", PeerAS: 65001, RouteReflectorClient: true},
				},
			},
			wantLine: "  neighbor 192.0.2.1 route-reflector-client\n",
		},
		{
			name:       "allowas-in loops 2",
			emitterKey: "helper:renderBGPAllowASIn",
			bgp: &config.BGPConfig{
				LocalAS: 65001,
				Neighbors: []*config.BGPNeighbor{
					{Address: "192.0.2.1", PeerAS: 65002, AllowASIn: 2},
				},
			},
			wantLine: "  neighbor 192.0.2.1 allowas-in 1\n",
		},
		{
			name:       "eBGP remove-private",
			emitterKey: "helper:renderBGPRemovePrivate14585",
			bgp: &config.BGPConfig{
				LocalAS: 65001,
				Neighbors: []*config.BGPNeighbor{
					{Address: "192.0.2.1", PeerAS: 65002, RemovePrivateAS: true},
				},
			},
			wantLine: "  neighbor 192.0.2.1 remove-private-AS all\n",
		},
		{
			name:       "default-originate",
			emitterKey: `fmt:  neighbor %s default-originate\n`,
			bgp: &config.BGPConfig{
				LocalAS: 65001,
				Neighbors: []*config.BGPNeighbor{
					{Address: "192.0.2.1", PeerAS: 65002, DefaultOriginate: true},
				},
			},
			wantLine: "  neighbor 192.0.2.1 default-originate\n",
		},
		{
			name:       "maximum-prefix (Q1:A fail-closed)",
			emitterKey: "helper:writeBGPMaximumPrefix15010",
			bgp: &config.BGPConfig{
				LocalAS: 65001,
				Neighbors: []*config.BGPNeighbor{
					{Address: "192.0.2.1", PeerAS: 65002, PrefixLimitInet: 500},
				},
			},
			wantLine: "  neighbor 192.0.2.1 maximum-prefix 500 warning-only\n",
		},
		{
			name:       "own export policy",
			emitterKey: `fmt:  neighbor %s route-map %s out\n`,
			bgp: &config.BGPConfig{
				LocalAS: 65001,
				Neighbors: []*config.BGPNeighbor{
					{Address: "192.0.2.1", PeerAS: 65002, Export: []string{"OWN_EXP"}},
				},
			},
			po:       simplePO,
			wantLine: "  neighbor 192.0.2.1 route-map OWN_EXP out\n",
		},
		{
			name:       "own import policy",
			emitterKey: `fmt:  neighbor %s route-map %s in\n`,
			bgp: &config.BGPConfig{
				LocalAS: 65001,
				Neighbors: []*config.BGPNeighbor{
					{Address: "192.0.2.1", PeerAS: 65002, Import: []string{"OWN_IMP"}},
				},
			},
			po:       simplePO,
			wantLine: "  neighbor 192.0.2.1 route-map OWN_IMP in\n",
		},
		{
			name:       "global defined export policy",
			emitterKey: `fmt:  neighbor %s route-map %s out\n`,
			bgp: &config.BGPConfig{
				LocalAS: 65001,
				Export:  []string{"GLOB_EXP"},
				Neighbors: []*config.BGPNeighbor{
					{Address: "192.0.2.1", PeerAS: 65002},
				},
			},
			po:       simplePO,
			wantLine: "  neighbor 192.0.2.1 route-map GLOB_EXP out\n",
		},
		{
			name:       "global defined import policy",
			emitterKey: `fmt:  neighbor %s route-map %s in\n`,
			bgp: &config.BGPConfig{
				LocalAS: 65001,
				Import:  []string{"GLOB_IMP"},
				Neighbors: []*config.BGPNeighbor{
					{Address: "192.0.2.1", PeerAS: 65002},
				},
			},
			po:       simplePO,
			wantLine: "  neighbor 192.0.2.1 route-map GLOB_IMP in\n",
		},
		{
			name:       "default-export map (#15157/#16870)",
			emitterKey: `fmt:  neighbor %s route-map %s out\n`,
			bgp: &config.BGPConfig{
				LocalAS: 65001,
				Neighbors: []*config.BGPNeighbor{
					{Address: "192.0.2.1", PeerAS: 65002},
					{Address: "192.0.2.2", PeerAS: 65003, FamilyInet: true, Export: []string{"ORIG_STATIC"}},
				},
			},
			po:       origPO,
			wantLine: "  neighbor 192.0.2.1 route-map " + bgpDefaultExportName15157 + " out\n",
			wantDef:  "route-map " + bgpDefaultExportName15157 + " permit 10\n",
		},
		{
			name:       "narrowed suffix alias export (#10129)",
			emitterKey: `fmt:  neighbor %s route-map %s out\n`,
			bgp: &config.BGPConfig{
				LocalAS: 65001,
				Neighbors: []*config.BGPNeighbor{
					{Address: "192.0.2.1", PeerAS: 65002, Export: []string{"ACCEPTER", "GHOST"}},
				},
			},
			po:       narrowPO,
			wantLine: "  neighbor 192.0.2.1 route-map " + frrName(narrowedAlias) + " out\n",
			wantDef:  "route-map " + frrName(narrowedAlias) + " deny 20\n",
		},
		{
			name:       "narrowed suffix alias import (#10129)",
			emitterKey: `fmt:  neighbor %s route-map %s in\n`,
			bgp: &config.BGPConfig{
				LocalAS: 65001,
				Neighbors: []*config.BGPNeighbor{
					{Address: "192.0.2.1", PeerAS: 65002, Import: []string{"ACCEPTER", "GHOST"}},
				},
			},
			po:       narrowPO,
			wantLine: "  neighbor 192.0.2.1 route-map " + frrName(narrowedAlias) + " in\n",
			wantDef:  "route-map " + frrName(narrowedAlias) + " deny 20\n",
		},
		{
			name:       "ghost-only global import emptied-chain deny (#7625, Q3:RENDERED)",
			emitterKey: `fmt:  neighbor %s route-map %s in\n`,
			bgp: &config.BGPConfig{
				LocalAS: 65001,
				Import:  []string{"GHOST"},
				Neighbors: []*config.BGPNeighbor{
					{Address: "192.0.2.1", PeerAS: 65002},
				},
			},
			wantLine: "  neighbor 192.0.2.1 route-map " + emptiedChainDenyName + " in\n",
			wantDef:  "route-map " + emptiedChainDenyName + " deny 10\n",
		},
		{
			name:       "bare-protocol global import emptied-chain deny (#7625, Q3:RENDERED)",
			emitterKey: `fmt:  neighbor %s route-map %s in\n`,
			bgp: &config.BGPConfig{
				LocalAS: 65001,
				Import:  []string{"static"},
				Neighbors: []*config.BGPNeighbor{
					{Address: "192.0.2.1", PeerAS: 65002},
				},
			},
			wantLine: "  neighbor 192.0.2.1 route-map " + emptiedChainDenyName + " in\n",
			wantDef:  "route-map " + emptiedChainDenyName + " deny 10\n",
		},
		{
			name:       "ghost-only global export emptied-chain deny (#7625, Q3:RENDERED)",
			emitterKey: `fmt:  neighbor %s route-map %s out\n`,
			bgp: &config.BGPConfig{
				LocalAS: 65001,
				Export:  []string{"GHOST"},
				Neighbors: []*config.BGPNeighbor{
					{Address: "192.0.2.1", PeerAS: 65002},
				},
			},
			wantLine: "  neighbor 192.0.2.1 route-map " + emptiedChainDenyName + " out\n",
			wantDef:  "route-map " + emptiedChainDenyName + " deny 10\n",
		},
	}
}

func extractAFBlock17023(t *testing.T, rendered, startMarker string) string {
	t.Helper()
	idx := strings.Index(rendered, startMarker)
	if idx < 0 {
		t.Fatalf("missing %q in rendered config:\n%s", startMarker, rendered)
	}
	rest := rendered[idx:]
	end := strings.Index(rest, " exit-address-family\n")
	if end < 0 {
		t.Fatalf("unterminated %q block in rendered config:\n%s", startMarker, rendered)
	}
	return rest[:end]
}

func extractIPv4AFBlock17023(t *testing.T, rendered string) string {
	t.Helper()
	return extractAFBlock17023(t, rendered, " address-family ipv4 unicast\n")
}

func extractIPv6AFBlock17023(t *testing.T, rendered string) string {
	t.Helper()
	return extractAFBlock17023(t, rendered, " address-family ipv6 unicast\n")
}

// #17023: every attribute emitted by renderBGPNeighborAFBody must place a
// family-less IPv4 peer into `address-family ipv4 unicast` with `activate`
// followed by that rendered attribute line.
func TestBGPFamilyLessIPv4PlacementSingleSource17023(t *testing.T) {
	m := New()
	for _, tc := range bgpFamilyLessIPv4PlacementCases17023() {
		t.Run(tc.name, func(t *testing.T) {
			fc := &FullConfig{
				BGP:           tc.bgp,
				PolicyOptions: tc.po,
			}
			got := m.buildManagedSection(fc)
			v4Block := extractIPv4AFBlock17023(t, got)
			const wantActivate = "  neighbor 192.0.2.1 activate\n"
			if strings.Contains(v4Block, "  no neighbor 192.0.2.1 activate\n") {
				t.Errorf("ipv4 block unexpectedly deactivated placed peer:\n%s", v4Block)
			}
			activateIdx := strings.Index(v4Block, wantActivate)
			if activateIdx < 0 {
				t.Errorf("ipv4 block missing activate line %q:\n%s", wantActivate, v4Block)
			}
			lineIdx := strings.Index(v4Block, tc.wantLine)
			if lineIdx < 0 {
				t.Errorf("ipv4 block missing rendered attribute %q:\n%s", tc.wantLine, v4Block)
			}
			if activateIdx >= 0 && lineIdx >= 0 && activateIdx >= lineIdx {
				t.Errorf("activate line must precede rendered attribute %q:\n%s", tc.wantLine, v4Block)
			}
			if tc.wantDef != "" && !strings.Contains(got, tc.wantDef) {
				t.Errorf("managed section missing route-map definition %q:\n%s", tc.wantDef, got)
			}
		})
	}
}

// #17023: belt-omitted/no-op attributes (Q2:RENDERED), bare-token global
// exports (Q3:RENDERED), and zero-attribute family-less IPv4 peers must NOT
// open an ipv4 unicast block; single-pass render-and-cache must emit at most
// one slog.Warn per omitted attribute; strict candidate gating must skip
// IPv6 and unrenderable-family peers during IPv4 classification.
func TestBGPFamilyLessIPv4NegativeControlsAndSingleWarn17023(t *testing.T) {
	m := New()

	noBlockCases := []struct {
		name           string
		bgp            *config.BGPConfig
		wantWarns      int
		wantWarnSubstr string
		wantRouterLine []string
	}{
		{
			name: "eBGP RR-client belt-omitted (Q2:RENDERED)",
			bgp: &config.BGPConfig{
				LocalAS: 65001,
				Neighbors: []*config.BGPNeighbor{
					{Address: "192.0.2.1", PeerAS: 65002, RouteReflectorClient: true},
				},
			},
			wantWarns:      1,
			wantWarnSubstr: "#14585",
		},
		{
			name: "iBGP remove-private belt-omitted (Q2:RENDERED)",
			bgp: &config.BGPConfig{
				LocalAS: 65001,
				Neighbors: []*config.BGPNeighbor{
					{Address: "192.0.2.1", PeerAS: 65001, RemovePrivateAS: true},
				},
			},
			wantWarns:      1,
			wantWarnSubstr: "#14585",
		},
		{
			name: "AllowASIn == 1 Junos default no-op (Q2:RENDERED, #15009)",
			bgp: &config.BGPConfig{
				LocalAS: 65001,
				Neighbors: []*config.BGPNeighbor{
					{Address: "192.0.2.1", PeerAS: 65002, AllowASIn: 1},
				},
			},
			wantWarns: 0,
		},
		{
			name: "AllowASIn == 11 out-of-range belt-omitted (Q2:RENDERED, #11795)",
			bgp: &config.BGPConfig{
				LocalAS: 65001,
				Neighbors: []*config.BGPNeighbor{
					{Address: "192.0.2.1", PeerAS: 65002, AllowASIn: 11},
				},
			},
			wantWarns:      1,
			wantWarnSubstr: "#11795",
		},
		{
			name: "AllowASIn == -1 out-of-range belt-omitted (Q2:RENDERED, #11795)",
			bgp: &config.BGPConfig{
				LocalAS: 65001,
				Neighbors: []*config.BGPNeighbor{
					{Address: "192.0.2.1", PeerAS: 65002, AllowASIn: -1},
				},
			},
			wantWarns:      1,
			wantWarnSubstr: "#11795",
		},
		{
			name: "out-of-range prefix-limit belt-omitted (Q2:RENDERED, #11793)",
			bgp: &config.BGPConfig{
				LocalAS: 65001,
				Neighbors: []*config.BGPNeighbor{
					{Address: "192.0.2.1", PeerAS: 65002, PrefixLimitInet: int(^uint32(0)) + 1},
				},
			},
			wantWarns:      1,
			wantWarnSubstr: "#11793",
		},
		{
			name: "global bare-token export connected+static stays unplaced (Q3:RENDERED)",
			bgp: &config.BGPConfig{
				LocalAS: 65001,
				Export:  []string{"connected", "static"},
				Neighbors: []*config.BGPNeighbor{
					{Address: "192.0.2.1", PeerAS: 65002},
				},
			},
			wantWarns: 0,
			wantRouterLine: []string{
				" redistribute connected\n",
				" redistribute static\n",
			},
		},
		{
			name: "family-less IPv4 with zero attributes stays unplaced",
			bgp: &config.BGPConfig{
				LocalAS: 65001,
				Neighbors: []*config.BGPNeighbor{
					{Address: "192.0.2.1", PeerAS: 65002},
				},
			},
			wantWarns: 0,
		},
	}

	for _, tc := range noBlockCases {
		t.Run(tc.name, func(t *testing.T) {
			h := &captureWarnHandler17023{}
			orig := slog.Default()
			slog.SetDefault(slog.New(h))
			t.Cleanup(func() { slog.SetDefault(orig) })

			got := m.generateProtocols(nil, nil, tc.bgp, nil, nil, "", 1, nil, nil)
			wantRemoteAS := fmt.Sprintf(" neighbor %s remote-as %d\n", tc.bgp.Neighbors[0].Address, tc.bgp.Neighbors[0].PeerAS)
			if !strings.Contains(got, wantRemoteAS) {
				t.Errorf("missing expected neighbor declaration %q:\n%s", wantRemoteAS, got)
			}
			if strings.Contains(got, " address-family ipv4 unicast\n") {
				t.Errorf("unexpected ipv4 unicast block opened:\n%s", got)
			}
			if strings.Contains(got, "neighbor 192.0.2.1 activate") {
				t.Errorf("unexpected bare activate emitted:\n%s", got)
			}
			for _, ln := range tc.wantRouterLine {
				if !strings.Contains(got, ln) {
					t.Errorf("missing expected router-level line %q:\n%s", ln, got)
				}
			}
			msgs := h.messages()
			if len(msgs) != tc.wantWarns {
				t.Errorf("warn count = %d, want %d; warns=%q", len(msgs), tc.wantWarns, msgs)
			}
			if tc.wantWarnSubstr != "" {
				found := false
				for _, msg := range msgs {
					if strings.Contains(msg, tc.wantWarnSubstr) {
						found = true
						break
					}
				}
				if !found {
					t.Errorf("expected warn containing %q, got %q", tc.wantWarnSubstr, msgs)
				}
			}
		})
	}

	t.Run("explicit family inet with empty body still activates with zero warns", func(t *testing.T) {
		h := &captureWarnHandler17023{}
		orig := slog.Default()
		slog.SetDefault(slog.New(h))
		t.Cleanup(func() { slog.SetDefault(orig) })

		bgp := &config.BGPConfig{
			LocalAS: 65001,
			Neighbors: []*config.BGPNeighbor{
				{Address: "192.0.2.1", PeerAS: 65002, FamilyInet: true},
			},
		}
		got := m.generateProtocols(nil, nil, bgp, nil, nil, "", 1, nil, nil)
		v4Block := extractIPv4AFBlock17023(t, got)
		if !strings.Contains(v4Block, "  neighbor 192.0.2.1 activate\n") {
			t.Errorf("explicit family inet must activate even with empty body:\n%s", v4Block)
		}
		if msgs := h.messages(); len(msgs) != 0 {
			t.Errorf("unexpected warns: %q", msgs)
		}
	})

	t.Run("explicit family inet with belt-omitted eBGP RR-client emits exactly one warn (single-pass cache)", func(t *testing.T) {
		h := &captureWarnHandler17023{}
		orig := slog.Default()
		slog.SetDefault(slog.New(h))
		t.Cleanup(func() { slog.SetDefault(orig) })

		bgp := &config.BGPConfig{
			LocalAS: 65001,
			Neighbors: []*config.BGPNeighbor{
				{Address: "192.0.2.1", PeerAS: 65002, FamilyInet: true, RouteReflectorClient: true},
			},
		}
		got := m.generateProtocols(nil, nil, bgp, nil, nil, "", 1, nil, nil)
		v4Block := extractIPv4AFBlock17023(t, got)
		if !strings.Contains(v4Block, "  neighbor 192.0.2.1 activate\n") {
			t.Errorf("explicit family inet must activate:\n%s", v4Block)
		}
		if strings.Contains(v4Block, "route-reflector-client") {
			t.Errorf("eBGP RR-client must remain belt-omitted:\n%s", v4Block)
		}
		if msgs := h.messages(); len(msgs) != 1 {
			t.Errorf("single-pass cache broken: warn count = %d, want 1; warns=%q", len(msgs), msgs)
		}
	})

	t.Run("family-less IPv6 peer with belt-omitted eBGP RR-client warns once from IPv6 only (strict IPv4 candidate gate)", func(t *testing.T) {
		h := &captureWarnHandler17023{}
		orig := slog.Default()
		slog.SetDefault(slog.New(h))
		t.Cleanup(func() { slog.SetDefault(orig) })

		bgp := &config.BGPConfig{
			LocalAS: 65001,
			Neighbors: []*config.BGPNeighbor{
				{Address: "2001:db8::1", PeerAS: 65002, RouteReflectorClient: true},
			},
		}
		got := m.generateProtocols(nil, nil, bgp, nil, nil, "", 1, nil, nil)
		v4Block := extractIPv4AFBlock17023(t, got)
		if !strings.Contains(v4Block, "  no neighbor 2001:db8::1 activate\n") {
			t.Errorf("IPv6 peer must stay disabled in ipv4:\n%s", v4Block)
		}
		if strings.Contains(v4Block, "  neighbor 2001:db8::1 activate\n") {
			t.Errorf("IPv6 peer must not activate in ipv4:\n%s", v4Block)
		}
		v6Block := extractIPv6AFBlock17023(t, got)
		if !strings.Contains(v6Block, "  neighbor 2001:db8::1 activate\n") {
			t.Errorf("IPv6 peer must activate inside ipv6 unicast block:\n%s", v6Block)
		}
		if strings.Contains(v6Block, "route-reflector-client") {
			t.Errorf("eBGP RR-client must remain belt-omitted inside ipv6 block:\n%s", v6Block)
		}
		if msgs := h.messages(); len(msgs) != 1 {
			t.Errorf("IPv4 candidate gate leaked onto IPv6 peer: warn count = %d, want 1; warns=%q", len(msgs), msgs)
		}
	})

	t.Run("unrenderable-family IPv4 peer with belt-omitted eBGP RR-client stays disabled with zero warns", func(t *testing.T) {
		h := &captureWarnHandler17023{}
		orig := slog.Default()
		slog.SetDefault(slog.New(h))
		t.Cleanup(func() { slog.SetDefault(orig) })

		bgp := &config.BGPConfig{
			LocalAS: 65001,
			Neighbors: []*config.BGPNeighbor{
				{Address: "192.0.2.1", PeerAS: 65002, UnsupportedInetSAFI: true, RouteReflectorClient: true},
			},
		}
		got := m.generateProtocols(nil, nil, bgp, nil, nil, "", 1, nil, nil)
		v4Block := extractIPv4AFBlock17023(t, got)
		if !strings.Contains(v4Block, "  no neighbor 192.0.2.1 activate\n") {
			t.Errorf("unrenderable-family peer must be explicitly disabled in ipv4:\n%s", v4Block)
		}
		if strings.Contains(v4Block, "  neighbor 192.0.2.1 activate\n") {
			t.Errorf("unrenderable-family peer must not activate in ipv4:\n%s", v4Block)
		}
		if msgs := h.messages(); len(msgs) != 0 {
			t.Errorf("unrenderable-family peer must not be probed by IPv4 renderer: warn count = %d, warns=%q", len(msgs), msgs)
		}
	})
}

func builderParamName17023(fn *ast.FuncDecl) string {
	if fn == nil || fn.Type == nil || fn.Type.Params == nil {
		return ""
	}
	for _, field := range fn.Type.Params.List {
		star, ok := field.Type.(*ast.StarExpr)
		if !ok {
			continue
		}
		sel, ok := star.X.(*ast.SelectorExpr)
		if !ok {
			continue
		}
		pkgIdent, ok := sel.X.(*ast.Ident)
		if ok && pkgIdent.Name == "strings" && sel.Sel.Name == "Builder" && len(field.Names) > 0 {
			return field.Names[0].Name
		}
	}
	return ""
}

func isStringsBuilderType17023(expr ast.Expr) bool {
	if star, ok := expr.(*ast.StarExpr); ok {
		expr = star.X
	}
	sel, ok := expr.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	pkgIdent, ok := sel.X.(*ast.Ident)
	return ok && pkgIdent.Name == "strings" && sel.Sel.Name == "Builder"
}

// #17023 AST completeness guard: parse pkg/frr/protocols_render_bgp.go and
// verify that:
//  1. Every reference to the *strings.Builder inside renderBGPNeighborAFBody
//     is a direct, non-aliased, statically inspectable write (named helper or
//     literal fmt.Fprintf/io.WriteString/b.WriteString), with exact 1:1
//     multiplicity against bgpFamilyLessIPv4PlacementCases17023.
//  2. The deleted parallel placement booleans are absent from
//     protocols_render_bgp.go.
//  3. `neighbor %s activate` is emitted in exactly one function
//     (writeBGPNeighborAF), whose body contains ONLY that fmt.Fprintf and
//     b.WriteString(entry.body), and neither AF emit loop in renderBGP16125
//     performs any extra builder writes around writeBGPNeighborAF.
func TestBGPNeighborAFBodyASTCompletenessGuard17023(t *testing.T) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "protocols_render_bgp.go", nil, 0)
	if err != nil {
		t.Fatalf("parse protocols_render_bgp.go: %v", err)
	}

	var renderBGPFn, bodyFn, writeFn *ast.FuncDecl
	var activateSites []string
	var bodyCallAFs []string
	writeNeighborAFCalls := 0
	forbiddenIdents := map[string]bool{
		"hasAF" + "NeighborAttributes": true,
		"policyDefault":                true,
		"hasOwnPolicy":                 true,
		"needsDefaultExport":           true,
	}

	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Body == nil {
			continue
		}
		switch fn.Name.Name {
		case "renderBGP16125":
			renderBGPFn = fn
		case "renderBGPNeighborAFBody":
			bodyFn = fn
		case "writeBGPNeighborAF":
			writeFn = fn
		}
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			if id, ok := n.(*ast.Ident); ok && forbiddenIdents[id.Name] {
				t.Errorf("forbidden parallel placement identifier %q re-introduced in %s at %s",
					id.Name, fn.Name.Name, fset.Position(id.Pos()))
			}
			lit, ok := n.(*ast.BasicLit)
			if ok && lit.Kind == token.STRING {
				s, err := strconv.Unquote(lit.Value)
				if err == nil && strings.Contains(s, "neighbor %s activate") && !strings.Contains(s, "no neighbor %s activate") {
					activateSites = append(activateSites, fn.Name.Name)
				}
			}
			if fn.Name.Name == "renderBGP16125" {
				if call, ok := n.(*ast.CallExpr); ok {
					switch fun := call.Fun.(type) {
					case *ast.Ident:
						if fun.Name == "writeBGPNeighborAF" {
							writeNeighborAFCalls++
						}
					case *ast.SelectorExpr:
						if fun.Sel.Name == "renderBGPNeighborAFBody" && len(call.Args) >= 2 {
							if afID, ok := call.Args[1].(*ast.Ident); ok {
								bodyCallAFs = append(bodyCallAFs, afID.Name)
							}
						}
					}
				}
			}
			return true
		})
	}

	if len(activateSites) != 1 || activateSites[0] != "writeBGPNeighborAF" {
		t.Errorf("expected exactly one `neighbor %%s activate` emission site in writeBGPNeighborAF, found %v", activateSites)
	}
	if len(bodyCallAFs) != 2 || bodyCallAFs[0] != "bgpAFInet" || bodyCallAFs[1] != "bgpAFInet6" {
		t.Errorf("expected single-pass renderBGPNeighborAFBody calls [bgpAFInet bgpAFInet6] in renderBGP16125, found %v", bodyCallAFs)
	}
	if writeNeighborAFCalls != 2 {
		t.Errorf("expected both IPv4 and IPv6 loops in renderBGP16125 to call writeBGPNeighborAF (2 calls), found %d", writeNeighborAFCalls)
	}
	if bodyFn == nil {
		t.Fatal("renderBGPNeighborAFBody not found in protocols_render_bgp.go")
	}
	if writeFn == nil {
		t.Fatal("writeBGPNeighborAF not found in protocols_render_bgp.go")
	}
	if renderBGPFn == nil {
		t.Fatal("renderBGP16125 not found in protocols_render_bgp.go")
	}

	// Guard 1: renderBGPNeighborAFBody — every reference to the *strings.Builder
	// parameter must be accounted for as a direct, non-aliased write or helper call,
	// with no dynamic/non-literal writes and exact multiplicity 1 per emitter key.
	builderParam := builderParamName17023(bodyFn)
	if builderParam == "" {
		t.Fatal("renderBGPNeighborAFBody has no *strings.Builder parameter")
	}

	allBuilderIdents := make(map[*ast.Ident]bool)
	accountedIdents := make(map[*ast.Ident]bool)
	discovered := make(map[string]int)

	ast.Inspect(bodyFn.Body, func(n ast.Node) bool {
		if id, ok := n.(*ast.Ident); ok && id.Name == builderParam {
			allBuilderIdents[id] = true
			return true
		}
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		// Case 1: direct method call on the builder (only literal b.WriteString is allowed).
		if sel, ok := call.Fun.(*ast.SelectorExpr); ok {
			if id, ok := sel.X.(*ast.Ident); ok && id.Name == builderParam && strings.HasPrefix(sel.Sel.Name, "Write") {
				accountedIdents[id] = true
				if sel.Sel.Name == "WriteString" && len(call.Args) == 1 {
					if lit, ok := call.Args[0].(*ast.BasicLit); ok && lit.Kind == token.STRING {
						if s, err := strconv.Unquote(lit.Value); err == nil {
							discovered["write:"+strings.ReplaceAll(s, "\n", `\n`)]++
							return true
						}
					}
				}
				t.Errorf("non-literal or unsupported direct builder write %s.%s at %s; use literal WriteString/fmt.Fprintf or a named helper registered in #17023 placement table",
					builderParam, sel.Sel.Name, fset.Position(call.Pos()))
				return true
			}
		}

		// Case 2: direct call passing the builder as an argument (fmt.Fprintf, io.WriteString, or helper).
		var builderArgIdents []*ast.Ident
		for _, arg := range call.Args {
			if id, ok := arg.(*ast.Ident); ok && id.Name == builderParam {
				builderArgIdents = append(builderArgIdents, id)
			}
		}
		if len(builderArgIdents) == 0 {
			return true
		}
		for _, id := range builderArgIdents {
			accountedIdents[id] = true
		}

		switch fun := call.Fun.(type) {
		case *ast.Ident:
			discovered["helper:"+fun.Name]++
		case *ast.SelectorExpr:
			if pkgIdent, ok := fun.X.(*ast.Ident); ok && (pkgIdent.Name == "fmt" || pkgIdent.Name == "io") {
				allowed := (pkgIdent.Name == "fmt" && fun.Sel.Name == "Fprintf") ||
					(pkgIdent.Name == "io" && fun.Sel.Name == "WriteString")
				firstArgIsBuilder := len(call.Args) >= 2 && call.Args[0] == builderArgIdents[0]
				if allowed && firstArgIsBuilder {
					if lit, ok := call.Args[1].(*ast.BasicLit); ok && lit.Kind == token.STRING {
						if s, err := strconv.Unquote(lit.Value); err == nil {
							discovered[pkgIdent.Name+":"+strings.ReplaceAll(s, "\n", `\n`)]++
							return true
						}
					}
				}
				t.Errorf("non-literal or unsupported %s.%s builder write at %s; use literal fmt.Fprintf/io.WriteString or a named helper registered in #17023 placement table",
					pkgIdent.Name, fun.Sel.Name, fset.Position(call.Pos()))
			} else {
				discovered["helper:"+fun.Sel.Name]++
			}
		default:
			t.Errorf("unrecognized builder-writing call at %s; register it in TestBGPNeighborAFBodyASTCompletenessGuard17023",
				fset.Position(call.Pos()))
		}
		return true
	})

	for id := range allBuilderIdents {
		if !accountedIdents[id] {
			t.Errorf("unaccounted reference to builder %q in renderBGPNeighborAFBody at %s (aliasing or indirect use is forbidden by #17023 AST guard)",
				builderParam, fset.Position(id.Pos()))
		}
	}

	if len(discovered) == 0 {
		t.Fatal("AST guard discovered 0 emitters in renderBGPNeighborAFBody")
	}

	covered := make(map[string]bool)
	for _, tc := range bgpFamilyLessIPv4PlacementCases17023() {
		covered[tc.emitterKey] = true
	}

	for key, count := range discovered {
		if count != 1 {
			t.Errorf("emitter %q appears %d times in renderBGPNeighborAFBody (want 1) (#17023)", key, count)
		}
		if !covered[key] {
			t.Errorf("emitter %q in renderBGPNeighborAFBody has no placement test row in bgpFamilyLessIPv4PlacementCases17023 (#17023)", key)
		}
	}
	for key := range covered {
		if discovered[key] == 0 {
			t.Errorf("stale emitterKey %q in bgpFamilyLessIPv4PlacementCases17023 no longer exists in renderBGPNeighborAFBody (#17023)", key)
		}
	}

	// Guard 2: writeBGPNeighborAF must contain ONLY the single activate
	// fmt.Fprintf and b.WriteString(entry.body) — no hidden neighbor AF writes.
	writeBuilderParam := builderParamName17023(writeFn)
	if writeBuilderParam == "" {
		t.Fatal("writeBGPNeighborAF has no *strings.Builder parameter")
	}
	if len(writeFn.Body.List) != 2 {
		t.Errorf("writeBGPNeighborAF must contain exactly 2 statements (activate + body write), found %d", len(writeFn.Body.List))
	} else {
		writeAllIdents := make(map[*ast.Ident]bool)
		writeAccounted := make(map[*ast.Ident]bool)
		ast.Inspect(writeFn.Body, func(n ast.Node) bool {
			if id, ok := n.(*ast.Ident); ok && id.Name == writeBuilderParam {
				writeAllIdents[id] = true
			}
			return true
		})

		// Statement 0: fmt.Fprintf(b, "  neighbor %s activate\n", entry.addr)
		if exprStmt, ok := writeFn.Body.List[0].(*ast.ExprStmt); ok {
			if call, ok := exprStmt.X.(*ast.CallExpr); ok {
				if sel, ok := call.Fun.(*ast.SelectorExpr); ok {
					if pkgIdent, ok := sel.X.(*ast.Ident); ok && pkgIdent.Name == "fmt" && sel.Sel.Name == "Fprintf" && len(call.Args) == 3 {
						if bID, ok := call.Args[0].(*ast.Ident); ok && bID.Name == writeBuilderParam {
							if lit, ok := call.Args[1].(*ast.BasicLit); ok && lit.Kind == token.STRING {
								if s, err := strconv.Unquote(lit.Value); err == nil && s == "  neighbor %s activate\n" {
									writeAccounted[bID] = true
								}
							}
						}
					}
				}
			}
		}
		if len(writeAccounted) != 1 {
			t.Errorf("writeBGPNeighborAF statement 0 must be fmt.Fprintf(%s, \"  neighbor %%s activate\\n\", entry.addr)", writeBuilderParam)
		}

		// Statement 1: b.WriteString(entry.body)
		if exprStmt, ok := writeFn.Body.List[1].(*ast.ExprStmt); ok {
			if call, ok := exprStmt.X.(*ast.CallExpr); ok {
				if sel, ok := call.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "WriteString" && len(call.Args) == 1 {
					if bID, ok := sel.X.(*ast.Ident); ok && bID.Name == writeBuilderParam {
						if argSel, ok := call.Args[0].(*ast.SelectorExpr); ok && argSel.Sel.Name == "body" {
							writeAccounted[bID] = true
						}
					}
				}
			}
		}
		if len(writeAccounted) != 2 {
			t.Errorf("writeBGPNeighborAF statement 1 must be %s.WriteString(entry.body)", writeBuilderParam)
		}
		for id := range writeAllIdents {
			if !writeAccounted[id] {
				t.Errorf("unaccounted builder reference %q in writeBGPNeighborAF at %s",
					writeBuilderParam, fset.Position(id.Pos()))
			}
		}
	}

	// Guard 3: inside renderBGP16125, the two AF loops calling writeBGPNeighborAF
	// must perform NO other writes to the outer builder or any local strings.Builder
	// (every per-neighbor AF line must live in renderBGPNeighborAFBody).
	bgpBuilderParam := builderParamName17023(renderBGPFn)
	if bgpBuilderParam == "" {
		t.Fatal("renderBGP16125 has no *strings.Builder parameter")
	}
	var afEmitLoopBodies []*ast.BlockStmt
	ast.Inspect(renderBGPFn.Body, func(n ast.Node) bool {
		var loopBody *ast.BlockStmt
		switch stmt := n.(type) {
		case *ast.RangeStmt:
			loopBody = stmt.Body
		case *ast.ForStmt:
			loopBody = stmt.Body
		default:
			return true
		}
		if loopBody == nil {
			return true
		}
		callsWriteAF := false
		ast.Inspect(loopBody, func(inner ast.Node) bool {
			if call, ok := inner.(*ast.CallExpr); ok {
				if id, ok := call.Fun.(*ast.Ident); ok && id.Name == "writeBGPNeighborAF" {
					callsWriteAF = true
				}
			}
			return true
		})
		if callsWriteAF {
			afEmitLoopBodies = append(afEmitLoopBodies, loopBody)
			return false
		}
		return true
	})

	if len(afEmitLoopBodies) != 2 {
		t.Errorf("expected 2 AF emit loops calling writeBGPNeighborAF in renderBGP16125, found %d", len(afEmitLoopBodies))
	}
	for idx, loopBody := range afEmitLoopBodies {
		outerIdents := make(map[*ast.Ident]bool)
		outerAccounted := make(map[*ast.Ident]bool)
		localBuilders := make(map[string]bool)
		localIdents := make(map[*ast.Ident]bool)
		localAccounted := make(map[*ast.Ident]bool)

		// First pass: find any local strings.Builder declarations inside the loop.
		ast.Inspect(loopBody, func(n ast.Node) bool {
			switch node := n.(type) {
			case *ast.ValueSpec:
				if isStringsBuilderType17023(node.Type) {
					for _, name := range node.Names {
						localBuilders[name.Name] = true
						localAccounted[name] = true
					}
				}
			case *ast.AssignStmt:
				for i, rhs := range node.Rhs {
					if comp, ok := rhs.(*ast.CompositeLit); ok && isStringsBuilderType17023(comp.Type) && i < len(node.Lhs) {
						if id, ok := node.Lhs[i].(*ast.Ident); ok {
							localBuilders[id.Name] = true
							localAccounted[id] = true
						}
					}
				}
			}
			return true
		})

		// Second pass: account for outer builder and local builder references.
		// Track non-variable identifiers (struct field keys in renderedBGPNeighborAF{body: ...}
		// and selector field/method names) so field names matching a local builder
		// variable name are never mistaken for variable references.
		nonVarIdents := make(map[*ast.Ident]bool)
		ast.Inspect(loopBody, func(n ast.Node) bool {
			switch node := n.(type) {
			case *ast.SelectorExpr:
				nonVarIdents[node.Sel] = true
			case *ast.CompositeLit:
				if _, isMap := node.Type.(*ast.MapType); !isMap {
					for _, elt := range node.Elts {
						if kv, ok := elt.(*ast.KeyValueExpr); ok {
							if kID, ok := kv.Key.(*ast.Ident); ok {
								nonVarIdents[kID] = true
							}
						}
					}
				}
			}
			return true
		})

		ast.Inspect(loopBody, func(n ast.Node) bool {
			if id, ok := n.(*ast.Ident); ok {
				if nonVarIdents[id] {
					return true
				}
				if id.Name == bgpBuilderParam {
					outerIdents[id] = true
				}
				if localBuilders[id.Name] {
					localIdents[id] = true
				}
				return true
			}
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			if id, ok := call.Fun.(*ast.Ident); ok && id.Name == "writeBGPNeighborAF" && len(call.Args) >= 1 {
				if bID, ok := call.Args[0].(*ast.Ident); ok && bID.Name == bgpBuilderParam {
					outerAccounted[bID] = true
				}
			}
			if sel, ok := call.Fun.(*ast.SelectorExpr); ok {
				if sel.Sel.Name == "renderBGPNeighborAFBody" && len(call.Args) >= 1 {
					if unary, ok := call.Args[0].(*ast.UnaryExpr); ok && unary.Op == token.AND {
						if localID, ok := unary.X.(*ast.Ident); ok && localBuilders[localID.Name] {
							localAccounted[localID] = true
						}
					}
				}
				if sel.Sel.Name == "String" && len(call.Args) == 0 {
					if localID, ok := sel.X.(*ast.Ident); ok && localBuilders[localID.Name] {
						localAccounted[localID] = true
					}
				}
			}
			return true
		})

		for id := range outerIdents {
			if !outerAccounted[id] {
				t.Errorf("AF emit loop #%d in renderBGP16125 has non-writeBGPNeighborAF reference to outer builder %q at %s",
					idx, bgpBuilderParam, fset.Position(id.Pos()))
			}
		}
		for id := range localIdents {
			if !localAccounted[id] {
				t.Errorf("AF emit loop #%d in renderBGP16125 has unexpected write/use of local builder %q at %s",
					idx, id.Name, fset.Position(id.Pos()))
			}
		}
	}
}
