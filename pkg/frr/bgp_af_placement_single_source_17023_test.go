package frr

import (
	"context"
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

func extractIPv4AFBlock17023(t *testing.T, rendered string) string {
	t.Helper()
	const startMarker = " address-family ipv4 unicast\n"
	idx := strings.Index(rendered, startMarker)
	if idx < 0 {
		t.Fatalf("missing %q in rendered config:\n%s", startMarker, rendered)
	}
	rest := rendered[idx:]
	end := strings.Index(rest, " exit-address-family\n")
	if end < 0 {
		t.Fatalf("unterminated ipv4 unicast block in rendered config:\n%s", rendered)
	}
	return rest[:end]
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
			if !strings.Contains(v4Block, wantActivate) {
				t.Errorf("ipv4 block missing activate line %q:\n%s", wantActivate, v4Block)
			}
			if !strings.Contains(v4Block, tc.wantLine) {
				t.Errorf("ipv4 block missing rendered attribute %q:\n%s", tc.wantLine, v4Block)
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
		if !strings.Contains(got, " address-family ipv6 unicast\n") || !strings.Contains(got, "  neighbor 2001:db8::1 activate\n") {
			t.Errorf("IPv6 peer must activate in ipv6:\n%s", got)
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

// #17023 AST completeness guard: parse pkg/frr/protocols_render_bgp.go and
// verify that:
//  1. Every statement/helper call inside renderBGPNeighborAFBody that writes
//     to its *strings.Builder has a corresponding placement row in
//     bgpFamilyLessIPv4PlacementCases17023 (CI fails if a new emitter is added
//     without placement coverage, or if a stale table row remains).
//  2. The deleted parallel placement booleans are absent from
//     protocols_render_bgp.go.
//  3. `neighbor %s activate` is emitted in exactly one function
//     (writeBGPNeighborAF), outside `no neighbor %s activate`.
func TestBGPNeighborAFBodyASTCompletenessGuard17023(t *testing.T) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "protocols_render_bgp.go", nil, 0)
	if err != nil {
		t.Fatalf("parse protocols_render_bgp.go: %v", err)
	}

	var bodyFn *ast.FuncDecl
	var activateSites []string
	var bodyCallAFs []string
	writeNeighborAFCalls := 0
	forbiddenIdents := map[string]bool{
		"policyDefault":      true,
		"hasOwnPolicy":       true,
		"needsDefaultExport": true,
	}

	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Body == nil {
			continue
		}
		if fn.Name.Name == "renderBGPNeighborAFBody" {
			bodyFn = fn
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

	// Identify the *strings.Builder parameter name dynamically so renaming it
	// cannot silently bypass the guard.
	builderParam := ""
	for _, field := range bodyFn.Type.Params.List {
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
			builderParam = field.Names[0].Name
			break
		}
	}
	if builderParam == "" {
		t.Fatal("renderBGPNeighborAFBody has no *strings.Builder parameter")
	}

	discovered := make(map[string]bool)
	ast.Inspect(bodyFn.Body, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		// Case 1: direct method call on the builder (e.g. b.WriteString(...)).
		if sel, ok := call.Fun.(*ast.SelectorExpr); ok {
			if id, ok := sel.X.(*ast.Ident); ok && id.Name == builderParam && strings.HasPrefix(sel.Sel.Name, "Write") {
				key := "write:" + sel.Sel.Name
				if len(call.Args) > 0 {
					if lit, ok := call.Args[0].(*ast.BasicLit); ok && lit.Kind == token.STRING {
						if s, err := strconv.Unquote(lit.Value); err == nil {
							key = "write:" + strings.ReplaceAll(s, "\n", `\n`)
						}
					}
				}
				discovered[key] = true
				return true
			}
		}

		// Case 2: call passing the builder as an argument (fmt.Fprintf, io.WriteString, or helper).
		passesBuilder := false
		for _, arg := range call.Args {
			if id, ok := arg.(*ast.Ident); ok && id.Name == builderParam {
				passesBuilder = true
				break
			}
		}
		if !passesBuilder {
			return true
		}

		switch fun := call.Fun.(type) {
		case *ast.Ident:
			discovered["helper:"+fun.Name] = true
		case *ast.SelectorExpr:
			if pkgIdent, ok := fun.X.(*ast.Ident); ok && (pkgIdent.Name == "fmt" || pkgIdent.Name == "io") {
				if len(call.Args) >= 2 {
					if lit, ok := call.Args[1].(*ast.BasicLit); ok && lit.Kind == token.STRING {
						if s, err := strconv.Unquote(lit.Value); err == nil {
							discovered["fmt:"+strings.ReplaceAll(s, "\n", `\n`)] = true
							return true
						}
					}
				}
				discovered["fmt:dynamic:"+fun.Sel.Name] = true
			} else {
				discovered["helper:"+fun.Sel.Name] = true
			}
		default:
			t.Errorf("unrecognized builder-writing call at %s; register it in TestBGPNeighborAFBodyASTCompletenessGuard17023",
				fset.Position(call.Pos()))
		}
		return true
	})

	if len(discovered) == 0 {
		t.Fatal("AST guard discovered 0 emitters in renderBGPNeighborAFBody")
	}

	covered := make(map[string]bool)
	for _, tc := range bgpFamilyLessIPv4PlacementCases17023() {
		covered[tc.emitterKey] = true
	}

	for key := range discovered {
		if !covered[key] {
			t.Errorf("emitter %q in renderBGPNeighborAFBody has no placement test row in bgpFamilyLessIPv4PlacementCases17023 (#17023)", key)
		}
	}
	for key := range covered {
		if !discovered[key] {
			t.Errorf("stale emitterKey %q in bgpFamilyLessIPv4PlacementCases17023 no longer exists in renderBGPNeighborAFBody (#17023)", key)
		}
	}
}
