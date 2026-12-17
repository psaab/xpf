package durationaudit

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/configstore"
	"github.com/psaab/xpf/pkg/lb"
)

// #8642: a repo-wide census of `time.Duration(x) * time.<Unit>` sites, so the
// NINETEENTH unbounded config knob reds here instead of shipping.
//
// THE FAMILY. A config seconds/milliseconds knob is stored by the compiler as a
// plain `int` from `strconv.Atoi` with no range check, and a consumer computes
// `time.Duration(n) * time.Second`. Past `MaxDurationSeconds` the multiply
// overflows int64 nanoseconds and WRAPS — and the residue can be small and
// POSITIVE (`gcd(1e9, 2^64) = 512`, so 512ns for seconds; `gcd(1e6, 2^64) = 64`
// for milliseconds). Every guard this swept was `<= 0` or `> 0`, and every one
// of them is blind to that by construction: **a guard asking "is it nonsense in
// the obvious direction" cannot see wrap, because wrap is not nonsense.**
//
// The project fixed this family FOUR times one package at a time (#5705, #5723,
// #6769, #8597) before #8642 counted what was left. Five private copies of one
// three-line clamp is how the sixth site gets missed.
//
// WHY THIS PARSES RATHER THAN GREPS. A regex over the same pattern is wrong in
// both directions, measured:
//
//   - It counts PROSE. `pkg/config/schema_interfaces.go` has a `valueDesc`
//     string that describes this very hazard; a grep scores it as an instance.
//   - It counts the multiply INSIDE a bounding helper, after the bound — which
//     made all five already-fixed packages look unswept when the census was
//     first run against them.
//
// WHY A FIXPOINT RATHER THAN AN ALLOWLIST (the #8629 shape). A site is safe when
// its operand is bounded, OR when it comes from a function that bounds it. That
// accepts the shared converters and each package's own hardening helper by
// CONSTRUCTION, rather than by a hand-maintained exemption list that would
// happily keep blessing a helper which had stopped bounding.

// unitFactor names the time units whose multiply can overflow from a plausible
// config integer. Hour/Minute are included because #5784 was the minutes
// straggler of this same class.
var overflowUnits = map[string]bool{
	"Second": true, "Millisecond": true, "Minute": true, "Hour": true,
}

// checkedUnitCeilings lists the overflow-point ceiling constants accepted per
// time unit (#8642, #20871). Every constant listed here is value-checked below
// its unit's int64-nanosecond overflow point in
// TestEveryRecognisedCeilingIsBelowItsOverflowPoint8642.
var checkedUnitCeilings = map[string]map[string]bool{
	"Second": {
		"MaxDurationSeconds":    true,
		"MaxEventWithinSeconds": true,
		"MaxAgentTTLSeconds":    true,
	},
	"Millisecond": {
		"MaxDurationMillis": true,
	},
	"Minute": {
		"MaxDurationMinutes":        true,
		"MaxCommitConfirmedMinutes": true,
	},
}

func isBoundingConstantForUnit(name, unit string) bool {
	return checkedUnitCeilings[unit][name]
}

func unitOverflowMax(unit string) (int64, bool) {
	switch unit {
	case "Second":
		return config.MaxDurationSeconds, true
	case "Millisecond":
		return config.MaxDurationMillis, true
	case "Minute":
		return config.MaxDurationMinutes, true
	case "Hour":
		return config.MaxDurationMinutes / 60, true
	default:
		return 0, false
	}
}

type site struct {
	file string
	line int
	fn   string
}

// isDurationMultiply reports whether e is `time.Duration(<ident>) * time.<Unit>`
// with a NON-CONSTANT operand, returning the full dotted operand path and time unit.
func isDurationMultiply(e ast.Expr) (operand, unit string, ok bool) {
	bin, isBin := e.(*ast.BinaryExpr)
	if !isBin || bin.Op != token.MUL {
		return "", "", false
	}
	unitSel, isUnit := bin.Y.(*ast.SelectorExpr)
	if !isUnit {
		return "", "", false
	}
	if pkg, _ := unitSel.X.(*ast.Ident); pkg == nil || pkg.Name != "time" || !overflowUnits[unitSel.Sel.Name] {
		return "", "", false
	}
	call, isCall := bin.X.(*ast.CallExpr)
	if !isCall || len(call.Args) != 1 {
		return "", "", false
	}
	conv, isConv := call.Fun.(*ast.SelectorExpr)
	if !isConv {
		return "", "", false
	}
	if pkg, _ := conv.X.(*ast.Ident); pkg == nil || pkg.Name != "time" || conv.Sel.Name != "Duration" {
		return "", "", false
	}
	switch call.Args[0].(type) {
	case *ast.Ident, *ast.SelectorExpr:
		if op := exprOperandName(call.Args[0]); op != "" {
			return op, unitSel.Sel.Name, true
		}
	}
	return "", "", false
}

// exprOperandName extracts the full dotted variable/field path from e (e.g.
// "a.Timeout" rather than just "Timeout"), unwrapping parenthesized expressions
// and integer type conversions like int64(n) or uint64(x.Sec) (#20871).
func exprOperandName(e ast.Expr) string {
	for {
		switch v := e.(type) {
		case *ast.ParenExpr:
			e = v.X
		case *ast.CallExpr:
			if len(v.Args) != 1 {
				return ""
			}
			if id, ok := v.Fun.(*ast.Ident); ok {
				switch id.Name {
				case "int", "int64", "int32", "uint", "uint64", "uint32":
					e = v.Args[0]
					continue
				}
			}
			return ""
		case *ast.Ident:
			return v.Name
		case *ast.SelectorExpr:
			base := exprOperandName(v.X)
			if base == "" {
				return ""
			}
			return base + "." + v.Sel.Name
		default:
			return ""
		}
	}
}

// exprCeilingName extracts a trailing ceiling constant identifier name from e
// (e.g. MaxDurationSeconds or config.MaxDurationSeconds, optionally wrapped
// in parens or an integer type conversion).
func exprCeilingName(e ast.Expr) string {
	for {
		switch v := e.(type) {
		case *ast.ParenExpr:
			e = v.X
		case *ast.CallExpr:
			if len(v.Args) != 1 {
				return ""
			}
			if id, ok := v.Fun.(*ast.Ident); ok {
				switch id.Name {
				case "int", "int64", "int32", "uint", "uint64", "uint32":
					e = v.Args[0]
					continue
				}
			}
			return ""
		case *ast.Ident:
			return v.Name
		case *ast.SelectorExpr:
			return v.Sel.Name
		default:
			return ""
		}
	}
}

func trailingIdent(path string) string {
	if idx := strings.LastIndexByte(path, '.'); idx >= 0 {
		return path[idx+1:]
	}
	return path
}

// condGuardsOperandForUnit structurally checks whether cond proves an upper
// bound on operand against a checked ceiling constant for unit (#20871).
//
// Soundness over boolean connectives:
//   - rejectHigh == true (an `if cond { return/clamp }` guard): cond may be a
//     disjunction (`A || B`), because if either side rejects high values the
//     guard fires whenever operand exceeds the ceiling. Conjunctions (`flag &&
//     operand > Max`) and negations (`!(operand > Max)`) do NOT guarantee
//     rejection and return false.
//   - rejectHigh == false (an `if cond { use(operand) }` admission guard): cond
//     may be a conjunction (`A && B`), because both sides must hold to enter the
//     body. Disjunctions (`flag || operand <= Max`) and negations return false.
func condGuardsOperandForUnit(cond ast.Expr, operand, unit string, rejectHigh bool) bool {
	if cond == nil {
		return false
	}
	switch c := cond.(type) {
	case *ast.ParenExpr:
		return condGuardsOperandForUnit(c.X, operand, unit, rejectHigh)
	case *ast.UnaryExpr:
		return false
	case *ast.BinaryExpr:
		switch c.Op {
		case token.LOR:
			if !rejectHigh {
				return false
			}
			return condGuardsOperandForUnit(c.X, operand, unit, true) ||
				condGuardsOperandForUnit(c.Y, operand, unit, true)
		case token.LAND:
			if rejectHigh {
				return false
			}
			return condGuardsOperandForUnit(c.X, operand, unit, false) ||
				condGuardsOperandForUnit(c.Y, operand, unit, false)
		case token.GTR, token.GEQ:
			if rejectHigh {
				return exprOperandName(c.X) == operand && isBoundingConstantForUnit(exprCeilingName(c.Y), unit)
			}
			return exprOperandName(c.Y) == operand && isBoundingConstantForUnit(exprCeilingName(c.X), unit)
		case token.LSS, token.LEQ:
			if rejectHigh {
				return exprOperandName(c.Y) == operand && isBoundingConstantForUnit(exprCeilingName(c.X), unit)
			}
			return exprOperandName(c.X) == operand && isBoundingConstantForUnit(exprCeilingName(c.Y), unit)
		default:
			return false
		}
	default:
		return false
	}
}

func isBoundedClampRHS(rhs ast.Expr, unit string) bool {
	if isBoundingConstantForUnit(exprCeilingName(rhs), unit) {
		return true
	}
	maxVal, ok := unitOverflowMax(unit)
	if !ok {
		return false
	}
	for {
		switch v := rhs.(type) {
		case *ast.ParenExpr:
			rhs = v.X
		case *ast.CallExpr:
			if len(v.Args) != 1 {
				return false
			}
			if id, ok := v.Fun.(*ast.Ident); ok {
				switch id.Name {
				case "int", "int64", "int32", "uint", "uint64", "uint32":
					rhs = v.Args[0]
					continue
				}
			}
			return false
		case *ast.BasicLit:
			if v.Kind != token.INT {
				return false
			}
			n, err := strconv.ParseInt(v.Value, 0, 64)
			return err == nil && n >= 0 && n <= maxVal
		default:
			return false
		}
	}
}

func blockTerminatesOrClamps(blk *ast.BlockStmt, operand, unit string) bool {
	if blk == nil || len(blk.List) == 0 {
		return false
	}
	for _, st := range blk.List {
		switch s := st.(type) {
		case *ast.ReturnStmt:
			return true
		case *ast.BranchStmt:
			if s.Tok == token.BREAK || s.Tok == token.CONTINUE {
				return true
			}
		case *ast.AssignStmt:
			if s.Tok != token.ASSIGN || len(s.Lhs) != len(s.Rhs) {
				continue
			}
			for i, lhs := range s.Lhs {
				if exprOperandName(lhs) == operand && isBoundedClampRHS(s.Rhs[i], unit) {
					return true
				}
			}
		}
	}
	return false
}

// stmtsBoundOperandBefore reports whether any statement in list strictly
// preceding targetPos establishes a checked ceiling bound on operand for unit,
// or wraps targetPos inside a positive in-range guard on operand for unit (#20871).
func stmtsBoundOperandBefore(list []ast.Stmt, targetPos token.Pos, operand, unit string) bool {
	for _, st := range list {
		if st.Pos() >= targetPos {
			break
		}
		if st.End() < targetPos {
			if ifs, ok := st.(*ast.IfStmt); ok {
				if condGuardsOperandForUnit(ifs.Cond, operand, unit, true) && blockTerminatesOrClamps(ifs.Body, operand, unit) {
					return true
				}
			}
			continue
		}
		// targetPos lies inside st: check if st itself is a guard or block enclosing targetPos.
		switch s := st.(type) {
		case *ast.BlockStmt:
			return stmtsBoundOperandBefore(s.List, targetPos, operand, unit)
		case *ast.IfStmt:
			if targetPos >= s.Body.Pos() && targetPos <= s.Body.End() {
				if condGuardsOperandForUnit(s.Cond, operand, unit, false) {
					return true
				}
				return stmtsBoundOperandBefore(s.Body.List, targetPos, operand, unit)
			}
			if s.Else != nil && targetPos >= s.Else.Pos() && targetPos <= s.Else.End() {
				if condGuardsOperandForUnit(s.Cond, operand, unit, true) {
					return true
				}
				switch els := s.Else.(type) {
				case *ast.BlockStmt:
					return stmtsBoundOperandBefore(els.List, targetPos, operand, unit)
				case *ast.IfStmt:
					return stmtsBoundOperandBefore([]ast.Stmt{els}, targetPos, operand, unit)
				}
			}
		case *ast.ForStmt:
			if s.Body != nil {
				return stmtsBoundOperandBefore(s.Body.List, targetPos, operand, unit)
			}
		case *ast.RangeStmt:
			if s.Body != nil {
				return stmtsBoundOperandBefore(s.Body.List, targetPos, operand, unit)
			}
		case *ast.SwitchStmt:
			if s.Body != nil {
				for _, c := range s.Body.List {
					if cc, ok := c.(*ast.CaseClause); ok && targetPos >= cc.Pos() && targetPos <= cc.End() {
						return stmtsBoundOperandBefore(cc.Body, targetPos, operand, unit)
					}
				}
			}
		}
	}
	return false
}

// durationMultiplyBoundedInFunc reports whether a specific duration multiply
// target (operand * unit) inside fn is proven bounded BEFORE target executes
// (#20871). An unrelated bounding helper call or ceiling check on a different
// variable or different unit does NOT clear target.
func durationMultiplyBoundedInFunc(fn *ast.FuncDecl, target ast.Expr, operand, unit string) bool {
	if fn == nil || fn.Body == nil {
		return false
	}
	// Multiplying a checked ceiling constant directly (e.g. time.Duration(config.MaxDurationSeconds)*time.Second).
	if isBoundingConstantForUnit(trailingIdent(operand), unit) {
		return true
	}
	return stmtsBoundOperandBefore(fn.Body.List, target.Pos(), operand, unit)
}

// repoRoot walks up to the module root so the census scans the tree rather than
// this package.
func repoRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	for i := 0; i < 8; i++ {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		dir = filepath.Dir(dir)
	}
	t.Fatal("could not find go.mod above the working directory")
	return ""
}

// censusDurationSites walks pkg/ and cmd/ and returns every unbounded site,
// plus the count of sites it classified as BOUNDED. The second number is what
// makes a degenerate scan distinguishable from a clean tree.
func censusDurationSites(t *testing.T) (unbounded []site, boundedCount int) {
	t.Helper()
	root := repoRoot(t)
	fset := token.NewFileSet()

	for _, top := range []string{"pkg", "cmd"} {
		err := filepath.Walk(filepath.Join(root, top), func(path string, info os.FileInfo, err error) error {
			if err != nil || info.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return err
			}
			f, perr := parser.ParseFile(fset, path, nil, 0)
			if perr != nil {
				return nil // an unparseable file is not this census's business
			}
			rel, _ := filepath.Rel(root, path)
			for _, decl := range f.Decls {
				fn, isFn := decl.(*ast.FuncDecl)
				if !isFn || fn.Body == nil {
					continue
				}
				ast.Inspect(fn.Body, func(n ast.Node) bool {
					e, isExpr := n.(ast.Expr)
					if !isExpr {
						return true
					}
					operand, unit, ok := isDurationMultiply(e)
					if !ok {
						return true
					}
					if durationMultiplyBoundedInFunc(fn, e, operand, unit) {
						boundedCount++
						return true
					}
					unbounded = append(unbounded, site{
						file: rel, line: fset.Position(e.Pos()).Line, fn: fn.Name.Name,
					})
					return true
				})
			}
			return nil
		})
		if err != nil {
			t.Fatalf("walk %s: %v", top, err)
		}
	}
	sort.Slice(unbounded, func(i, j int) bool {
		if unbounded[i].file != unbounded[j].file {
			return unbounded[i].file < unbounded[j].file
		}
		return unbounded[i].line < unbounded[j].line
	})
	return unbounded, boundedCount
}

// knownUnbounded is the pinned residue: sites that match the pattern, are NOT
// bounded, and carry a recorded verdict saying why that is correct.
//
// This is a verdict list, not an exemption list. Every entry names why the
// operand cannot come from an unbounded config int. A NEW site must either be
// bounded or be argued onto this list — which is the point of the census.
var knownUnbounded = map[string]string{
	// Runtime uptime, display only. Three copies of one line.
	"pkg/api/system.go":                           "upSec is process uptime, not config",
	"pkg/grpcapi/server_show_status.go":           "upSec is process uptime, not config",
	"pkg/cli/cli_show_system.go":                  "upSec is process uptime, not config",
	"pkg/dataplane/userspace/format/wireguard.go": "age is a runtime handshake age, display only",
	"pkg/flowexport/netflow.go":                   "ts.Sec is a packet timestamp",
	// Wire-supplied, and bounded by the wire field's own width: the LLDP TTL is
	// a 2-byte TLV clamped to [0,0xffff] (lldp.go:886), so the max is ~18h.
	// The ONLY attacker-influenced operand in the census, and safe by a bound
	// nobody wrote for arithmetic reasons — see the #8642 verdict table.
	"pkg/lldp/lldp.go": "neighbor.TTL is a 2-byte wire TLV clamped to [0,0xffff]",
	// capacity is clamped by resolvePendingCapacity before use. Note its own
	// post-multiply `w > pendingTTL` check would NOT have saved it: a wrapped
	// small-positive passes that comparison, same blindness as a `<= 0` guard.
	"pkg/dhcprelay/pending.go": "capacity is clamped by resolvePendingCapacity",
	// RA wire-field lifetimes. Same arithmetic, DIFFERENT harm: these encode
	// into RA option fields rather than arming a timer, so a wrapped value is a
	// wrong advertised lifetime, not a storm. The correct ceiling is the wire
	// field width (16- or 32-bit per field) and the fallback direction has to
	// be argued per field — RouterLifetime 0 means "not a default router",
	// which is a live behaviour change, not a safe default. Deliberately NOT
	// guessed at in this sweep; the timer site in the same file IS fixed.
	"pkg/ra/sender.go": "RA wire-field lifetimes; wire-width bound + per-field fallback, tracked separately",
	// Argued in place: minutes*time.Minute cannot overflow from the clamped
	// input (#5784), and store_commit carries its own written argument.
	"pkg/daemon/daemon_archive_timer.go": "clamped to MaxDurationMinutes (#5784)",
	"pkg/configstore/store_commit.go":    "carries a written non-overflow argument",
	// Both multiplies in sync_conn_sweep.go use runtime-derived scan seconds,
	// never a raw config value: primaryLivenessScanIntervalForTimeout clamps
	// to [initialPrimaryLivenessScanIntervalSeconds=1,
	// maxPrimaryLivenessScanIntervalSeconds=10]. requestedScanSeconds (:35)
	// reaches sweepWakeScanIntervalSeconds only via wakeSyncSweepForInterval
	// from that clamp or the 1s initial, and its CAS-min only ever lowers it;
	// scanSeconds (:70) is stored only from that clamp, the 1s initial, or
	// minimumLivenessScanInterval (min of 10, clamped per-session values, and
	// pending, itself only ever clamped or initial). Max 10s cannot overflow.
	// The pinned count is 2: StartSyncSweep and capSweepIntervalForLiveness.
	"pkg/cluster/sync_conn_sweep.go": "scan seconds clamped to [1,10] by primaryLivenessScanIntervalForTimeout; CAS-min only lowers",
	// RFC 6887 wire lifetimes are uint32 seconds (max 0xffffffff ~= 136.1y <
	// MaxDurationSeconds ~= 292.4y), so time.Duration(u32)*time.Second cannot
	// overflow int64 nanoseconds.
	"pkg/pcp/ha_sync.go": "rec.RemainingSec is a uint32 RFC 6887 lifetime (max ~136y < MaxDurationSeconds)",
	"pkg/pcp/server.go":  "lifetime is a uint32 RFC 6887 lifetime clamped by uint32 config bounds (max ~136y < MaxDurationSeconds)",
	// HA wire-decoded uint32 seconds/milliseconds (max ~136y / ~49.7d < int64 Duration overflow).
	"pkg/cluster/sync_pd_pio_20144.go": "secs is a uint32 wire field (max ~136y < MaxDurationSeconds), then clamped to maxPDPIODeprecateLife",
	"pkg/tailscale/derp_proto.go":      "recMs/tryMs are uint32 DERP FrameRestarting fields (max ~49.7d < MaxDurationMillis)",
	// Surfaced by #20871 per-operand tightening (previously masked by MaxAgentTTLSeconds in the same function).
	"pkg/lb/replication_20174.go": "ae.RemainingMS peer-replicated remaining ms clamped to ttl after multiply; tracked follow-up for pre-multiply bound",
}

// Counts measured from censusDurationSites. Keep zero-site verdicts pinned too:
// a future multiply in one of those files is a new site, not old residue.
var knownUnboundedSiteCounts = map[string]int{
	"pkg/api/system.go":                           0,
	"pkg/grpcapi/server_show_status.go":           0,
	"pkg/cli/cli_show_system.go":                  0,
	"pkg/dataplane/userspace/format/wireguard.go": 1,
	"pkg/flowexport/netflow.go":                   1,
	"pkg/lldp/lldp.go":                            1,
	"pkg/dhcprelay/pending.go":                    1,
	"pkg/ra/sender.go":                            5,
	"pkg/daemon/daemon_archive_timer.go":          0,
	"pkg/configstore/store_commit.go":             0,
	"pkg/cluster/sync_conn_sweep.go":              2,
	"pkg/pcp/ha_sync.go":                          2,
	"pkg/pcp/server.go":                           2,
	"pkg/cluster/sync_pd_pio_20144.go":            1,
	"pkg/tailscale/derp_proto.go":                 2,
	"pkg/lb/replication_20174.go":                 1,
}

func durationSiteVerdictFindings(unbounded []site, verdicts map[string]string, pinnedCounts map[string]int) []string {
	actualCounts := make(map[string]int)
	var findings []string
	for _, s := range unbounded {
		actualCounts[s.file]++
		if _, known := verdicts[s.file]; !known {
			findings = append(findings, s.file+":"+itoa(s.line)+" in "+s.fn+"() has no recorded verdict")
		}
	}

	files := make([]string, 0, len(verdicts))
	for file := range verdicts {
		files = append(files, file)
	}
	sort.Strings(files)
	for _, file := range files {
		actual := actualCounts[file]
		pinned, hasPinnedCount := pinnedCounts[file]
		if !hasPinnedCount {
			findings = append(findings, file+": pinned count missing, actual "+itoa(actual)+
				"; bound the new site or re-argue the verdict and update the count")
		} else if actual != pinned {
			findings = append(findings, file+": pinned "+itoa(pinned)+", actual "+itoa(actual)+
				"; bound the new site or re-argue the verdict and update the count")
		}
	}
	return findings
}

func TestDurationSiteVerdictCounts8642(t *testing.T) {
	const file = "pkg/fixture/verdict.go"
	verdicts := map[string]string{file: "fixture verdict"}
	pinnedCounts := map[string]int{file: 2}
	makeSites := func(count int) []site {
		sites := make([]site, count)
		for i := range sites {
			sites[i] = site{file: file, line: i + 1, fn: "f"}
		}
		return sites
	}

	for _, tc := range []struct {
		name        string
		sites       []site
		wantFinding string
	}{
		{name: "exact count", sites: makeSites(2)},
		{name: "gained site", sites: makeSites(3), wantFinding: file + ": pinned 2, actual 3"},
		{name: "lost site", sites: makeSites(1), wantFinding: file + ": pinned 2, actual 1"},
		{
			name:        "non-verdicted site",
			sites:       append(makeSites(2), site{file: "pkg/fixture/new.go", line: 9, fn: "newSite"}),
			wantFinding: "pkg/fixture/new.go:9 in newSite() has no recorded verdict",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			findings := durationSiteVerdictFindings(tc.sites, verdicts, pinnedCounts)
			if tc.wantFinding == "" {
				if len(findings) != 0 {
					t.Fatalf("exact pinned count produced findings: %s", strings.Join(findings, "\n"))
				}
				return
			}
			joined := strings.Join(findings, "\n")
			if !strings.Contains(joined, tc.wantFinding) {
				t.Fatalf("findings %q do not contain %q", joined, tc.wantFinding)
			}
			if tc.name == "gained site" || tc.name == "lost site" {
				if !strings.Contains(joined, "bound the new site or re-argue the verdict and update the count") {
					t.Fatalf("count mismatch lacks remediation instruction: %s", joined)
				}
			}
		})
	}
}

// THE CENSUS. A new `time.Duration(x) * time.<Unit>` on an unbounded operand
// reds here.
func TestNoUnboundedConfigDurationMultiplies8642(t *testing.T) {
	unbounded, boundedCount := censusDurationSites(t)

	// DEGENERATE-FAILURE GUARD 1: a scan that recognises no BOUNDED site at all
	// — a broken parser, a renamed helper, a walk that found no files — reports
	// exactly what a clean tree reports. Require it to have seen the bounding
	// helpers actually working.
	if boundedCount < 8 {
		t.Fatalf("the census classified only %d sites as bounded. The tree has at "+
			"least the shared converters plus five package helpers, so a number "+
			"this low means the scan is not seeing what it claims to — and a "+
			"blind scan and a clean tree produce identical output", boundedCount)
	}

	findings := durationSiteVerdictFindings(unbounded, knownUnbounded, knownUnboundedSiteCounts)
	if len(findings) > 0 {
		t.Fatalf("unbounded time.Duration multiply verdict mismatch:\n  %s\n\n"+
			"This is the #8642 family. A config seconds/milliseconds knob reaches\n"+
			"`time.Duration(n) * time.<Unit>` with no ceiling, and past\n"+
			"MaxDurationSeconds (or MaxDurationMillis) the multiply WRAPS to a\n"+
			"small POSITIVE residue — 512ns for seconds, 64ns for milliseconds.\n"+
			"A `<= 0` or `> 0` guard cannot see that, because a wrapped value is\n"+
			"not nonsense; it is a plausible small interval.\n\n"+
			"Fix by converting through config.SecondsToDuration / MillisToDuration\n"+
			"/ MinutesToDuration, which bound at the OVERFLOW POINT and fall back\n"+
			"rather than clamp. Do NOT fix by adding a schema ceiling: a typed-leaf\n"+
			"violation is downgraded to a warning on the tolerant Store.Load /\n"+
			"peer-sync ingress, so a persisted or peer-pushed config never meets it.\n\n"+
			"If the operand genuinely cannot come from config, add it to\n"+
			"knownUnbounded with the reason and pin its site count.",
			strings.Join(findings, "\n  "))
	}
}

// DEGENERATE-FAILURE GUARD 2: the census must be able to SEE an unbounded site.
// Guard 1 proves it recognises bounded ones; without this, a classifier that
// called everything bounded would pass both the census and guard 1.
func TestTheCensusCanSeeAnUnboundedSite8642(t *testing.T) {
	src := `package p
import "time"
func f(n int) time.Duration { return time.Duration(n) * time.Second }`
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "x.go", src, 0)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	fn := firstFunc(t, f)
	var found bool
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		if e, ok := n.(ast.Expr); ok {
			if op, unit, is := isDurationMultiply(e); is {
				found = true
				if durationMultiplyBoundedInFunc(fn, e, op, unit) {
					t.Fatal("an unbounded function was classified as bounded — the census " +
						"would report a clean tree no matter what the tree contained")
				}
			}
		}
		return true
	})
	if !found {
		t.Fatal("isDurationMultiply did not recognise `time.Duration(n) * time.Second`")
	}
}

// And the converse: a function that DOES bound must be recognised, or every
// fixed site would red and the pressure would be to weaken the census.
func TestTheCensusRecognisesABoundedSite8642(t *testing.T) {
	src := `package p
import "time"
func f(n int, fb time.Duration) time.Duration {
	if int64(n) > MaxDurationSeconds { return fb }
	return time.Duration(n) * time.Second
}`
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "x.go", src, 0)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	fn := firstFunc(t, f)
	var checked bool
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		if e, ok := n.(ast.Expr); ok {
			if op, unit, is := isDurationMultiply(e); is {
				checked = true
				if !durationMultiplyBoundedInFunc(fn, e, op, unit) {
					t.Fatal("a function comparing against MaxDurationSeconds was NOT " +
						"recognised as bounded — every already-fixed site would red, and the " +
						"usual response to that noise is to weaken the guard")
				}
			}
		}
		return true
	})
	if !checked {
		t.Fatal("fixture multiply not found")
	}
}

// #20871: An unrelated SecondsToDuration call or guard on parameter A must NOT
// clear a raw duration multiply on parameter B in either statement order, nor
// may a later guard clear an earlier multiply, nor may a wrong-unit ceiling clear it.
func TestUnrelatedConversionOrGuardDoesNotClearRawMultiply20871(t *testing.T) {
	cases := []struct {
		name        string
		src         string
		wantBounded bool
	}{
		{
			name: "helper_before_raw_other_param",
			src: `package p
import ("time"; "github.com/psaab/xpf/pkg/config")
func f(a, b int) time.Duration {
	_ = config.SecondsToDuration(a, 0)
	return time.Duration(b) * time.Second
}`,
			wantBounded: false,
		},
		{
			name: "raw_other_param_before_helper",
			src: `package p
import ("time"; "github.com/psaab/xpf/pkg/config")
func f(a, b int) time.Duration {
	d := time.Duration(b) * time.Second
	_ = config.SecondsToDuration(a, 0)
	return d
}`,
			wantBounded: false,
		},
		{
			name: "guard_on_other_param_only",
			src: `package p
import "time"
func f(a, b int) time.Duration {
	if int64(a) > MaxDurationSeconds { return 0 }
	return time.Duration(b) * time.Second
}`,
			wantBounded: false,
		},
		{
			name: "guard_after_multiply",
			src: `package p
import "time"
func f(b int) time.Duration {
	d := time.Duration(b) * time.Second
	if int64(b) > MaxDurationSeconds { return 0 }
	return d
}`,
			wantBounded: false,
		},
		{
			name: "wrong_unit_ceiling",
			src: `package p
import "time"
func f(b int) time.Duration {
	if int64(b) > MaxDurationSeconds { return 0 }
	return time.Duration(b) * time.Minute
}`,
			wantBounded: false,
		},
		{
			name: "conjunction_under_reject_high_does_not_bound",
			src: `package p
import "time"
func f(flag bool, b int) time.Duration {
	if flag && int64(b) > MaxDurationSeconds { return 0 }
	return time.Duration(b) * time.Second
}`,
			wantBounded: false,
		},
		{
			name: "negated_guard_does_not_bound",
			src: `package p
import "time"
func f(b int) time.Duration {
	if !(int64(b) > MaxDurationSeconds) { return 0 }
	return time.Duration(b) * time.Second
}`,
			wantBounded: false,
		},
		{
			name: "disjunction_under_admission_does_not_bound",
			src: `package p
import "time"
func f(flag bool, b int) time.Duration {
	if flag || int64(b) <= MaxDurationSeconds {
		return time.Duration(b) * time.Second
	}
	return 0
}`,
			wantBounded: false,
		},
		{
			name: "different_receiver_same_field_name_does_not_bound",
			src: `package p
import "time"
type cfg struct { Timeout int }
func f(a, b cfg) time.Duration {
	if int64(a.Timeout) > MaxDurationSeconds { return 0 }
	return time.Duration(b.Timeout) * time.Second
}`,
			wantBounded: false,
		},
		{
			name: "short_decl_shadowing_clamp_does_not_bound",
			src: `package p
import "time"
func f(b int) time.Duration {
	if int64(b) > MaxDurationSeconds {
		b := MaxDurationSeconds
		_ = b
	}
	return time.Duration(b) * time.Second
}`,
			wantBounded: false,
		},
		{
			name: "guarded_same_operand_control",
			src: `package p
import "time"
func f(a, b int) time.Duration {
	if int64(b) > MaxDurationSeconds { return 0 }
	return time.Duration(b) * time.Second
}`,
			wantBounded: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fset := token.NewFileSet()
			f, err := parser.ParseFile(fset, "x.go", tc.src, 0)
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			fn := firstFunc(t, f)
			found := 0
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				e, ok := n.(ast.Expr)
				if !ok {
					return true
				}
				op, unit, is := isDurationMultiply(e)
				if !is {
					return true
				}
				found++
				got := durationMultiplyBoundedInFunc(fn, e, op, unit)
				if got != tc.wantBounded {
					t.Fatalf("bounded = %v, want %v for operand=%q unit=%q", got, tc.wantBounded, op, unit)
				}
				return true
			})
			if found != 1 {
				t.Fatalf("found %d multiplies in fixture, want 1", found)
			}
		})
	}
}

// PROSE IS NOT A SITE. A grep counts the valueDesc string in
// pkg/config/schema_interfaces.go that describes this hazard; the parser must
// not.
func TestProseDescribingTheHazardIsNotASite8642(t *testing.T) {
	src := `package p
var d = struct{ valueDesc string }{
	valueDesc: "Bounded to keep time.Duration(sec)*time.Second from overflowing",
}`
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "x.go", src, 0)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	ast.Inspect(f, func(n ast.Node) bool {
		if e, ok := n.(ast.Expr); ok {
			if _, _, is := isDurationMultiply(e); is {
				t.Fatal("a STRING describing the hazard was counted as an instance " +
					"of it — the reason this census parses instead of grepping")
			}
		}
		return true
	})
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	return string(b)
}

// firstFunc returns the first FuncDecl in f. Indexing Decls[0] gets the IMPORT
// declaration, which is how the first draft of these two cells panicked rather
// than asserting.
func firstFunc(t *testing.T, f *ast.File) *ast.FuncDecl {
	t.Helper()
	for _, d := range f.Decls {
		if fn, ok := d.(*ast.FuncDecl); ok {
			return fn
		}
	}
	t.Fatal("fixture has no function declaration")
	return nil
}

// Recognition above is by NAME; this is the check that makes it sound. Every
// ceiling the census accepts as a bound must actually be at or below the point
// where its unit's multiply overflows — otherwise a site could "bound" against a
// number too large to help, and the census would bless it.
func TestEveryRecognisedCeilingIsBelowItsOverflowPoint8642(t *testing.T) {
	for _, tc := range []struct {
		name  string
		value int64
		max   int64
	}{
		{"config.MaxEventWithinSeconds", int64(config.MaxEventWithinSeconds), config.MaxDurationSeconds},
		{"config.MaxDurationSeconds", config.MaxDurationSeconds, config.MaxDurationSeconds},
		{"lb.MaxAgentTTLSeconds", int64(lb.MaxAgentTTLSeconds), config.MaxDurationSeconds},
		{"config.MaxDurationMillis", config.MaxDurationMillis, config.MaxDurationMillis},
		{"config.MaxDurationMinutes", config.MaxDurationMinutes, config.MaxDurationMinutes},
		{"configstore.MaxCommitConfirmedMinutes", int64(configstore.MaxCommitConfirmedMinutes), config.MaxDurationMinutes},
	} {
		if tc.value > tc.max {
			t.Errorf("%s = %d exceeds its unit's overflow point %d — a site "+
				"comparing against it is NOT bounded, but the census accepts the "+
				"name as if it were", tc.name, tc.value, tc.max)
		}
	}
}
