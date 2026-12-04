package daemon

// hostauth_nft_guard_17319_test.go — #17319 (R4-Q30-01):
//
// Closes the #15539 dual-accessor hazard where raw `nftInstaller` remained
// beside `hostAuthNftInstaller14969()`, letting the early-input barrier
// handoff/rearm paths (and other daemon nft callers) bypass the host-auth
// generation fence, and where `setEarlyInputHandoffDone` wrote the durable
// handoff marker and latched `earlyInputHandoffDone` without re-checking the
// generation.
//
// Coverage:
//   - AST guard pinning that no non-test file in pkg/daemon references
//     `nftInstaller`, `hostAuthNftInstaller14969`, `nftInstallerImpl` outside
//     its declaration and `nftInst()`, `guardedNftInstaller14969` (or `.Installer`)
//     outside its daemon_nft.go wrapper/helper declarations, or
//     `NewNetlinkInstaller` outside `var nftInstallerImpl`.
//   - Reflection + AST completeness guard over BOTH `xnft.Installer` and the
//     concrete `*netlinkInstaller` (`reflect.TypeOf(xnft.NewNetlinkInstaller())`)
//     requiring every mutator's `Body.List[0]` to be an unconditional leading
//     `if err := checkHostAuthSeam14969(); err != nil { return ... }`, cross-
//     checking that every declared guarded mutator is dynamically tested under
//     a superseded generation, and verifying read-only probes pass through.
//   - Owner-driven mid-owner supersede tests across teardown, real-install,
//     fallback, bootstrap-rearm, and lo0 arms, plus marker-lock TOCTOU /
//     0-byte-residue tests for `setEarlyInputHandoffDone` and
//     `clearEarlyInputHandoffMarker`.

import (
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/config"
	dpuserspace "github.com/psaab/xpf/pkg/dataplane/userspace"
	xnft "github.com/psaab/xpf/pkg/nftables"
)

func isolateHandoffMarkers17319(t *testing.T) (handoffPath, firstApplyPath string) {
	t.Helper()
	dir := t.TempDir()
	origHandoff := EarlyInputHandoffMarkerPath
	origFirst := HostInboundFirstApplyMarkerPath
	releaseMarkerLock(&earlyInputHandoffLockFile)
	releaseMarkerLock(&hostInboundFirstApplyLockFile)
	EarlyInputHandoffMarkerPath = filepath.Join(dir, "early-input-handoff.done")
	HostInboundFirstApplyMarkerPath = filepath.Join(dir, "host-inbound-applied.done")
	t.Cleanup(func() {
		releaseMarkerLock(&earlyInputHandoffLockFile)
		releaseMarkerLock(&hostInboundFirstApplyLockFile)
		EarlyInputHandoffMarkerPath = origHandoff
		HostInboundFirstApplyMarkerPath = origFirst
	})
	return EarlyInputHandoffMarkerPath, HostInboundFirstApplyMarkerPath
}

func runSuperseded17319(t *testing.T, fn func() error) error {
	t.Helper()
	gen := beginHostAuthAuthority14969()
	var err error
	done := make(chan struct{})
	go func() {
		defer close(done)
		err = runWithHostAuthGeneration14969(gen, func() error {
			beginHostAuthAuthority14969()
			return fn()
		})
	}()
	<-done
	return err
}

func runUnderCurrentGen17319(t *testing.T, fn func() error) error {
	t.Helper()
	gen := beginHostAuthAuthority14969()
	var err error
	done := make(chan struct{})
	go func() {
		defer close(done)
		err = runWithHostAuthGeneration14969(gen, fn)
	}()
	<-done
	return err
}

func enforcingZoneCfgAndSnaps17319() (*config.Config, []dpuserspace.InterfaceSnapshot) {
	cfg := &config.Config{}
	cfg.Interfaces.Interfaces = map[string]*config.InterfaceConfig{
		"reth0": {
			Name: "reth0",
			Units: map[int]*config.InterfaceUnit{
				0: {Number: 0, Addresses: []string{"10.77.0.1/24"}},
			},
		},
	}
	cfg.Security.Zones = map[string]*config.ZoneConfig{
		"trust": {
			Name:       "trust",
			Interfaces: []string{"reth0.0"},
			HostInboundTraffic: &config.HostInboundTraffic{
				SystemServices: []string{"ssh"},
			},
		},
	}
	snaps := []dpuserspace.InterfaceSnapshot{
		{
			Name:      "reth0.0",
			Zone:      "trust",
			IsUnit:    true,
			LinuxName: "reth0",
			Addresses: []dpuserspace.InterfaceAddressSnapshot{
				{Family: "inet", Address: "10.77.0.1/24"},
			},
		},
	}
	return cfg, snaps
}

func lo0FilterCfg17319() *config.Config {
	cfg := &config.Config{}
	cfg.System.Lo0FilterInputV4 = "lo0-in"
	cfg.Firewall.FiltersInet = map[string]*config.FirewallFilter{
		"lo0-in": {
			Name: "lo0-in",
			Terms: []*config.FirewallFilterTerm{
				{Name: "allow-all", Action: "accept"},
			},
		},
	}
	return cfg
}

type astSpan17319 struct {
	start token.Pos
	end   token.Pos
}

func inSpans17319(n ast.Node, spans []astSpan17319) bool {
	for _, s := range spans {
		if n.Pos() >= s.start && n.End() <= s.end {
			return true
		}
	}
	return false
}

// TestNftInstallerSingleGuardedAccessor17319 parses every non-test Go source
// file in pkg/daemon and verifies that:
//  1. Neither `nftInstaller` nor `hostAuthNftInstaller14969` exists as an
//     identifier in non-test code (eliminating the dual-accessor hazard).
//  2. `nftInstallerImpl` is referenced ONLY at its package var declaration in
//     daemon_nft_netlink.go and inside the single `nftInst()` accessor in
//     daemon_nft.go.
//  3. `NewNetlinkInstaller` is referenced ONLY in the `var nftInstallerImpl`
//     initializer in daemon_nft_netlink.go (cannot manufacture a fresh raw
//     installer to bypass `nftInst()`).
//  4. `guardedNftInstaller14969` (and `.Installer` unwrapping on it) is
//     referenced ONLY inside its daemon_nft.go type/method declarations and
//     the package-private `nftInst*` capability helpers.
func TestNftInstallerSingleGuardedAccessor17319(t *testing.T) {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatalf("readdir pkg/daemon: %v", err)
	}
	fset := token.NewFileSet()
	sawDecl := false
	sawAccessor := false
	sawNewNetlink := false

	allowedGuardHelperFuncs := map[string]bool{
		"nftInst":                         true,
		"nftInstIpsecGuarded":             true,
		"nftInstIpsecIdentityRemover":     true,
		"nftInstIpsecQuarantineInstaller": true,
	}

	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}

		// Record exact allowed AST ranges per file.
		var declIdent *ast.Ident
		var declSpecSpan []astSpan17319
		var nftInstBody *ast.BlockStmt
		var allowedGuardSpans []astSpan17319

		for _, decl := range file.Decls {
			switch d := decl.(type) {
			case *ast.GenDecl:
				if name == "daemon_nft_netlink.go" && d.Tok == token.VAR {
					for _, spec := range d.Specs {
						vs, ok := spec.(*ast.ValueSpec)
						if !ok {
							continue
						}
						for _, id := range vs.Names {
							if id.Name == "nftInstallerImpl" {
								declIdent = id
								sawDecl = true
								declSpecSpan = append(declSpecSpan, astSpan17319{vs.Pos(), vs.End()})
							}
						}
					}
				}
				if name == "daemon_nft.go" && d.Tok == token.TYPE {
					for _, spec := range d.Specs {
						ts, ok := spec.(*ast.TypeSpec)
						if ok && ts.Name.Name == "guardedNftInstaller14969" {
							allowedGuardSpans = append(allowedGuardSpans, astSpan17319{ts.Pos(), ts.End()})
						}
					}
				}
			case *ast.FuncDecl:
				if name != "daemon_nft.go" {
					continue
				}
				if d.Recv == nil {
					if d.Name.Name == "nftInst" {
						nftInstBody = d.Body
						sawAccessor = true
					}
					if allowedGuardHelperFuncs[d.Name.Name] {
						allowedGuardSpans = append(allowedGuardSpans, astSpan17319{d.Pos(), d.End()})
					}
					continue
				}
				if len(d.Recv.List) == 1 {
					if recvIdent, ok := d.Recv.List[0].Type.(*ast.Ident); ok && recvIdent.Name == "guardedNftInstaller14969" {
						allowedGuardSpans = append(allowedGuardSpans, astSpan17319{d.Pos(), d.End()})
					}
				}
			}
		}

		ast.Inspect(file, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.Ident:
				pos := fset.Position(x.Pos())
				switch x.Name {
				case "nftInstaller":
					t.Errorf("%s:%d: forbidden raw identifier nftInstaller in non-test code (use nftInst())", pos.Filename, pos.Line)
				case "hostAuthNftInstaller14969":
					t.Errorf("%s:%d: forbidden legacy dual accessor hostAuthNftInstaller14969 in non-test code (use nftInst())", pos.Filename, pos.Line)
				case "nftInstallerImpl":
					if x == declIdent {
						return true
					}
					if nftInstBody != nil && x.Pos() >= nftInstBody.Pos() && x.End() <= nftInstBody.End() {
						return true
					}
					t.Errorf("%s:%d: raw nftInstallerImpl referenced outside nftInst() — bypasses #17319 host-auth guard", pos.Filename, pos.Line)
				case "guardedNftInstaller14969":
					if !inSpans17319(x, allowedGuardSpans) {
						t.Errorf("%s:%d: guardedNftInstaller14969 referenced outside daemon_nft.go guard/helper declarations (do not unwrap)", pos.Filename, pos.Line)
					}
				case "NewNetlinkInstaller":
					if inSpans17319(x, declSpecSpan) {
						sawNewNetlink = true
						return true
					}
					t.Errorf("%s:%d: NewNetlinkInstaller called outside var nftInstallerImpl initializer — bypasses #17319 guard", pos.Filename, pos.Line)
				}
			case *ast.SelectorExpr:
				if x.Sel.Name == "Installer" && !inSpans17319(x, allowedGuardSpans) {
					// Package-qualified type reference xnft.Installer is fine; any
					// non-package selector (e.g. g.Installer) unwraps an embedded
					// installer and is forbidden outside allowedGuardSpans.
					if pkgIdent, ok := x.X.(*ast.Ident); !ok || pkgIdent.Name != "xnft" {
						pos := fset.Position(x.Pos())
						t.Errorf("%s:%d: embedded .Installer field accessed outside daemon_nft.go guard/helper declarations", pos.Filename, pos.Line)
					}
				}
			}
			return true
		})
	}
	if !sawDecl {
		t.Fatal("did not locate var nftInstallerImpl declaration in daemon_nft_netlink.go")
	}
	if !sawAccessor {
		t.Fatal("did not locate func nftInst() accessor in daemon_nft.go")
	}
	if !sawNewNetlink {
		t.Fatal("did not locate xnft.NewNetlinkInstaller() initializer on var nftInstallerImpl")
	}
}

type fullCapFakeNftInstaller17319 struct {
	fakeNftInstaller
	durableIdentityCalls int
	removeWithIDCalls    int
	divertWithDrainCalls int
	hostInboundCalls     int
	coldBootCalls        int
	lo0ColdBootCalls     int
	gapFenceCalls        int
	lo0Calls             int
	delCalls             int
	overlayVerifyCalls   int
	dropsCalls           int
}

func (f *fullCapFakeNftInstaller17319) UsesDurableIpsecIdentity9506() bool {
	f.durableIdentityCalls++
	return true
}

func (f *fullCapFakeNftInstaller17319) RemoveIpsecDivertWithIdentity9506(xnft.IpsecDivertRemovalIdentity9506) error {
	f.removeWithIDCalls++
	return nil
}

func (f *fullCapFakeNftInstaller17319) InstallIpsecDivertWithDrain(_ xnft.IpsecDivertSpec, drain func() error) error {
	f.divertWithDrainCalls++
	if drain != nil {
		return drain()
	}
	return nil
}

func newFullCapFake17319() *fullCapFakeNftInstaller17319 {
	f := &fullCapFakeNftInstaller17319{}
	f.hostInbound = func(xnft.HostInboundSpec) error { f.hostInboundCalls++; return nil }
	f.coldBootFence = func(xnft.FenceSpec) error { f.coldBootCalls++; return nil }
	f.lo0ColdBootFence = func(xnft.FenceSpec) error { f.lo0ColdBootCalls++; return nil }
	f.gapFence = func(xnft.GapFenceSpec) error { f.gapFenceCalls++; return nil }
	f.lo0 = func(xnft.Lo0FilterSpec) error { f.lo0Calls++; return nil }
	f.del = func(string) error { f.delCalls++; return nil }
	f.overlayReadback = func(xnft.HostInputFenceOverlay) error { f.overlayVerifyCalls++; return nil }
	f.tableDropsInput = func(string) (bool, error) { f.dropsCalls++; return true, nil }
	return f
}

func (f *fullCapFakeNftInstaller17319) totalMutatorCalls() int {
	return len(f.earlyInputBarrierCalls) +
		f.hostInboundCalls +
		f.coldBootCalls +
		f.lo0ColdBootCalls +
		f.gapFenceCalls +
		f.lo0Calls +
		f.delCalls +
		len(f.divertCalls) +
		len(f.quarantineCalls) +
		len(f.barrierCalls) +
		len(f.fenceCalls10302) +
		f.removeWithIDCalls +
		f.divertWithDrainCalls
}

// hasLeadingHostAuthGuard17319 verifies that body.List[0] is an unconditional
// `if err := checkHostAuthSeam14969(); err != nil { return ..., err }` statement
// with no else branch, so no code path in the method can reach the inner
// installer without first passing the host-auth generation check.
func hasLeadingHostAuthGuard17319(body *ast.BlockStmt) bool {
	if body == nil || len(body.List) == 0 {
		return false
	}
	ifStmt, ok := body.List[0].(*ast.IfStmt)
	if !ok || ifStmt.Else != nil {
		return false
	}
	assign, ok := ifStmt.Init.(*ast.AssignStmt)
	if !ok || assign.Tok != token.DEFINE || len(assign.Lhs) != 1 || len(assign.Rhs) != 1 {
		return false
	}
	errIdent, ok := assign.Lhs[0].(*ast.Ident)
	if !ok {
		return false
	}
	call, ok := assign.Rhs[0].(*ast.CallExpr)
	if !ok || len(call.Args) != 0 {
		return false
	}
	funIdent, ok := call.Fun.(*ast.Ident)
	if !ok || funIdent.Name != "checkHostAuthSeam14969" {
		return false
	}
	bin, ok := ifStmt.Cond.(*ast.BinaryExpr)
	if !ok || bin.Op != token.NEQ {
		return false
	}
	condX, ok1 := bin.X.(*ast.Ident)
	condY, ok2 := bin.Y.(*ast.Ident)
	if !ok1 || !ok2 || condX.Name != errIdent.Name || condY.Name != "nil" {
		return false
	}
	if ifStmt.Body == nil || len(ifStmt.Body.List) == 0 {
		return false
	}
	ret, ok := ifStmt.Body.List[len(ifStmt.Body.List)-1].(*ast.ReturnStmt)
	if !ok || len(ret.Results) == 0 {
		return false
	}
	lastRes, ok := ret.Results[len(ret.Results)-1].(*ast.Ident)
	return ok && lastRes.Name == errIdent.Name
}

// TestGuardedNftInstallerCoversAllMethods17319 structurally prevents any new
// xnft.Installer or concrete *netlinkInstaller method from silently bypassing
// the host-auth guard:
//  1. Reflects over BOTH `xnft.Installer` and `xnft.NewNetlinkInstaller()`.
//  2. Inspects daemon_nft.go's AST to verify `guardedNftInstaller14969` embeds
//     `xnft.Installer` and every mutator override on `guardedNftInstaller14969`
//     and the optional IPsec wrapper structs begins with an unconditional
//     `if err := checkHostAuthSeam14969(); err != nil { return ... }` at
//     `Body.List[0]`.
//  3. Requires EVERY exported method on `xnft.Installer` AND on concrete
//     `*netlinkInstaller` to be classified as either a guarded mutator override
//     or an explicit read-only probe.
//  4. Cross-checks that every declared guarded mutator is exercised in the
//     dynamic superseded-generation refusal matrix, and verifies read-only
//     probes pass through and capability-preserving helpers report exact
//     support per backing fake.
func TestGuardedNftInstallerCoversAllMethods17319(t *testing.T) {
	ifaceReadOnlyProbes := map[string]bool{
		"EarlyInputBarrierPresent":   true,
		"VerifyHostInboundOverlay":   true,
		"TableEnforcing":             true,
		"TableDropsInput":            true,
		"VerifyIpsecQuarantineGuard": true,
	}
	concreteReadOnlyProbes := map[string]bool{
		"EarlyInputBarrierPresent":     true,
		"VerifyHostInboundOverlay":     true,
		"TableEnforcing":               true,
		"TableDropsInput":              true,
		"VerifyIpsecQuarantineGuard":   true,
		"UsesDurableIpsecIdentity9506": true,
	}
	optionalGuardReceivers := map[string]bool{
		"guardedIpsecCaptureInstaller14969":    true,
		"guardedIpsecIdentityRemover14969":     true,
		"guardedIpsecQuarantineInstaller14969": true,
	}

	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "daemon_nft.go", nil, 0)
	if err != nil {
		t.Fatalf("parse daemon_nft.go: %v", err)
	}

	embeddedInstaller := false
	declaredGuardedMutators := map[string]bool{}
	declaredOptionalMutators := map[string]bool{}

	for _, decl := range file.Decls {
		switch d := decl.(type) {
		case *ast.GenDecl:
			for _, spec := range d.Specs {
				ts, ok := spec.(*ast.TypeSpec)
				if !ok || ts.Name.Name != "guardedNftInstaller14969" {
					continue
				}
				st, ok := ts.Type.(*ast.StructType)
				if !ok {
					t.Fatalf("guardedNftInstaller14969 is not a struct")
				}
				for _, field := range st.Fields.List {
					if len(field.Names) != 0 {
						continue
					}
					if sel, ok := field.Type.(*ast.SelectorExpr); ok && sel.Sel.Name == "Installer" {
						embeddedInstaller = true
					}
				}
			}
		case *ast.FuncDecl:
			if d.Recv == nil || len(d.Recv.List) != 1 {
				continue
			}
			recvIdent, ok := d.Recv.List[0].Type.(*ast.Ident)
			if !ok {
				continue
			}
			switch {
			case recvIdent.Name == "guardedNftInstaller14969":
				if d.Name.Name == "UsesDurableIpsecIdentity9506" {
					continue
				}
				if !hasLeadingHostAuthGuard17319(d.Body) {
					t.Errorf("guardedNftInstaller14969.%s does not begin with unconditional `if err := checkHostAuthSeam14969(); err != nil { return ... }`", d.Name.Name)
					continue
				}
				declaredGuardedMutators[d.Name.Name] = true
			case optionalGuardReceivers[recvIdent.Name]:
				if !hasLeadingHostAuthGuard17319(d.Body) {
					t.Errorf("%s.%s does not begin with unconditional `if err := checkHostAuthSeam14969(); err != nil { return ... }`", recvIdent.Name, d.Name.Name)
					continue
				}
				declaredOptionalMutators[d.Name.Name] = true
			}
		}
	}
	if !embeddedInstaller {
		t.Fatal("guardedNftInstaller14969 must embed xnft.Installer")
	}

	// 1. Interface method set coverage (xnft.Installer).
	ifaceType := reflect.TypeOf((*xnft.Installer)(nil)).Elem()
	ifaceMethods := map[string]bool{}
	for i := range ifaceType.NumMethod() {
		name := ifaceType.Method(i).Name
		ifaceMethods[name] = true
		isGuarded := declaredGuardedMutators[name]
		isReadOnly := ifaceReadOnlyProbes[name]
		if !isGuarded && !isReadOnly {
			t.Errorf("xnft.Installer method %q is neither a guarded mutator override on guardedNftInstaller14969 nor in the read-only probe allowlist — classify and fence it (#17319)", name)
		}
		if isGuarded && isReadOnly {
			t.Errorf("xnft.Installer method %q is in both guarded mutators and read-only probes", name)
		}
	}
	for name := range ifaceReadOnlyProbes {
		if !ifaceMethods[name] {
			t.Errorf("read-only probe allowlist contains stale method %q not on xnft.Installer", name)
		}
	}

	// 2. Concrete production installer (*netlinkInstaller) exported method coverage.
	allGuardedMutators := map[string]bool{}
	for name := range declaredGuardedMutators {
		allGuardedMutators[name] = true
	}
	for name := range declaredOptionalMutators {
		allGuardedMutators[name] = true
	}
	concreteType := reflect.TypeOf(xnft.NewNetlinkInstaller())
	concreteMethods := map[string]bool{}
	for i := range concreteType.NumMethod() {
		m := concreteType.Method(i)
		if !m.IsExported() {
			continue
		}
		concreteMethods[m.Name] = true
		isGuarded := allGuardedMutators[m.Name]
		isReadOnly := concreteReadOnlyProbes[m.Name]
		if !isGuarded && !isReadOnly {
			t.Errorf("concrete *netlinkInstaller exported method %q is neither a guarded mutator wrapper nor in concreteReadOnlyProbes — classify and fence it (#17319)", m.Name)
		}
		if isGuarded && isReadOnly {
			t.Errorf("concrete *netlinkInstaller method %q is in both guarded mutators and read-only probes", m.Name)
		}
	}
	for name := range concreteReadOnlyProbes {
		if !concreteMethods[name] {
			t.Errorf("concreteReadOnlyProbes contains stale method %q not on *netlinkInstaller", name)
		}
	}

	// Dynamic verification under a superseded generation: every mutator refuses
	// before touching the fake; every read-only probe passes through.
	orig := nftInstallerImpl
	t.Cleanup(func() { nftInstallerImpl = orig })

	// Nil backing installer preserves nil semantics.
	nftInstallerImpl = nil
	if nftInst() != nil {
		t.Fatal("nftInst() != nil when nftInstallerImpl == nil")
	}
	if _, ok := nftInstIpsecGuarded(); ok {
		t.Fatal("nftInstIpsecGuarded() returned ok=true when nftInstallerImpl == nil")
	}
	if _, ok := nftInstIpsecIdentityRemover(); ok {
		t.Fatal("nftInstIpsecIdentityRemover() returned ok=true when nftInstallerImpl == nil")
	}
	if _, ok := nftInstIpsecQuarantineInstaller(); ok {
		t.Fatal("nftInstIpsecQuarantineInstaller() returned ok=true when nftInstallerImpl == nil")
	}

	// Capability preservation on noopNftInstaller and fakeNftInstaller.
	nftInstallerImpl = noopNftInstaller{}
	if _, ok := nftInstIpsecGuarded(); ok {
		t.Fatal("nftInstIpsecGuarded() returned ok=true for noopNftInstaller")
	}
	if _, ok := nftInstIpsecIdentityRemover(); ok {
		t.Fatal("nftInstIpsecIdentityRemover() returned ok=true for noopNftInstaller")
	}
	if _, ok := nftInstIpsecQuarantineInstaller(); ok {
		t.Fatal("nftInstIpsecQuarantineInstaller() returned ok=true for noopNftInstaller")
	}

	nftInstallerImpl = &fakeNftInstaller{}
	if _, ok := nftInstIpsecGuarded(); ok {
		t.Fatal("nftInstIpsecGuarded() returned ok=true for plain fakeNftInstaller")
	}
	if _, ok := nftInstIpsecIdentityRemover(); ok {
		t.Fatal("nftInstIpsecIdentityRemover() returned ok=true for plain fakeNftInstaller")
	}
	if _, ok := nftInstIpsecQuarantineInstaller(); !ok {
		t.Fatal("nftInstIpsecQuarantineInstaller() returned ok=false for fakeNftInstaller (which implements it)")
	}
	if ipsecCaptureDurableIdentityEnabled9506() {
		t.Fatal("ipsecCaptureDurableIdentityEnabled9506() returned true for plain fakeNftInstaller")
	}

	fake := newFullCapFake17319()
	nftInstallerImpl = fake

	type mutatorCase struct {
		name string
		call func() error
	}
	mutators := []mutatorCase{
		{"InstallEarlyInputBarrier", func() error { return nftInst().InstallEarlyInputBarrier() }},
		{"RemoveEarlyInputBarrier", func() error { return nftInst().RemoveEarlyInputBarrier() }},
		{"InstallEarlyInputBarrierWithLifelineAdmit", func() error { return nftInst().InstallEarlyInputBarrierWithLifelineAdmit([]string{"fxp0"}) }},
		{"InstallHostInbound", func() error { return nftInst().InstallHostInbound(xnft.HostInboundSpec{}) }},
		{"InstallColdBootFence", func() error { return nftInst().InstallColdBootFence(xnft.FenceSpec{}) }},
		{"InstallLo0ColdBootFence", func() error { return nftInst().InstallLo0ColdBootFence(xnft.FenceSpec{}) }},
		{"InstallGapFence", func() error { return nftInst().InstallGapFence(xnft.GapFenceSpec{}) }},
		{"InstallLo0", func() error { _, err := nftInst().InstallLo0(xnft.Lo0FilterSpec{}); return err }},
		{"DeleteTable", func() error { return nftInst().DeleteTable(xnft.HostInboundTableName) }},
		{"InstallIpsecDivert", func() error { return nftInst().InstallIpsecDivert(xnft.IpsecDivertSpec{}) }},
		{"RemoveIpsecDivert", func() error { return nftInst().RemoveIpsecDivert() }},
		{"InstallTransitBarrier", func() error { return nftInst().InstallTransitBarrier() }},
		{"InstallArmedTransitFence", func() error { return nftInst().InstallArmedTransitFence(xnft.ForwardFenceSpec{}) }},
		{"RemoveTransitBarrier", func() error { return nftInst().RemoveTransitBarrier() }},
		{"RemoveIpsecDivertWithIdentity9506", func() error {
			rem, ok := nftInstIpsecIdentityRemover()
			if !ok {
				return errors.New("missing ipsecIdentityRemover9506")
			}
			return rem.RemoveIpsecDivertWithIdentity9506(xnft.IpsecDivertRemovalIdentity9506{})
		}},
		{"InstallIpsecQuarantineGuard", func() error {
			qi, ok := nftInstIpsecQuarantineInstaller()
			if !ok {
				return errors.New("missing ipsecCaptureQuarantineInstaller")
			}
			return qi.InstallIpsecQuarantineGuard(xnft.IpsecDivertSpec{QuarantineAll: true})
		}},
		{"InstallIpsecDivertWithDrain", func() error {
			gi, ok := nftInstIpsecGuarded()
			if !ok {
				return errors.New("missing ipsecCaptureGuardedInstaller")
			}
			return gi.InstallIpsecDivertWithDrain(xnft.IpsecDivertSpec{}, nil)
		}},
	}
	exercised := map[string]bool{}
	for _, tc := range mutators {
		exercised[tc.name] = true
		err := runSuperseded17319(t, tc.call)
		if !errors.Is(err, errHostAuthStaleOwner14969) {
			t.Errorf("superseded %s = %v, want errHostAuthStaleOwner14969", tc.name, err)
		}
	}
	for name := range allGuardedMutators {
		if !exercised[name] {
			t.Errorf("declared guarded mutator %q is NOT exercised in the dynamic mutators matrix", name)
		}
	}
	if got := fake.totalMutatorCalls(); got != 0 {
		t.Fatalf("superseded mutators reached underlying installer %d times, want 0", got)
	}

	// Read-only probes must pass through even under a superseded generation.
	err = runSuperseded17319(t, func() error {
		if _, err := nftInst().EarlyInputBarrierPresent(); err != nil {
			return err
		}
		if err := nftInst().VerifyHostInboundOverlay(xnft.HostInputFenceOverlay{}); err != nil {
			return err
		}
		if _, err := nftInst().TableEnforcing(xnft.HostInboundTableName); err != nil {
			return err
		}
		if _, err := nftInst().TableDropsInput(xnft.HostInboundTableName); err != nil {
			return err
		}
		if err := nftInst().VerifyIpsecQuarantineGuard(); err != nil {
			return err
		}
		if !ipsecCaptureDurableIdentityEnabled9506() {
			return errors.New("durable identity capability lost through guard")
		}
		return nil
	})
	if err != nil {
		t.Fatalf("read-only probes under superseded generation failed: %v", err)
	}
	if fake.earlyInputBarrierPresentCalls != 1 || fake.overlayVerifyCalls != 1 ||
		len(fake.tableEnforcingCalls) != 1 || fake.dropsCalls != 1 ||
		fake.quarantineVerifyCalls != 1 || fake.durableIdentityCalls != 1 {
		t.Fatalf("read-only probes did not reach underlying installer: present=%d overlay=%d enforcing=%d drops=%d qverify=%d durable=%d",
			fake.earlyInputBarrierPresentCalls, fake.overlayVerifyCalls, len(fake.tableEnforcingCalls),
			fake.dropsCalls, fake.quarantineVerifyCalls, fake.durableIdentityCalls)
	}

	// Uncaptured control: mutators succeed normally.
	for _, tc := range mutators {
		if err := tc.call(); err != nil {
			t.Errorf("uncaptured control %s = %v, want nil", tc.name, err)
		}
	}
	if got := fake.totalMutatorCalls(); got != len(mutators) {
		t.Fatalf("uncaptured control mutators reached installer %d times, want %d", got, len(mutators))
	}
}

// TestVQ30ProbeOwnerTeardownBarrierAfterSupersede17319 is the primary
// owner-driven regression gate for #17319 (R4-Q30-01): a superseded host-inbound
// owner on the teardown arm must never remove the early-input barrier or record
// handoff-done / write the durable handoff marker.
func TestVQ30ProbeOwnerTeardownBarrierAfterSupersede17319(t *testing.T) {
	t.Run("supersede_in_first_DeleteTable", func(t *testing.T) {
		handoffPath, _ := isolateHandoffMarkers17319(t)
		origInst := nftInstallerImpl
		origSnap := sampleHostInboundSnapshots
		t.Cleanup(func() {
			nftInstallerImpl = origInst
			sampleHostInboundSnapshots = origSnap
		})
		sampleHostInboundSnapshots = func(*config.Config) []dpuserspace.InterfaceSnapshot { return nil }

		fake := &fakeNftInstaller{
			del: func(name string) error {
				if name == xnft.HostInboundTableName {
					beginHostAuthAuthority14969()
				}
				return nil
			},
		}
		nftInstallerImpl = fake

		d := &Daemon{}
		d.hostInboundGapFenceSpec = &xnft.GapFenceSpec{}
		err := runUnderCurrentGen17319(t, func() error {
			return d.applyHostInboundFilter(&config.Config{})
		})
		if !errors.Is(err, errHostAuthStaleOwner14969) {
			t.Fatalf("superseded teardown owner = %v, want errHostAuthStaleOwner14969", err)
		}
		if slices.Contains(fake.earlyInputBarrierCalls, "remove") {
			t.Fatalf("superseded owner removed early-input barrier: calls=%v", fake.earlyInputBarrierCalls)
		}
		if d.earlyInputHandoffDone.Load() {
			t.Fatal("superseded owner latched earlyInputHandoffDone=true")
		}
		if d.hostInboundGapFenceSpec == nil {
			t.Fatal("superseded owner cleared hostInboundGapFenceSpec")
		}
		if _, serr := os.Stat(handoffPath); !os.IsNotExist(serr) {
			t.Fatalf("superseded owner wrote durable handoff marker at %s (stat err=%v)", handoffPath, serr)
		}
	})

	t.Run("supersede_in_final_DeleteTable", func(t *testing.T) {
		handoffPath, _ := isolateHandoffMarkers17319(t)
		origInst := nftInstallerImpl
		origSnap := sampleHostInboundSnapshots
		t.Cleanup(func() {
			nftInstallerImpl = origInst
			sampleHostInboundSnapshots = origSnap
		})
		sampleHostInboundSnapshots = func(*config.Config) []dpuserspace.InterfaceSnapshot { return nil }

		fake := &fakeNftInstaller{
			del: func(name string) error {
				if name == xnft.HostInboundPreActivationTableName {
					beginHostAuthAuthority14969()
				}
				return nil
			},
		}
		nftInstallerImpl = fake

		d := &Daemon{}
		d.hostInboundEnforced.Store(true)
		d.hostInboundGapFenceSpec = &xnft.GapFenceSpec{}
		err := runUnderCurrentGen17319(t, func() error {
			return d.applyHostInboundFilter(&config.Config{})
		})
		if !errors.Is(err, errHostAuthStaleOwner14969) {
			t.Fatalf("superseded teardown owner (final delete) = %v, want errHostAuthStaleOwner14969", err)
		}
		if slices.Contains(fake.earlyInputBarrierCalls, "remove") {
			t.Fatalf("superseded owner removed early-input barrier: calls=%v", fake.earlyInputBarrierCalls)
		}
		if d.earlyInputHandoffDone.Load() {
			t.Fatal("superseded owner latched earlyInputHandoffDone=true")
		}
		if !d.hostInboundEnforced.Load() {
			t.Fatal("superseded owner cleared hostInboundEnforced after supersession")
		}
		if d.hostInboundGapFenceSpec == nil {
			t.Fatal("superseded owner cleared hostInboundGapFenceSpec before final stale check")
		}
		if _, serr := os.Stat(handoffPath); !os.IsNotExist(serr) {
			t.Fatalf("superseded owner wrote durable handoff marker at %s (stat err=%v)", handoffPath, serr)
		}
	})

	t.Run("supersede_right_before_handoff_removal", func(t *testing.T) {
		handoffPath, _ := isolateHandoffMarkers17319(t)
		origInst := nftInstallerImpl
		origSnap := sampleHostInboundSnapshots
		t.Cleanup(func() {
			nftInstallerImpl = origInst
			sampleHostInboundSnapshots = origSnap
		})
		sampleCalls := 0
		sampleHostInboundSnapshots = func(*config.Config) []dpuserspace.InterfaceSnapshot {
			sampleCalls++
			if sampleCalls == 2 {
				// Handoff re-sample right before removeEarlyInputBarrierAtHandoff.
				beginHostAuthAuthority14969()
			}
			return nil
		}

		fake := &fakeNftInstaller{}
		nftInstallerImpl = fake

		d := &Daemon{}
		err := runUnderCurrentGen17319(t, func() error {
			return d.applyHostInboundFilter(&config.Config{})
		})
		if !errors.Is(err, errHostAuthStaleOwner14969) {
			t.Fatalf("superseded teardown owner (pre-removal) = %v, want errHostAuthStaleOwner14969", err)
		}
		if slices.Contains(fake.earlyInputBarrierCalls, "remove") {
			t.Fatalf("superseded owner removed early-input barrier: calls=%v", fake.earlyInputBarrierCalls)
		}
		// Only the pre-apply install-lifeline happened before supersession; no stale re-arm after.
		if len(fake.earlyInputBarrierCalls) != 1 || fake.earlyInputBarrierCalls[0] != "install-lifeline" {
			t.Fatalf("unexpected barrier calls after supersession: %v", fake.earlyInputBarrierCalls)
		}
		if d.earlyInputHandoffDone.Load() {
			t.Fatal("superseded owner latched earlyInputHandoffDone=true")
		}
		if _, serr := os.Stat(handoffPath); !os.IsNotExist(serr) {
			t.Fatalf("superseded owner wrote durable handoff marker at %s (stat err=%v)", handoffPath, serr)
		}
	})

	t.Run("supersede_post_handoff_teardown_no_remove", func(t *testing.T) {
		_, _ = isolateHandoffMarkers17319(t)
		origInst := nftInstallerImpl
		origSnap := sampleHostInboundSnapshots
		t.Cleanup(func() {
			nftInstallerImpl = origInst
			sampleHostInboundSnapshots = origSnap
		})
		sampleHostInboundSnapshots = func(*config.Config) []dpuserspace.InterfaceSnapshot { return nil }

		fake := &fakeNftInstaller{
			del: func(name string) error {
				if name == xnft.HostInboundPreActivationTableName {
					beginHostAuthAuthority14969()
				}
				return nil
			},
		}
		nftInstallerImpl = fake

		d := &Daemon{}
		d.earlyInputHandoffDone.Store(true)
		err := runUnderCurrentGen17319(t, func() error {
			return d.applyHostInboundFilter(&config.Config{})
		})
		if !errors.Is(err, errHostAuthStaleOwner14969) {
			t.Fatalf("superseded post-handoff teardown = %v, want errHostAuthStaleOwner14969", err)
		}
		if len(fake.earlyInputBarrierCalls) != 0 {
			t.Fatalf("superseded post-handoff owner touched early-input barrier: calls=%v", fake.earlyInputBarrierCalls)
		}
	})

	t.Run("control_current_generation_hands_off", func(t *testing.T) {
		handoffPath, _ := isolateHandoffMarkers17319(t)
		origInst := nftInstallerImpl
		origSnap := sampleHostInboundSnapshots
		t.Cleanup(func() {
			nftInstallerImpl = origInst
			sampleHostInboundSnapshots = origSnap
		})
		sampleHostInboundSnapshots = func(*config.Config) []dpuserspace.InterfaceSnapshot { return nil }

		fake := &fakeNftInstaller{}
		nftInstallerImpl = fake

		d := &Daemon{}
		err := runUnderCurrentGen17319(t, func() error {
			return d.applyHostInboundFilter(&config.Config{})
		})
		if err != nil {
			t.Fatalf("control teardown owner = %v, want nil", err)
		}
		if !slices.Contains(fake.earlyInputBarrierCalls, "remove") {
			t.Fatalf("control owner did not remove early-input barrier: calls=%v", fake.earlyInputBarrierCalls)
		}
		if !d.earlyInputHandoffDone.Load() {
			t.Fatal("control owner did not latch earlyInputHandoffDone=true")
		}
		if _, serr := os.Stat(handoffPath); serr != nil {
			t.Fatalf("control owner did not write durable handoff marker at %s: %v", handoffPath, serr)
		}
	})
}

// TestOwnerRealInstallBarrierAfterSupersede17319 exercises mid-owner
// supersession on the real-install arm of applyHostInboundFilter, including
// refusal of barrier removal AND refusal of stale barrier re-arm when
// post-removal verification triggers reinstall after supersession.
func TestOwnerRealInstallBarrierAfterSupersede17319(t *testing.T) {
	t.Run("supersede_in_InstallHostInbound", func(t *testing.T) {
		handoffPath, firstApplyPath := isolateHandoffMarkers17319(t)
		origInst := nftInstallerImpl
		origSnap := sampleHostInboundSnapshots
		t.Cleanup(func() {
			nftInstallerImpl = origInst
			sampleHostInboundSnapshots = origSnap
		})
		cfg, snaps := enforcingZoneCfgAndSnaps17319()
		sampleHostInboundSnapshots = func(*config.Config) []dpuserspace.InterfaceSnapshot { return snaps }

		fake := &fakeNftInstaller{
			hostInbound: func(xnft.HostInboundSpec) error {
				beginHostAuthAuthority14969()
				return nil
			},
		}
		nftInstallerImpl = fake

		d := &Daemon{}
		err := runUnderCurrentGen17319(t, func() error {
			return d.applyHostInboundFilter(cfg)
		})
		if !errors.Is(err, errHostAuthStaleOwner14969) {
			t.Fatalf("superseded real-install owner = %v, want errHostAuthStaleOwner14969", err)
		}
		if slices.Contains(fake.earlyInputBarrierCalls, "remove") {
			t.Fatalf("superseded real-install owner removed early-input barrier: calls=%v", fake.earlyInputBarrierCalls)
		}
		if d.earlyInputHandoffDone.Load() {
			t.Fatal("superseded real-install owner latched earlyInputHandoffDone=true")
		}
		if d.hostInboundEnforced.Load() {
			t.Fatal("superseded real-install owner mutated hostInboundEnforced=true")
		}
		if _, serr := os.Stat(handoffPath); !os.IsNotExist(serr) {
			t.Fatalf("superseded real-install owner wrote handoff marker: err=%v", serr)
		}
		if _, serr := os.Stat(firstApplyPath); !os.IsNotExist(serr) {
			t.Fatalf("superseded real-install owner wrote first-apply marker: err=%v", serr)
		}
	})

	t.Run("supersede_before_handoff_removal", func(t *testing.T) {
		handoffPath, _ := isolateHandoffMarkers17319(t)
		origInst := nftInstallerImpl
		origSnap := sampleHostInboundSnapshots
		t.Cleanup(func() {
			nftInstallerImpl = origInst
			sampleHostInboundSnapshots = origSnap
		})
		cfg, snaps := enforcingZoneCfgAndSnaps17319()
		sampleCalls := 0
		sampleHostInboundSnapshots = func(*config.Config) []dpuserspace.InterfaceSnapshot {
			sampleCalls++
			if sampleCalls == 2 {
				beginHostAuthAuthority14969()
			}
			return snaps
		}

		fake := &fakeNftInstaller{}
		nftInstallerImpl = fake

		d := &Daemon{}
		err := runUnderCurrentGen17319(t, func() error {
			return d.applyHostInboundFilter(cfg)
		})
		if !errors.Is(err, errHostAuthStaleOwner14969) {
			t.Fatalf("superseded real-install owner (pre-removal) = %v, want errHostAuthStaleOwner14969", err)
		}
		if slices.Contains(fake.earlyInputBarrierCalls, "remove") {
			t.Fatalf("superseded owner removed early-input barrier: calls=%v", fake.earlyInputBarrierCalls)
		}
		if d.earlyInputHandoffDone.Load() {
			t.Fatal("superseded owner latched earlyInputHandoffDone=true")
		}
		if _, serr := os.Stat(handoffPath); !os.IsNotExist(serr) {
			t.Fatalf("superseded owner wrote handoff marker: err=%v", serr)
		}
		if d.HostInboundApplied().LastApplyFailed {
			t.Fatal("superseded owner marked daemon host-inbound state stale")
		}
		if since, detail := d.earlyInputBarrierHoldSnapshot(); !since.IsZero() || detail != "" {
			t.Fatalf("superseded owner mutated barrier hold snapshot: since=%v detail=%q", since, detail)
		}
	})

	t.Run("supersede_blocks_stale_barrier_rearm_after_TableEnforcing", func(t *testing.T) {
		handoffPath, _ := isolateHandoffMarkers17319(t)
		origInst := nftInstallerImpl
		origSnap := sampleHostInboundSnapshots
		t.Cleanup(func() {
			nftInstallerImpl = origInst
			sampleHostInboundSnapshots = origSnap
		})
		cfg, snaps := enforcingZoneCfgAndSnaps17319()
		sampleHostInboundSnapshots = func(*config.Config) []dpuserspace.InterfaceSnapshot { return snaps }

		fake := &fakeNftInstaller{
			tableEnforcing: func(string) (bool, error) {
				// Newer authority supersedes right before the post-removal
				// re-verify decides to reinstall the early-input guard.
				beginHostAuthAuthority14969()
				return false, nil
			},
		}
		nftInstallerImpl = fake

		d := &Daemon{}
		err := runUnderCurrentGen17319(t, func() error {
			return d.applyHostInboundFilter(cfg)
		})
		if !errors.Is(err, errHostAuthStaleOwner14969) {
			t.Fatalf("superseded owner during TableEnforcing re-arm = %v, want errHostAuthStaleOwner14969", err)
		}
		// Pre-apply installed once, then remove happened while still current;
		// the post-supersede reinstall MUST NOT land.
		wantCalls := []string{"install-lifeline", "remove"}
		if !slices.Equal(fake.earlyInputBarrierCalls, wantCalls) {
			t.Fatalf("earlyInputBarrierCalls = %v, want %v (no stale re-arm after supersede)", fake.earlyInputBarrierCalls, wantCalls)
		}
		if d.earlyInputHandoffDone.Load() {
			t.Fatal("superseded owner latched earlyInputHandoffDone=true")
		}
		if _, serr := os.Stat(handoffPath); !os.IsNotExist(serr) {
			t.Fatalf("superseded owner wrote handoff marker: err=%v", serr)
		}
	})

	t.Run("control_current_generation_hands_off", func(t *testing.T) {
		handoffPath, _ := isolateHandoffMarkers17319(t)
		origInst := nftInstallerImpl
		origSnap := sampleHostInboundSnapshots
		t.Cleanup(func() {
			nftInstallerImpl = origInst
			sampleHostInboundSnapshots = origSnap
		})
		cfg, snaps := enforcingZoneCfgAndSnaps17319()
		sampleHostInboundSnapshots = func(*config.Config) []dpuserspace.InterfaceSnapshot { return snaps }

		fake := &fakeNftInstaller{}
		nftInstallerImpl = fake

		d := &Daemon{}
		err := runUnderCurrentGen17319(t, func() error {
			return d.applyHostInboundFilter(cfg)
		})
		if err != nil {
			t.Fatalf("control real-install owner = %v, want nil", err)
		}
		if !slices.Contains(fake.earlyInputBarrierCalls, "remove") {
			t.Fatalf("control owner did not remove barrier: calls=%v", fake.earlyInputBarrierCalls)
		}
		if !d.earlyInputHandoffDone.Load() {
			t.Fatal("control owner did not latch earlyInputHandoffDone=true")
		}
		if _, serr := os.Stat(handoffPath); serr != nil {
			t.Fatalf("control owner did not write handoff marker: %v", serr)
		}
	})
}

// TestOwnerFallbackBarrierAfterSupersede17319 exercises the fenced fallback arm
// of applyHostInboundFilter when InstallHostInbound fails or is itself refused.
func TestOwnerFallbackBarrierAfterSupersede17319(t *testing.T) {
	t.Run("supersede_in_InstallColdBootFence", func(t *testing.T) {
		handoffPath, _ := isolateHandoffMarkers17319(t)
		origInst := nftInstallerImpl
		origSnap := sampleHostInboundSnapshots
		t.Cleanup(func() {
			nftInstallerImpl = origInst
			sampleHostInboundSnapshots = origSnap
		})
		cfg, snaps := enforcingZoneCfgAndSnaps17319()
		sampleHostInboundSnapshots = func(*config.Config) []dpuserspace.InterfaceSnapshot { return snaps }

		fake := &fakeNftInstaller{
			hostInbound: func(xnft.HostInboundSpec) error {
				return errors.New("injected netlink reject")
			},
			coldBootFence: func(xnft.FenceSpec) error {
				beginHostAuthAuthority14969()
				return nil
			},
		}
		nftInstallerImpl = fake

		d := &Daemon{}
		err := runUnderCurrentGen17319(t, func() error {
			return d.applyHostInboundFilter(cfg)
		})
		if !errors.Is(err, errHostAuthStaleOwner14969) {
			t.Fatalf("superseded fallback owner = %v, want errHostAuthStaleOwner14969", err)
		}
		if d.hostInboundEnforced.Load() {
			t.Fatal("superseded fallback owner mutated hostInboundEnforced=true after InstallColdBootFence supersession")
		}
		if slices.Contains(fake.earlyInputBarrierCalls, "remove") {
			t.Fatalf("superseded fallback owner removed early-input barrier: calls=%v", fake.earlyInputBarrierCalls)
		}
		if d.earlyInputHandoffDone.Load() {
			t.Fatal("superseded fallback owner latched earlyInputHandoffDone=true")
		}
		if d.HostInboundApplied().LastApplyFailed {
			t.Fatal("superseded fallback owner marked daemon host-inbound state stale")
		}
		if _, serr := os.Stat(handoffPath); !os.IsNotExist(serr) {
			t.Fatalf("superseded fallback owner wrote handoff marker: err=%v", serr)
		}
	})

	t.Run("supersede_on_fallback_handoff_resample", func(t *testing.T) {
		handoffPath, _ := isolateHandoffMarkers17319(t)
		origInst := nftInstallerImpl
		origSnap := sampleHostInboundSnapshots
		t.Cleanup(func() {
			nftInstallerImpl = origInst
			sampleHostInboundSnapshots = origSnap
		})
		cfg, snaps := enforcingZoneCfgAndSnaps17319()
		sampleCalls := 0
		sampleHostInboundSnapshots = func(*config.Config) []dpuserspace.InterfaceSnapshot {
			sampleCalls++
			if sampleCalls == 2 {
				// Fallback handoff re-sample after InstallColdBootFence succeeded.
				beginHostAuthAuthority14969()
			}
			return snaps
		}

		fake := &fakeNftInstaller{
			hostInbound: func(xnft.HostInboundSpec) error {
				return errors.New("injected netlink reject")
			},
		}
		nftInstallerImpl = fake

		d := &Daemon{}
		err := runUnderCurrentGen17319(t, func() error {
			return d.applyHostInboundFilter(cfg)
		})
		if !errors.Is(err, errHostAuthStaleOwner14969) {
			t.Fatalf("superseded fallback handoff re-sample = %v, want errHostAuthStaleOwner14969", err)
		}
		if sampleCalls != 2 {
			t.Fatalf("sampleHostInboundSnapshots calls = %d, want 2 (install + fallback handoff re-sample)", sampleCalls)
		}
		if slices.Contains(fake.earlyInputBarrierCalls, "remove") {
			t.Fatalf("superseded fallback owner removed early-input barrier: calls=%v", fake.earlyInputBarrierCalls)
		}
		if d.earlyInputHandoffDone.Load() {
			t.Fatal("superseded fallback owner latched earlyInputHandoffDone=true")
		}
		if d.HostInboundApplied().LastApplyFailed {
			t.Fatal("superseded fallback owner marked daemon host-inbound state stale")
		}
		if _, serr := os.Stat(handoffPath); !os.IsNotExist(serr) {
			t.Fatalf("superseded fallback owner wrote handoff marker: err=%v", serr)
		}
	})

	t.Run("supersede_before_InstallHostInbound_while_enforced", func(t *testing.T) {
		handoffPath, _ := isolateHandoffMarkers17319(t)
		origInst := nftInstallerImpl
		origSnap := sampleHostInboundSnapshots
		t.Cleanup(func() {
			nftInstallerImpl = origInst
			sampleHostInboundSnapshots = origSnap
		})
		cfg, snaps := enforcingZoneCfgAndSnaps17319()
		sampleCalls := 0
		sampleHostInboundSnapshots = func(*config.Config) []dpuserspace.InterfaceSnapshot {
			sampleCalls++
			if sampleCalls == 1 {
				beginHostAuthAuthority14969()
			}
			return snaps
		}

		hostInboundCalled := false
		gapFenceCalled := false
		fake := &fakeNftInstaller{
			hostInbound: func(xnft.HostInboundSpec) error { hostInboundCalled = true; return nil },
			gapFence:    func(xnft.GapFenceSpec) error { gapFenceCalled = true; return nil },
		}
		nftInstallerImpl = fake

		d := &Daemon{}
		d.hostInboundEnforced.Store(true)
		d.lo0LastFailed.Store(true) // pins the stale early-return at InstallHostInbound (must not fall into fallback lo0-retain)
		d.hostInboundCoveredAddrs = map[string]struct{}{
			hostInboundDropAddrKey('4', "10.77.0.1"): {},
		}
		err := runUnderCurrentGen17319(t, func() error {
			return d.applyHostInboundFilter(cfg)
		})
		if !errors.Is(err, errHostAuthStaleOwner14969) {
			t.Fatalf("superseded enforced owner = %v, want errHostAuthStaleOwner14969", err)
		}
		if sampleCalls != 1 {
			t.Fatalf("sampleHostInboundSnapshots calls = %d, want 1 (must abstain immediately on stale InstallHostInbound)", sampleCalls)
		}
		if hostInboundCalled || gapFenceCalled {
			t.Fatalf("superseded owner reached installer: hostInbound=%v gapFence=%v", hostInboundCalled, gapFenceCalled)
		}
		if slices.Contains(fake.earlyInputBarrierCalls, "remove") {
			t.Fatalf("superseded owner entered fallback handoff and removed barrier: calls=%v", fake.earlyInputBarrierCalls)
		}
		if d.earlyInputHandoffDone.Load() {
			t.Fatal("superseded owner latched earlyInputHandoffDone=true")
		}
		if d.HostInboundApplied().LastApplyFailed {
			t.Fatal("superseded owner marked daemon host-inbound state stale")
		}
		if since, detail := d.earlyInputBarrierHoldSnapshot(); !since.IsZero() || detail != "" {
			t.Fatalf("superseded owner fell into fallback barrier-hold mutation: since=%v detail=%q", since, detail)
		}
		if _, serr := os.Stat(handoffPath); !os.IsNotExist(serr) {
			t.Fatalf("superseded owner wrote handoff marker: err=%v", serr)
		}
	})
}

// TestApplyLo0FilterMidOwnerSupersede17319 verifies that a superseded lo0 owner
// abstains after InstallLo0 / DeleteTable without corrupting lo0Enforced,
// lo0LastFailed, or installing a cold-boot fence.
func TestApplyLo0FilterMidOwnerSupersede17319(t *testing.T) {
	t.Run("supersede_in_InstallLo0_success", func(t *testing.T) {
		origInst := nftInstallerImpl
		t.Cleanup(func() { nftInstallerImpl = origInst })
		fenceCalled := false
		fake := &fakeNftInstaller{
			lo0: func(xnft.Lo0FilterSpec) error {
				beginHostAuthAuthority14969()
				return nil
			},
			lo0ColdBootFence: func(xnft.FenceSpec) error { fenceCalled = true; return nil },
		}
		nftInstallerImpl = fake

		d := &Daemon{}
		err := runUnderCurrentGen17319(t, func() error {
			return d.applyLo0Filter(lo0FilterCfg17319())
		})
		if !errors.Is(err, errHostAuthStaleOwner14969) {
			t.Fatalf("superseded applyLo0Filter = %v, want errHostAuthStaleOwner14969", err)
		}
		if d.lo0Enforced.Load() {
			t.Fatal("superseded applyLo0Filter set lo0Enforced=true")
		}
		if d.lo0LastFailed.Load() {
			t.Fatal("superseded applyLo0Filter set lo0LastFailed=true")
		}
		if fenceCalled {
			t.Fatal("superseded applyLo0Filter installed lo0 cold-boot fence")
		}
	})

	t.Run("supersede_in_InstallLo0_error", func(t *testing.T) {
		origInst := nftInstallerImpl
		t.Cleanup(func() { nftInstallerImpl = origInst })
		fenceCalled := false
		fake := &fakeNftInstaller{
			lo0: func(xnft.Lo0FilterSpec) error {
				beginHostAuthAuthority14969()
				return errors.New("injected lo0 netlink error")
			},
			lo0ColdBootFence: func(xnft.FenceSpec) error { fenceCalled = true; return nil },
		}
		nftInstallerImpl = fake

		d := &Daemon{}
		err := runUnderCurrentGen17319(t, func() error {
			return d.applyLo0Filter(lo0FilterCfg17319())
		})
		if !errors.Is(err, errHostAuthStaleOwner14969) {
			t.Fatalf("superseded applyLo0Filter on error = %v, want errHostAuthStaleOwner14969", err)
		}
		if d.lo0LastFailed.Load() {
			t.Fatal("superseded applyLo0Filter corrupted lo0LastFailed=true")
		}
		if fenceCalled {
			t.Fatal("superseded applyLo0Filter installed lo0 cold-boot fence after supersession")
		}
	})

	t.Run("supersede_in_DeleteTable", func(t *testing.T) {
		origInst := nftInstallerImpl
		t.Cleanup(func() { nftInstallerImpl = origInst })
		fake := &fakeNftInstaller{
			del: func(string) error {
				beginHostAuthAuthority14969()
				return nil
			},
		}
		nftInstallerImpl = fake

		d := &Daemon{}
		d.lo0Enforced.Store(true)
		err := runUnderCurrentGen17319(t, func() error {
			return d.applyLo0Filter(&config.Config{})
		})
		if !errors.Is(err, errHostAuthStaleOwner14969) {
			t.Fatalf("superseded lo0 teardown = %v, want errHostAuthStaleOwner14969", err)
		}
		if !d.lo0Enforced.Load() {
			t.Fatal("superseded lo0 teardown cleared lo0Enforced")
		}
		if d.lo0LastFailed.Load() {
			t.Fatal("superseded lo0 teardown corrupted lo0LastFailed=true")
		}
	})
}

// TestSetEarlyInputHandoffDoneSuperseded17319 pins the generation fence on
// setEarlyInputHandoffDone, writeMarkerLocked (including 0-byte residue
// cleanup), and clearEarlyInputHandoffMarker under markerLockMu, while
// preserving fail-open behavior for uncaptured goroutines.
func TestSetEarlyInputHandoffDoneSuperseded17319(t *testing.T) {
	t.Run("superseded_before_write", func(t *testing.T) {
		handoffPath, _ := isolateHandoffMarkers17319(t)
		d := &Daemon{}
		err := runSuperseded17319(t, func() error {
			return d.setEarlyInputHandoffDone()
		})
		if !errors.Is(err, errHostAuthStaleOwner14969) {
			t.Fatalf("superseded setEarlyInputHandoffDone = %v, want errHostAuthStaleOwner14969", err)
		}
		if d.earlyInputHandoffDone.Load() {
			t.Fatal("superseded setEarlyInputHandoffDone set earlyInputHandoffDone=true")
		}
		if _, serr := os.Stat(handoffPath); !os.IsNotExist(serr) {
			t.Fatalf("superseded setEarlyInputHandoffDone created marker at %s (err=%v)", handoffPath, serr)
		}
	})

	t.Run("superseded_mid_flock_removes_zero_byte_residue", func(t *testing.T) {
		handoffPath, _ := isolateHandoffMarkers17319(t)
		origFlock := flockFn
		t.Cleanup(func() { flockFn = origFlock })
		flockFn = func(fd, how int) error {
			beginHostAuthAuthority14969()
			return origFlock(fd, how)
		}

		d := &Daemon{}
		err := runUnderCurrentGen17319(t, func() error {
			return d.setEarlyInputHandoffDone()
		})
		if !errors.Is(err, errHostAuthStaleOwner14969) {
			t.Fatalf("mid-flock superseded setEarlyInputHandoffDone = %v, want errHostAuthStaleOwner14969", err)
		}
		if d.earlyInputHandoffDone.Load() {
			t.Fatal("mid-flock superseded setEarlyInputHandoffDone set earlyInputHandoffDone=true")
		}
		if EarlyInputHandoffMarked() {
			t.Fatalf("mid-flock superseded owner left 0-byte residue marker at %s (EarlyInputHandoffMarked=true)", handoffPath)
		}
		if _, serr := os.Stat(handoffPath); !os.IsNotExist(serr) {
			t.Fatalf("expected %s removed after mid-flock refusal, stat err=%v", handoffPath, serr)
		}
		if EarlyInputHandoffLive() {
			t.Fatal("mid-flock superseded owner retained exclusive marker lock")
		}
	})

	t.Run("superseded_clearEarlyInputHandoffMarker_preserves_live_marker", func(t *testing.T) {
		handoffPath, _ := isolateHandoffMarkers17319(t)
		d := &Daemon{}
		if err := d.setEarlyInputHandoffDone(); err != nil {
			t.Fatalf("seed handoff marker: %v", err)
		}
		if !EarlyInputHandoffLive() {
			t.Fatal("premise: seeded handoff marker not live")
		}
		_ = runSuperseded17319(t, func() error {
			clearEarlyInputHandoffMarker()
			return nil
		})
		if _, serr := os.Stat(handoffPath); serr != nil {
			t.Fatalf("superseded clearEarlyInputHandoffMarker removed marker: %v", serr)
		}
		if !EarlyInputHandoffLive() {
			t.Fatal("superseded clearEarlyInputHandoffMarker released exclusive lock")
		}
	})

	t.Run("superseded_when_already_handed_off", func(t *testing.T) {
		_, _ = isolateHandoffMarkers17319(t)
		d := &Daemon{}
		d.earlyInputHandoffDone.Store(true)
		err := runSuperseded17319(t, func() error {
			return d.setEarlyInputHandoffDone()
		})
		if !errors.Is(err, errHostAuthStaleOwner14969) {
			t.Fatalf("superseded repeat setEarlyInputHandoffDone = %v, want errHostAuthStaleOwner14969", err)
		}
	})

	t.Run("uncaptured_control_succeeds", func(t *testing.T) {
		handoffPath, _ := isolateHandoffMarkers17319(t)
		beginHostAuthAuthority14969()
		d := &Daemon{}
		if err := d.setEarlyInputHandoffDone(); err != nil {
			t.Fatalf("uncaptured setEarlyInputHandoffDone = %v, want nil", err)
		}
		if !d.earlyInputHandoffDone.Load() {
			t.Fatal("uncaptured setEarlyInputHandoffDone did not set earlyInputHandoffDone=true")
		}
		if _, serr := os.Stat(handoffPath); serr != nil {
			t.Fatalf("uncaptured setEarlyInputHandoffDone did not write marker: %v", serr)
		}
	})
}

// TestRearmBootstrapGuardSuperseded17319 drives the bootstrap-rearm branch
// through d.applyHostInboundFilter (with inBootstrap() && earlyInputHandoffDone),
// covering both stale refusal and current-generation control, plus the unowned
// host arm of rearmEarlyInputBootstrapGuard.
func TestRearmBootstrapGuardSuperseded17319(t *testing.T) {
	t.Run("owner_driven_superseded_in_applyHostInboundFilter", func(t *testing.T) {
		handoffPath, _ := isolateHandoffMarkers17319(t)
		origInst := nftInstallerImpl
		origSnap := sampleHostInboundSnapshots
		t.Cleanup(func() {
			nftInstallerImpl = origInst
			sampleHostInboundSnapshots = origSnap
		})
		deleteCalled := false
		fake := &fakeNftInstaller{
			del: func(string) error { deleteCalled = true; return nil },
		}
		nftInstallerImpl = fake
		sampleHostInboundSnapshots = func(*config.Config) []dpuserspace.InterfaceSnapshot {
			// Supersede after owner entry, right before the bootstrap rearm check.
			beginHostAuthAuthority14969()
			return nil
		}

		d := &Daemon{}
		d.bootstrapMode.Store(true)
		d.transitGateOwned.Store(true)
		if err := d.setEarlyInputHandoffDone(); err != nil {
			t.Fatalf("seed handoff: %v", err)
		}

		err := runUnderCurrentGen17319(t, func() error {
			return d.applyHostInboundFilter(&config.Config{})
		})
		if !errors.Is(err, errHostAuthStaleOwner14969) {
			t.Fatalf("superseded bootstrap-rearm owner = %v, want errHostAuthStaleOwner14969", err)
		}
		if !d.earlyInputHandoffDone.Load() {
			t.Fatal("superseded bootstrap-rearm owner cleared earlyInputHandoffDone")
		}
		if _, serr := os.Stat(handoffPath); serr != nil {
			t.Fatalf("superseded bootstrap-rearm owner removed handoff marker: %v", serr)
		}
		if len(fake.earlyInputBarrierCalls) != 0 {
			t.Fatalf("superseded bootstrap-rearm owner touched barrier: %v", fake.earlyInputBarrierCalls)
		}
		if deleteCalled {
			t.Fatal("superseded bootstrap-rearm owner proceeded to DeleteTable")
		}
		if d.HostInboundApplied().LastApplyFailed {
			t.Fatal("superseded bootstrap-rearm owner marked host-inbound state stale")
		}
		if d.EarlyInputGuardSwapFailed() {
			t.Fatal("superseded bootstrap-rearm owner flipped EarlyInputGuardSwapFailed=true")
		}
	})

	t.Run("owner_driven_control_rearms_and_deletes_tables", func(t *testing.T) {
		handoffPath, _ := isolateHandoffMarkers17319(t)
		origInst := nftInstallerImpl
		origSnap := sampleHostInboundSnapshots
		t.Cleanup(func() {
			nftInstallerImpl = origInst
			sampleHostInboundSnapshots = origSnap
		})
		var deleted []string
		fake := &fakeNftInstaller{
			del: func(name string) error { deleted = append(deleted, name); return nil },
		}
		nftInstallerImpl = fake
		sampleHostInboundSnapshots = func(*config.Config) []dpuserspace.InterfaceSnapshot { return nil }

		d := &Daemon{}
		d.bootstrapMode.Store(true)
		d.transitGateOwned.Store(true)
		if err := d.setEarlyInputHandoffDone(); err != nil {
			t.Fatalf("seed handoff: %v", err)
		}

		err := runUnderCurrentGen17319(t, func() error {
			return d.applyHostInboundFilter(&config.Config{})
		})
		if err != nil {
			t.Fatalf("control bootstrap-rearm owner = %v, want nil", err)
		}
		if d.earlyInputHandoffDone.Load() {
			t.Fatal("control bootstrap-rearm owner did not clear earlyInputHandoffDone")
		}
		if _, serr := os.Stat(handoffPath); !os.IsNotExist(serr) {
			t.Fatalf("control bootstrap-rearm owner did not clear handoff marker: err=%v", serr)
		}
		if !slices.Contains(fake.earlyInputBarrierCalls, "install-lifeline") {
			t.Fatalf("control bootstrap-rearm owner did not reinstall lifeline barrier: %v", fake.earlyInputBarrierCalls)
		}
		if len(deleted) == 0 {
			t.Fatal("control bootstrap-rearm owner did not delete stale host-inbound tables")
		}
	})

	t.Run("unowned_host_superseded_does_not_swallow_or_clear", func(t *testing.T) {
		_, _ = isolateHandoffMarkers17319(t)
		origInst := nftInstallerImpl
		origMarker := applianceMarkerFile
		t.Cleanup(func() {
			nftInstallerImpl = origInst
			applianceMarkerFile = origMarker
		})
		applianceMarkerFile = filepath.Join(t.TempDir(), "no-appliance-marker")
		fake := &fakeNftInstaller{}
		nftInstallerImpl = fake

		d := &Daemon{}
		d.earlyInputHandoffDone.Store(true)
		err := runSuperseded17319(t, func() error {
			return d.rearmEarlyInputBootstrapGuard()
		})
		if !errors.Is(err, errHostAuthStaleOwner14969) {
			t.Fatalf("unowned superseded rearmEarlyInputBootstrapGuard = %v, want errHostAuthStaleOwner14969", err)
		}
		if !d.earlyInputHandoffDone.Load() {
			t.Fatal("unowned superseded rearmEarlyInputBootstrapGuard cleared earlyInputHandoffDone")
		}
		if len(fake.earlyInputBarrierCalls) != 0 {
			t.Fatalf("unowned superseded rearmEarlyInputBootstrapGuard touched barrier: %v", fake.earlyInputBarrierCalls)
		}
	})
}
