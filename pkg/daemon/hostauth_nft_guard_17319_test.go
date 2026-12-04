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
//     `nftInstaller`, `hostAuthNftInstaller14969`, or `nftInstallerImpl`
//     outside its declaration and the single `nftInst()` accessor.
//   - Reflection + AST completeness guard over `xnft.Installer` so any new
//     method added to `xnft.Installer` cannot silently bypass the guard
//     through the embedded field, plus dynamic superseded/control checks for
//     every mutator and read-only probe (including optional IPsec interfaces).
//   - Owner-driven mid-owner supersede tests across teardown, real-install,
//     and fallback arms of `applyHostInboundFilter`, plus direct tests of
//     `setEarlyInputHandoffDone` and `rearmEarlyInputBootstrapGuard`.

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

// TestNftInstallerSingleGuardedAccessor17319 parses every non-test Go source
// file in pkg/daemon and verifies that:
//  1. Neither `nftInstaller` nor `hostAuthNftInstaller14969` exists as an
//     identifier in non-test code (eliminating the dual-accessor hazard).
//  2. `nftInstallerImpl` is referenced ONLY at its package var declaration in
//     daemon_nft_netlink.go and inside the single `nftInst()` accessor in
//     daemon_nft.go.
func TestNftInstallerSingleGuardedAccessor17319(t *testing.T) {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatalf("readdir pkg/daemon: %v", err)
	}
	fset := token.NewFileSet()
	sawDecl := false
	sawAccessor := false

	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}

		// Record the exact allowed AST ranges for nftInstallerImpl.
		var declIdent *ast.Ident
		var nftInstBody *ast.BlockStmt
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
							}
						}
					}
				}
			case *ast.FuncDecl:
				if name == "daemon_nft.go" && d.Recv == nil && d.Name.Name == "nftInst" {
					nftInstBody = d.Body
					sawAccessor = true
				}
			}
		}

		ast.Inspect(file, func(n ast.Node) bool {
			id, ok := n.(*ast.Ident)
			if !ok {
				return true
			}
			pos := fset.Position(id.Pos())
			switch id.Name {
			case "nftInstaller":
				t.Errorf("%s:%d: forbidden raw identifier nftInstaller in non-test code (use nftInst())", pos.Filename, pos.Line)
			case "hostAuthNftInstaller14969":
				t.Errorf("%s:%d: forbidden legacy dual accessor hostAuthNftInstaller14969 in non-test code (use nftInst())", pos.Filename, pos.Line)
			case "nftInstallerImpl":
				if id == declIdent {
					return true
				}
				if nftInstBody != nil && id.Pos() >= nftInstBody.Pos() && id.End() <= nftInstBody.End() {
					return true
				}
				t.Errorf("%s:%d: raw nftInstallerImpl referenced outside nftInst() — bypasses #17319 host-auth guard", pos.Filename, pos.Line)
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

// TestGuardedNftInstallerCoversAllMethods17319 structurally prevents any new
// xnft.Installer method from silently bypassing the host-auth guard through
// embedding:
//  1. Reflects over the complete xnft.Installer interface method set.
//  2. Inspects daemon_nft.go's AST to verify guardedNftInstaller14969 embeds
//     xnft.Installer and every explicit mutator override calls
//     checkHostAuthSeam14969() BEFORE calling g.Installer.
//  3. Requires EVERY xnft.Installer method to be either an AST-verified
//     guarded mutator override or in the explicit read-only probe allowlist.
//  4. Dynamically invokes every mutator (including optional IPsec mutators)
//     and every read-only probe under a superseded generation to prove
//     refusal vs pass-through behavior.
func TestGuardedNftInstallerCoversAllMethods17319(t *testing.T) {
	readOnlyProbes := map[string]bool{
		"EarlyInputBarrierPresent":   true,
		"VerifyHostInboundOverlay":   true,
		"TableEnforcing":             true,
		"TableDropsInput":            true,
		"VerifyIpsecQuarantineGuard": true,
	}

	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "daemon_nft.go", nil, 0)
	if err != nil {
		t.Fatalf("parse daemon_nft.go: %v", err)
	}

	embeddedInstaller := false
	declaredGuardedMutators := map[string]bool{}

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
			if !ok || recvIdent.Name != "guardedNftInstaller14969" {
				continue
			}
			if d.Name.Name == "UsesDurableIpsecIdentity9506" {
				continue
			}
			// Verify checkHostAuthSeam14969() is called strictly BEFORE any g.Installer access.
			var firstCheckPos, firstInnerPos token.Pos
			ast.Inspect(d.Body, func(n ast.Node) bool {
				switch x := n.(type) {
				case *ast.CallExpr:
					if id, ok := x.Fun.(*ast.Ident); ok && id.Name == "checkHostAuthSeam14969" {
						if !firstCheckPos.IsValid() || x.Pos() < firstCheckPos {
							firstCheckPos = x.Pos()
						}
					}
				case *ast.SelectorExpr:
					if x.Sel.Name == "Installer" {
						if !firstInnerPos.IsValid() || x.Pos() < firstInnerPos {
							firstInnerPos = x.Pos()
						}
					}
				}
				return true
			})
			if !firstCheckPos.IsValid() {
				t.Errorf("guardedNftInstaller14969.%s does not call checkHostAuthSeam14969()", d.Name.Name)
				continue
			}
			if firstInnerPos.IsValid() && firstCheckPos >= firstInnerPos {
				t.Errorf("guardedNftInstaller14969.%s calls checkHostAuthSeam14969() after touching g.Installer", d.Name.Name)
				continue
			}
			declaredGuardedMutators[d.Name.Name] = true
		}
	}
	if !embeddedInstaller {
		t.Fatal("guardedNftInstaller14969 must embed xnft.Installer")
	}

	ifaceType := reflect.TypeOf((*xnft.Installer)(nil)).Elem()
	ifaceMethods := map[string]bool{}
	for i := range ifaceType.NumMethod() {
		name := ifaceType.Method(i).Name
		ifaceMethods[name] = true
		isGuarded := declaredGuardedMutators[name]
		isReadOnly := readOnlyProbes[name]
		if !isGuarded && !isReadOnly {
			t.Errorf("xnft.Installer method %q is neither a guarded mutator override on guardedNftInstaller14969 nor in the read-only probe allowlist — classify and fence it (#17319)", name)
		}
		if isGuarded && isReadOnly {
			t.Errorf("xnft.Installer method %q is in both guarded mutators and read-only probes", name)
		}
	}
	for name := range readOnlyProbes {
		if !ifaceMethods[name] {
			t.Errorf("read-only probe allowlist contains stale method %q not on xnft.Installer", name)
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

	// Plain fakeNftInstaller does NOT report ipsecCaptureGuardedInstaller or durable identity.
	nftInstallerImpl = &fakeNftInstaller{}
	if _, ok := nftInstIpsecGuarded(); ok {
		t.Fatal("nftInstIpsecGuarded() returned ok=true for plain fakeNftInstaller")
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
			rem, ok := nftInst().(ipsecIdentityRemover9506)
			if !ok {
				return errors.New("missing ipsecIdentityRemover9506")
			}
			return rem.RemoveIpsecDivertWithIdentity9506(xnft.IpsecDivertRemovalIdentity9506{})
		}},
		{"InstallIpsecQuarantineGuard", func() error {
			qi, ok := nftInst().(ipsecCaptureQuarantineInstaller)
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
	for _, tc := range mutators {
		err := runSuperseded17319(t, tc.call)
		if !errors.Is(err, errHostAuthStaleOwner14969) {
			t.Errorf("superseded %s = %v, want errHostAuthStaleOwner14969", tc.name, err)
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
		if slices.Contains(fake.earlyInputBarrierCalls, "remove") {
			t.Fatalf("superseded fallback owner removed early-input barrier: calls=%v", fake.earlyInputBarrierCalls)
		}
		if d.earlyInputHandoffDone.Load() {
			t.Fatal("superseded fallback owner latched earlyInputHandoffDone=true")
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
		sampleHostInboundSnapshots = func(*config.Config) []dpuserspace.InterfaceSnapshot {
			beginHostAuthAuthority14969()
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
		d.hostInboundCoveredAddrs = map[string]struct{}{
			hostInboundDropAddrKey('4', "10.77.0.1"): {},
		}
		err := runUnderCurrentGen17319(t, func() error {
			return d.applyHostInboundFilter(cfg)
		})
		if !errors.Is(err, errHostAuthStaleOwner14969) {
			t.Fatalf("superseded enforced owner = %v, want errHostAuthStaleOwner14969", err)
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
		if _, serr := os.Stat(handoffPath); !os.IsNotExist(serr) {
			t.Fatalf("superseded owner wrote handoff marker: err=%v", serr)
		}
	})
}

// TestSetEarlyInputHandoffDoneSuperseded17319 pins the generation fence on
// setEarlyInputHandoffDone and writeMarkerLocked, while preserving fail-open
// behavior for uncaptured goroutines (normal startup/bootstrap).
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

	t.Run("superseded_mid_flock", func(t *testing.T) {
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
		if got, rerr := os.ReadFile(handoffPath); rerr == nil && len(got) > 0 {
			t.Fatalf("mid-flock superseded owner published handoff marker content %q", string(got))
		}
		if EarlyInputHandoffLive() {
			t.Fatal("mid-flock superseded owner retained exclusive marker lock")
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

// TestRearmBootstrapGuardSuperseded17319 verifies that a superseded owner on
// the bootstrap rollback path cannot clear earlyInputHandoffDone, unlink the
// handoff marker, or reinstall the early-input guard.
func TestRearmBootstrapGuardSuperseded17319(t *testing.T) {
	handoffPath, _ := isolateHandoffMarkers17319(t)
	origInst := nftInstallerImpl
	t.Cleanup(func() { nftInstallerImpl = origInst })
	fake := &fakeNftInstaller{}
	nftInstallerImpl = fake

	d := &Daemon{}
	if err := d.setEarlyInputHandoffDone(); err != nil {
		t.Fatalf("seed handoff: %v", err)
	}
	err := runSuperseded17319(t, func() error {
		return d.rearmEarlyInputBootstrapGuard()
	})
	if !errors.Is(err, errHostAuthStaleOwner14969) {
		t.Fatalf("superseded rearmEarlyInputBootstrapGuard = %v, want errHostAuthStaleOwner14969", err)
	}
	if !d.earlyInputHandoffDone.Load() {
		t.Fatal("superseded rearmEarlyInputBootstrapGuard cleared earlyInputHandoffDone")
	}
	if _, serr := os.Stat(handoffPath); serr != nil {
		t.Fatalf("superseded rearmEarlyInputBootstrapGuard removed handoff marker: %v", serr)
	}
	if len(fake.earlyInputBarrierCalls) != 0 {
		t.Fatalf("superseded rearmEarlyInputBootstrapGuard touched barrier: %v", fake.earlyInputBarrierCalls)
	}
	if d.EarlyInputGuardSwapFailed() {
		t.Fatal("superseded rearmEarlyInputBootstrapGuard flipped EarlyInputGuardSwapFailed=true")
	}
}
