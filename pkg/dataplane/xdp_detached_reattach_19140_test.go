package dataplane

import (
	"errors"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
)

type reattachTestLink19140 struct {
	link.Link
	info       *link.Info
	infoErr    error
	unpinErr   error
	pinnedPath string
	pinCalls   int
	unpinCalls int
	closeCalls int
	events     []string
}

func (l *reattachTestLink19140) Info() (*link.Info, error) {
	return l.info, l.infoErr
}

func (l *reattachTestLink19140) Pin(path string) error {
	l.pinCalls++
	l.events = append(l.events, "pin")
	if err := os.WriteFile(path, []byte("pin"), 0o600); err != nil {
		return err
	}
	l.pinnedPath = path
	return nil
}

func (l *reattachTestLink19140) Unpin() error {
	l.unpinCalls++
	l.events = append(l.events, "unpin")
	if l.unpinErr != nil {
		return l.unpinErr
	}
	if l.pinnedPath != "" {
		_ = os.Remove(l.pinnedPath)
		l.pinnedPath = ""
	}
	return nil
}

func (l *reattachTestLink19140) Close() error {
	l.closeCalls++
	l.events = append(l.events, "close")
	return nil
}

func newLoadedShimManager19140() *Manager {
	m := New()
	m.loaded.Store(true)
	m.SelectUserspaceXDPShimEntryProgram()
	m.mu.Lock()
	m.programs[userspaceShimEntryProg] = &ebpf.Program{}
	m.mu.Unlock()
	return m
}

func swapXDPInfoAndAttach19140(
	t *testing.T,
	infoFn func(link.Link) (int, bool),
	attachFn func(link.XDPOptions) (link.Link, error),
) {
	t.Helper()
	oldInfo := xdpLinkXDPInfoFn
	oldAttach := attachXDPLinkFn
	if infoFn != nil {
		xdpLinkXDPInfoFn = infoFn
	}
	attachXDPLinkFn = attachFn
	t.Cleanup(func() {
		xdpLinkXDPInfoFn = oldInfo
		attachXDPLinkFn = oldAttach
	})
}

func TestXDPLinkKernelXDPInfoFailSafe19140(t *testing.T) {
	if _, ok := xdpLinkKernelXDPInfo(nil); ok {
		t.Fatal("nil link reported ok=true, want false")
	}
	errStub := &reattachTestLink19140{infoErr: errors.New("BPF_OBJ_GET_INFO failed")}
	if _, ok := xdpLinkKernelXDPInfo(errStub); ok {
		t.Fatal("Info()-erroring link reported ok=true, want false")
	}
	nilInfoStub := &reattachTestLink19140{}
	if _, ok := xdpLinkKernelXDPInfo(nilInfoStub); ok {
		t.Fatal("nil Info link reported ok=true, want false")
	}
	noXDPStub := &reattachTestLink19140{info: &link.Info{}}
	if _, ok := xdpLinkKernelXDPInfo(noXDPStub); ok {
		t.Fatal("non-XDP Info link reported ok=true, want false")
	}
}

func TestAttachXDPEvictsKernelDetachedLinkAndReattaches19140(t *testing.T) {
	cases := []struct {
		name     string
		reported int
	}{
		{name: "detached_ifindex_zero", reported: 0},
		{name: "mismatched_ifindex", reported: 99},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := withTempPinDir9847(t)
			const ifindex = 7

			m := newLoadedShimManager19140()
			stale := &reattachTestLink19140{}
			// Seed a pin on disk without setting stale.pinnedPath to also exercise
			// removeStalePin cleanup when cilium's cached path is empty.
			seedPin9847(t, dir, "xdp_7")
			m.SetLinkForTest(ifindex, stale, nil)
			m.recordGenericFallback(ifindex, errors.New("prior generic fallback"))

			fresh := &reattachTestLink19140{}
			var attachCalls int
			var gotOpts link.XDPOptions
			swapXDPInfoAndAttach19140(
				t,
				func(l link.Link) (int, bool) {
					if l == stale {
						return tc.reported, true
					}
					return ifindex, true
				},
				func(opts link.XDPOptions) (link.Link, error) {
					attachCalls++
					gotOpts = opts
					// Stale pin must already be gone before fresh attach runs.
					if pinExists9847(dir, "xdp_7") {
						t.Error("stale pin xdp_7 still present when fresh attach ran")
					}
					return fresh, nil
				},
			)

			if err := m.AttachXDP(ifindex, false); err != nil {
				t.Fatalf("AttachXDP after kernel detach = %v, want nil", err)
			}
			if attachCalls != 1 {
				t.Fatalf("fresh attach calls = %d, want 1", attachCalls)
			}
			if gotOpts.Interface != ifindex || gotOpts.Flags != link.XDPDriverMode {
				t.Fatalf("fresh attach opts = %+v, want ifindex=%d driver mode", gotOpts, ifindex)
			}
			if stale.unpinCalls != 1 || stale.closeCalls != 1 {
				t.Fatalf("stale link lifecycle = unpin:%d close:%d, want 1/1", stale.unpinCalls, stale.closeCalls)
			}
			if got := m.XDPLinks()[ifindex]; got != fresh {
				t.Fatalf("tracked link = %p, want fresh link %p", got, fresh)
			}
			if fresh.pinCalls != 1 || !pinExists9847(dir, "xdp_7") {
				t.Fatalf("fresh link pin state = calls:%d exists:%v, want 1/true", fresh.pinCalls, pinExists9847(dir, "xdp_7"))
			}
			if len(m.UnintendedGenericXDP()) != 0 {
				t.Fatalf("generic fallback record survived eviction: %v", m.UnintendedGenericXDP())
			}
		})
	}
}

func TestAttachXDPKeepsShortCircuitForLiveOrUnprovenLinks19140(t *testing.T) {
	cases := []struct {
		name      string
		setupLink func(m *Manager, ifindex int) *reattachTestLink19140
		infoFn    func(link.Link) (int, bool)
		wantPin   int
	}{
		{
			name: "live_matching_ifindex",
			setupLink: func(m *Manager, ifindex int) *reattachTestLink19140 {
				l := &reattachTestLink19140{}
				m.SetLinkForTest(ifindex, l, nil)
				return l
			},
			infoFn:  func(link.Link) (int, bool) { return 7, true },
			wantPin: 1,
		},
		{
			name: "info_error_stub_link",
			setupLink: func(m *Manager, ifindex int) *reattachTestLink19140 {
				l := &reattachTestLink19140{infoErr: errors.New("stub link has no kernel info")}
				m.SetLinkForTest(ifindex, l, nil)
				return l
			},
			infoFn:  nil, // production xdpLinkKernelXDPInfo path
			wantPin: 1,
		},
		{
			name: "nil_link_membership",
			setupLink: func(m *Manager, ifindex int) *reattachTestLink19140 {
				m.setXDPLink(ifindex, nil)
				return nil
			},
			infoFn:  nil, // production xdpLinkKernelXDPInfo path
			wantPin: 0,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := withTempPinDir9847(t)
			const ifindex = 7

			m := newLoadedShimManager19140()
			tracked := tc.setupLink(m, ifindex)

			attachCalls := 0
			swapXDPInfoAndAttach19140(
				t,
				tc.infoFn,
				func(link.XDPOptions) (link.Link, error) {
					attachCalls++
					return &reattachTestLink19140{}, nil
				},
			)

			err := m.AttachXDP(ifindex, false)
			if err == nil || !strings.Contains(err.Error(), "already attached") {
				t.Fatalf("AttachXDP = %v, want unchanged \"already attached\" error", err)
			}
			if attachCalls != 0 {
				t.Fatalf("fresh attach calls = %d, want 0", attachCalls)
			}
			if _, ok := m.XDPLinks()[ifindex]; !ok {
				t.Fatal("tracked link was evicted despite not being proven detached")
			}
			if tracked != nil {
				if tracked.closeCalls != 0 {
					t.Fatalf("live/unproven link closed %d times, want 0", tracked.closeCalls)
				}
				if tracked.pinCalls != tc.wantPin {
					t.Fatalf("re-pin calls = %d, want %d (#9847 short-circuit repair)", tracked.pinCalls, tc.wantPin)
				}
				if !pinExists9847(dir, "xdp_7") {
					t.Fatal("xdp_7 missing after #9847 already-attached re-pin")
				}
			}
		})
	}
}

func TestAttachXDPDetachDebtPreservedWhenLiveAndReconciledWhenDetached19140(t *testing.T) {
	t.Run("live_link_keeps_detach_debt_intact", func(t *testing.T) {
		withTempPinDir9847(t)
		const ifindex = 15

		m := newLoadedShimManager19140()
		live := &reattachTestLink19140{}
		m.SetLinkForTest(ifindex, live, nil)
		m.SetDetachDebtForTest(ifindex)

		oldProbe := xdpLinkIfindexFn
		xdpLinkIfindexFn = func(l link.Link) (int, bool) { return ifindex, l == live }
		t.Cleanup(func() { xdpLinkIfindexFn = oldProbe })

		swapXDPInfoAndAttach19140(
			t,
			func(link.Link) (int, bool) { return ifindex, true },
			func(link.XDPOptions) (link.Link, error) {
				t.Fatal("fresh attach must not run for a live tracked link")
				return nil, nil
			},
		)

		err := m.AttachXDP(ifindex, false)
		if err == nil || !strings.Contains(err.Error(), "already attached") {
			t.Fatalf("AttachXDP(live debt link) = %v, want already attached", err)
		}
		if got := m.ReconcileDetachDebt(nil); !reflect.DeepEqual(got, []int{ifindex}) {
			t.Fatalf("detach debt after live AttachXDP = %v, want [%d] (#15289)", got, ifindex)
		}
		if got := m.AttachedXDPIfindexes(); len(got) != 0 {
			t.Fatalf("AttachedXDPIfindexes = %v, want debt member omitted", got)
		}
	})

	t.Run("detached_link_reattach_success_keeps_debt_until_acceptance", func(t *testing.T) {
		withTempPinDir9847(t)
		const ifindex = 16

		m := newLoadedShimManager19140()
		stale := &reattachTestLink19140{}
		fresh := &reattachTestLink19140{}
		m.SetLinkForTest(ifindex, stale, nil)
		m.SetDetachDebtForTest(ifindex)

		swapXDPInfoAndAttach19140(
			t,
			func(l link.Link) (int, bool) {
				if l == stale {
					return 0, true
				}
				return ifindex, true
			},
			func(link.XDPOptions) (link.Link, error) { return fresh, nil },
		)

		if err := m.AttachXDP(ifindex, false); err != nil {
			t.Fatalf("AttachXDP(detached debt link) = %v, want nil", err)
		}
		if got := m.XDPLinks()[ifindex]; got != fresh {
			t.Fatalf("tracked link = %p, want fresh %p", got, fresh)
		}
		// Pre-acceptance (#5485/#10519/#15289): debt stays until post-acceptance
		// ReconcileDetachDebt(allowed) clears it.
		if got := m.ReconcileDetachDebt(nil); !reflect.DeepEqual(got, []int{ifindex}) {
			t.Fatalf("detach debt before acceptance = %v, want [%d]", got, ifindex)
		}
		if got := m.ReconcileDetachDebt([]int{ifindex}); len(got) != 0 {
			t.Fatalf("detach debt after acceptance = %v, want empty", got)
		}
	})

	t.Run("detached_link_reattach_failure_clears_unobservable_debt_and_flag_claims", func(t *testing.T) {
		withTempPinDir9847(t)
		const ifindex = 17
		const siblingIfindex = 18

		m := newLoadedShimManager19140()
		stale := &reattachTestLink19140{}
		m.SetLinkForTest(ifindex, stale, nil)
		m.SetDetachDebtForTest(ifindex)

		soloKey := IfaceZoneKey{Ifindex: ifindex, VlanID: 0}
		sharedKey := IfaceZoneKey{Ifindex: ifindex, VlanID: 50}
		m.xdpFlagClaims[soloKey] = map[int]bool{ifindex: true}
		m.xdpFlagClaims[sharedKey] = map[int]bool{ifindex: true, siblingIfindex: true}

		var flagClearCalls int
		var flagClearIfindex int
		var flagClearAttached bool
		restoreFlagClear := SetDetachXDPFlagClearFnForTest(func(mgr *Manager, idx int, attached bool) error {
			flagClearCalls++
			flagClearIfindex = idx
			flagClearAttached = attached
			return mgr.setXDPAttachedFlag(idx, attached)
		})
		t.Cleanup(restoreFlagClear)

		injected := errors.New("kernel refused attach")
		swapXDPInfoAndAttach19140(
			t,
			func(link.Link) (int, bool) { return 0, true },
			func(link.XDPOptions) (link.Link, error) { return nil, injected },
		)

		err := m.AttachXDP(ifindex, false)
		if !errors.Is(err, injected) {
			t.Fatalf("AttachXDP = %v, want wrapped injected error", err)
		}
		if _, ok := m.XDPLinks()[ifindex]; ok {
			t.Fatal("failed re-attach left stale entry in xdpLinks")
		}
		if got := m.ReconcileDetachDebt(nil); len(got) != 0 {
			t.Fatalf("unobservable detach debt left after failed re-attach = %v, want empty", got)
		}
		if flagClearCalls != 1 || flagClearIfindex != ifindex || flagClearAttached {
			t.Fatalf("flag clear call = calls:%d ifindex:%d attached:%v, want 1/%d/false",
				flagClearCalls, flagClearIfindex, flagClearAttached, ifindex)
		}
		if _, still := m.xdpFlagClaims[soloKey]; still {
			t.Fatalf("solo xdpFlagClaims entry survived failed post-eviction attach: %v", m.xdpFlagClaims)
		}
		if claims := m.xdpFlagClaims[sharedKey]; claims[ifindex] || !claims[siblingIfindex] {
			t.Fatalf("shared xdpFlagClaims = %v, want ifindex %d removed and sibling %d kept",
				claims, ifindex, siblingIfindex)
		}
	})
}

func TestAttachXDPEvictionUnpinErrorFallsBackToRemoveStalePin19140(t *testing.T) {
	dir := withTempPinDir9847(t)
	const ifindex = 19

	m := newLoadedShimManager19140()
	stale := &reattachTestLink19140{
		unpinErr: errors.New("injected unpin failure"),
	}
	seedPin9847(t, dir, "xdp_19")
	m.SetLinkForTest(ifindex, stale, nil)

	fresh := &reattachTestLink19140{}
	swapXDPInfoAndAttach19140(
		t,
		func(l link.Link) (int, bool) {
			if l == stale {
				return 0, true
			}
			return ifindex, true
		},
		func(link.XDPOptions) (link.Link, error) {
			if pinExists9847(dir, "xdp_19") {
				t.Error("stale pin xdp_19 survived Unpin error; removeStalePin fallback did not unlink it")
			}
			return fresh, nil
		},
	)

	if err := m.AttachXDP(ifindex, false); err != nil {
		t.Fatalf("AttachXDP with Unpin error on detached link = %v, want nil", err)
	}
	if stale.unpinCalls != 1 || stale.closeCalls != 1 {
		t.Fatalf("stale link lifecycle = unpin:%d close:%d, want 1/1", stale.unpinCalls, stale.closeCalls)
	}
	if got := m.XDPLinks()[ifindex]; got != fresh {
		t.Fatalf("tracked link = %p, want fresh %p", got, fresh)
	}
	if !pinExists9847(dir, "xdp_19") {
		t.Fatal("fresh pin xdp_19 missing after re-attach")
	}
}

func TestEvictDetachedXDPLinkGuardsProductionPinDir19140(t *testing.T) {
	if linkPinPath != productionLinkPinPath {
		t.Fatalf("fixture: linkPinPath = %q, want production default", linkPinPath)
	}
	m := New()
	defer func() {
		r := recover()
		if r == nil || !strings.Contains(r.(string), "PRODUCTION XDP link pin directory") {
			t.Fatalf("evictDetachedXDPLink against production pin dir did not panic (recovered %v)", r)
		}
	}()
	m.evictDetachedXDPLink(7, &reattachTestLink19140{}, 0)
}
