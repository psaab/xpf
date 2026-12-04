package daemon

import (
	"bytes"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/dhcp"
	"github.com/psaab/xpf/pkg/frr"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// Test-only alias pointing at the single canonical constant in pkg/dhcp so
// existing untouched regression tests in pkg/daemon continue to compile
// without duplicating the env-var literal (#17329).
const dhcpClasslessTrustOverrideEnv = dhcp.ClasslessTrustOverrideEnv

// TestClasslessAdmitBackendParityFRRvsMgmtVRF_17329 runs every shared gate row
// against BOTH FRR-built ClasslessAdmitFacts (pkg/frr.ClasslessAdmitFacts) and
// management-VRF-built ClasslessAdmitFacts (mgmtVRFClasslessAdmitFacts) under
// both trust=false and trust=true, asserting identical admission verdicts.
//
// It also runs real backend execution cells (collectDHCPRoutes for FRR and
// applyMgmtVRFRoutesTo for mgmt-VRF) so deleting the connected gate row from
// pkg/dhcp/classless_admit.go reds BOTH backend cells.
func TestClasslessAdmitBackendParityFRRvsMgmtVRF_17329(t *testing.T) {
	routeFor := func(cidr string, family int, proto netlink.RouteProtocol, prio int) netlink.Route {
		t.Helper()
		_, dst, err := net.ParseCIDR(cidr)
		if err != nil {
			t.Fatalf("ParseCIDR(%q): %v", cidr, err)
		}
		return netlink.Route{
			Dst:      dst,
			Family:   family,
			Protocol: proto,
			Priority: prio,
			Table:    mgmtVRFTableID,
		}
	}
	invErr := errors.New("injected route inventory failure")

	type parityCase struct {
		name          string
		frrFacts      func() dhcp.ClasslessAdmitFacts
		mgmtFacts     func() dhcp.ClasslessAdmitFacts
		wantGate      string
		wantTrueGates []string
	}

	cases := []parityCase{
		{
			name:     "connected subnet v4",
			wantGate: dhcp.ClasslessGateConnected,
			frrFacts: func() dhcp.ClasslessAdmitFacts {
				return frr.ClasslessAdmitFacts(&frr.FullConfig{
					ConnectedRoutes: []frr.RIBRoute{{Destination: "192.0.2.0/24"}},
				}, frr.DHCPRoute{Destination: "192.0.2.42/32", Gateway: "192.0.2.1"})
			},
			mgmtFacts: func() dhcp.ClasslessAdmitFacts {
				f, _ := mgmtVRFClasslessAdmitFacts(
					netip.MustParsePrefix("192.0.2.42/32"), netlink.FAMILY_V4,
					nil, nil, nil,
					[]netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")},
					nil, nil, nil,
				)
				return f
			},
		},
		{
			name:     "connected subnet v6",
			wantGate: dhcp.ClasslessGateConnected,
			frrFacts: func() dhcp.ClasslessAdmitFacts {
				return frr.ClasslessAdmitFacts(&frr.FullConfig{
					ConnectedRoutes: []frr.RIBRoute{{Destination: "2001:db8:1::/64"}},
				}, frr.DHCPRoute{Destination: "2001:db8:1::42/128", Gateway: "fe80::1", IsIPv6: true})
			},
			mgmtFacts: func() dhcp.ClasslessAdmitFacts {
				f, _ := mgmtVRFClasslessAdmitFacts(
					netip.MustParsePrefix("2001:db8:1::42/128"), netlink.FAMILY_V6,
					nil, nil, nil,
					[]netip.Prefix{netip.MustParsePrefix("2001:db8:1::/64")},
					nil, nil, nil,
				)
				return f
			},
		},
		{
			name:     "inventory failure",
			wantGate: dhcp.ClasslessGateInventory,
			frrFacts: func() dhcp.ClasslessAdmitFacts {
				return frr.ClasslessAdmitFacts(&frr.FullConfig{
					RIBRouteInventoryFailed: true,
				}, frr.DHCPRoute{Destination: "198.51.100.0/24", Gateway: "192.0.2.1"})
			},
			mgmtFacts: func() dhcp.ClasslessAdmitFacts {
				f, _ := mgmtVRFClasslessAdmitFacts(
					netip.MustParsePrefix("198.51.100.0/24"), netlink.FAMILY_V4,
					nil, nil, nil, nil,
					invErr, nil, nil,
				)
				return f
			},
		},
		{
			name:     "unsafe broad /1",
			wantGate: dhcp.ClasslessGateUnsafe,
			frrFacts: func() dhcp.ClasslessAdmitFacts {
				return frr.ClasslessAdmitFacts(&frr.FullConfig{}, frr.DHCPRoute{
					Destination: "0.0.0.0/1", Gateway: "192.0.2.1",
				})
			},
			mgmtFacts: func() dhcp.ClasslessAdmitFacts {
				f, _ := mgmtVRFClasslessAdmitFacts(
					netip.MustParsePrefix("0.0.0.0/1"), netlink.FAMILY_V4,
					nil, nil, nil, nil, nil, nil, nil,
				)
				return f
			},
		},
		{
			name:     "unsafe martian v4 loopback",
			wantGate: dhcp.ClasslessGateUnsafe,
			frrFacts: func() dhcp.ClasslessAdmitFacts {
				return frr.ClasslessAdmitFacts(&frr.FullConfig{}, frr.DHCPRoute{
					Destination: "127.0.0.0/8", Gateway: "192.0.2.1",
				})
			},
			mgmtFacts: func() dhcp.ClasslessAdmitFacts {
				f, _ := mgmtVRFClasslessAdmitFacts(
					netip.MustParsePrefix("127.0.0.0/8"), netlink.FAMILY_V4,
					nil, nil, nil, nil, nil, nil, nil,
				)
				return f
			},
		},
		{
			name:     "unsafe martian v6 link-local",
			wantGate: dhcp.ClasslessGateUnsafe,
			frrFacts: func() dhcp.ClasslessAdmitFacts {
				return frr.ClasslessAdmitFacts(&frr.FullConfig{}, frr.DHCPRoute{
					Destination: "fe80::/64", Gateway: "fe80::1", IsIPv6: true,
				})
			},
			mgmtFacts: func() dhcp.ClasslessAdmitFacts {
				f, _ := mgmtVRFClasslessAdmitFacts(
					netip.MustParsePrefix("fe80::/64"), netlink.FAMILY_V6,
					nil, nil, nil, nil, nil, nil, nil,
				)
				return f
			},
		},
		{
			name:     "operator static covers learned route",
			wantGate: dhcp.ClasslessGateOperator,
			frrFacts: func() dhcp.ClasslessAdmitFacts {
				return frr.ClasslessAdmitFacts(&frr.FullConfig{
					StaticRoutes: []*config.StaticRoute{{
						Destination: "10.0.0.0/8",
						Preference:  5,
						NextHops:    []config.NextHopEntry{{Address: "172.16.50.1"}},
					}},
				}, frr.DHCPRoute{Destination: "10.20.0.0/16", Gateway: "192.0.2.1"})
			},
			mgmtFacts: func() dhcp.ClasslessAdmitFacts {
				f, _ := mgmtVRFClasslessAdmitFacts(
					netip.MustParsePrefix("10.20.0.0/16"), netlink.FAMILY_V4,
					nil, nil, nil, nil, nil,
					[]netlink.Route{routeFor("10.0.0.0/8", netlink.FAMILY_V4, unix.RTPROT_STATIC, 5)},
					nil,
				)
				return f
			},
		},
		{
			name:     "high-preference static (>200) does not suppress learned route",
			wantGate: "",
			frrFacts: func() dhcp.ClasslessAdmitFacts {
				return frr.ClasslessAdmitFacts(&frr.FullConfig{
					StaticRoutes: []*config.StaticRoute{{
						Destination: "10.0.0.0/8",
						Preference:  250,
						NextHops:    []config.NextHopEntry{{Address: "172.16.50.1"}},
					}},
				}, frr.DHCPRoute{Destination: "10.20.0.0/16", Gateway: "192.0.2.1"})
			},
			mgmtFacts: func() dhcp.ClasslessAdmitFacts {
				f, _ := mgmtVRFClasslessAdmitFacts(
					netip.MustParsePrefix("10.20.0.0/16"), netlink.FAMILY_V4,
					nil, nil, nil, nil, nil,
					[]netlink.Route{routeFor("10.0.0.0/8", netlink.FAMILY_V4, unix.RTPROT_STATIC, 250)},
					nil,
				)
				return f
			},
		},
		{
			name:     "dynamic RIB covers learned route",
			wantGate: dhcp.ClasslessGateDynamic,
			frrFacts: func() dhcp.ClasslessAdmitFacts {
				return frr.ClasslessAdmitFacts(&frr.FullConfig{
					RIBRoutes: []frr.RIBRoute{
						{Destination: "0.0.0.0/0"},
						{Destination: "10.0.0.0/8"},
					},
				}, frr.DHCPRoute{Destination: "10.5.0.0/16", Gateway: "192.0.2.1"})
			},
			mgmtFacts: func() dhcp.ClasslessAdmitFacts {
				f, _ := mgmtVRFClasslessAdmitFacts(
					netip.MustParsePrefix("10.5.0.0/16"), netlink.FAMILY_V4,
					nil, nil, nil, nil, nil, nil,
					[]netlink.Route{
						routeFor("0.0.0.0/0", netlink.FAMILY_V4, unix.RTPROT_BGP, 20),
						routeFor("10.0.0.0/8", netlink.FAMILY_V4, unix.RTPROT_BGP, 20),
					},
				)
				return f
			},
		},
		{
			name:     "dynamic default does not cover specific learned route",
			wantGate: "",
			frrFacts: func() dhcp.ClasslessAdmitFacts {
				return frr.ClasslessAdmitFacts(&frr.FullConfig{
					RIBRoutes: []frr.RIBRoute{{Destination: "0.0.0.0/0"}},
				}, frr.DHCPRoute{Destination: "198.51.100.0/24", Gateway: "192.0.2.1"})
			},
			mgmtFacts: func() dhcp.ClasslessAdmitFacts {
				f, _ := mgmtVRFClasslessAdmitFacts(
					netip.MustParsePrefix("198.51.100.0/24"), netlink.FAMILY_V4,
					nil, nil, nil, nil, nil, nil,
					[]netlink.Route{routeFor("0.0.0.0/0", netlink.FAMILY_V4, unix.RTPROT_BGP, 20)},
				)
				return f
			},
		},
		{
			name:          "explicit IPv6 RIO ::/0 covered by dynamic ::/0 matches identically",
			wantGate:      dhcp.ClasslessGateUnsafe,
			wantTrueGates: []string{dhcp.ClasslessGateUnsafe, dhcp.ClasslessGateDynamic},
			frrFacts: func() dhcp.ClasslessAdmitFacts {
				return frr.ClasslessAdmitFacts(&frr.FullConfig{
					RIBRoutes: []frr.RIBRoute{{Destination: "::/0"}},
				}, frr.DHCPRoute{Destination: "::/0", Gateway: "fe80::1", IsIPv6: true})
			},
			mgmtFacts: func() dhcp.ClasslessAdmitFacts {
				f, _ := mgmtVRFClasslessAdmitFacts(
					netip.MustParsePrefix("::/0"), netlink.FAMILY_V6,
					nil, nil, nil, nil, nil, nil,
					[]netlink.Route{routeFor("::/0", netlink.FAMILY_V6, unix.RTPROT_BGP, 20)},
				)
				return f
			},
		},
		{
			name:          "multi-hit broad + operator default matches identically",
			wantGate:      dhcp.ClasslessGateUnsafe,
			wantTrueGates: []string{dhcp.ClasslessGateUnsafe, dhcp.ClasslessGateOperator},
			frrFacts: func() dhcp.ClasslessAdmitFacts {
				return frr.ClasslessAdmitFacts(&frr.FullConfig{
					StaticRoutes: []*config.StaticRoute{{
						Destination: "0.0.0.0/0",
						Preference:  5,
						NextHops:    []config.NextHopEntry{{Address: "172.16.50.1"}},
					}},
				}, frr.DHCPRoute{Destination: "0.0.0.0/1", Gateway: "192.0.2.1"})
			},
			mgmtFacts: func() dhcp.ClasslessAdmitFacts {
				f, _ := mgmtVRFClasslessAdmitFacts(
					netip.MustParsePrefix("0.0.0.0/1"), netlink.FAMILY_V4,
					nil, nil, nil, nil, nil,
					[]netlink.Route{routeFor("0.0.0.0/0", netlink.FAMILY_V4, unix.RTPROT_STATIC, 5)},
					nil,
				)
				return f
			},
		},
		{
			name:     "clean route admitted identically",
			wantGate: "",
			frrFacts: func() dhcp.ClasslessAdmitFacts {
				return frr.ClasslessAdmitFacts(&frr.FullConfig{
					ConnectedRoutes: []frr.RIBRoute{{Destination: "192.0.2.0/24"}},
					StaticRoutes: []*config.StaticRoute{{
						Destination: "10.0.0.0/8",
						NextHops:    []config.NextHopEntry{{Address: "172.16.50.1"}},
					}},
				}, frr.DHCPRoute{Destination: "198.51.100.0/24", Gateway: "192.0.2.1"})
			},
			mgmtFacts: func() dhcp.ClasslessAdmitFacts {
				f, _ := mgmtVRFClasslessAdmitFacts(
					netip.MustParsePrefix("198.51.100.0/24"), netlink.FAMILY_V4,
					nil, nil, nil,
					[]netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")},
					nil,
					[]netlink.Route{routeFor("10.0.0.0/8", netlink.FAMILY_V4, unix.RTPROT_STATIC, 5)},
					nil,
				)
				return f
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ff := tc.frrFacts()
			mf := tc.mgmtFacts()
			for _, trust := range []bool{false, true} {
				fv := dhcp.EvaluateClasslessAdmit(ff, trust)
				mv := dhcp.EvaluateClasslessAdmit(mf, trust)
				if fv.Admit != mv.Admit {
					t.Errorf("trust=%v Admit mismatch: frr=%v mgmt=%v (fv=%+v mv=%+v)",
						trust, fv.Admit, mv.Admit, fv, mv)
				}
				if fv.Gate != mv.Gate || fv.Gate != tc.wantGate {
					t.Errorf("trust=%v Gate mismatch: frr=%q mgmt=%q want=%q",
						trust, fv.Gate, mv.Gate, tc.wantGate)
				}
				if fv.Covering != mv.Covering {
					t.Errorf("trust=%v Covering mismatch: frr=%v mgmt=%v",
						trust, fv.Covering, mv.Covering)
				}
				if len(fv.Hits) != len(mv.Hits) {
					t.Errorf("trust=%v len(Hits) mismatch: frr=%+v mgmt=%+v",
						trust, fv.Hits, mv.Hits)
				}
				if trust && len(tc.wantTrueGates) > 0 {
					if len(fv.Hits) != len(tc.wantTrueGates) {
						t.Errorf("trust=true len(Hits) = %d (%+v), want %d (%v)",
							len(fv.Hits), fv.Hits, len(tc.wantTrueGates), tc.wantTrueGates)
					} else {
						for i, wantG := range tc.wantTrueGates {
							if fv.Hits[i].Gate != wantG || mv.Hits[i].Gate != wantG {
								t.Errorf("trust=true Hits[%d].Gate frr=%q mgmt=%q, want %q",
									i, fv.Hits[i].Gate, mv.Hits[i].Gate, wantG)
							}
						}
					}
				}
				for i := range fv.Hits {
					if i >= len(mv.Hits) {
						break
					}
					if fv.Hits[i].Gate != mv.Hits[i].Gate || fv.Hits[i].Covering != mv.Hits[i].Covering {
						t.Errorf("trust=%v Hits[%d] mismatch: frr=%+v mgmt=%+v",
							trust, i, fv.Hits[i], mv.Hits[i])
					}
					if fv.Hits[i].Gate != dhcp.ClasslessGateInventory && fv.Hits[i].Reason != mv.Hits[i].Reason {
						t.Errorf("trust=%v Hits[%d].Reason mismatch: frr=%q mgmt=%q",
							trust, i, fv.Hits[i].Reason, mv.Hits[i].Reason)
					}
				}
			}
		})
	}
}

// TestConnectedGateSharedAcrossBothBackends_17329 exercises the real
// collectDHCPRoutes (FRR side) and applyMgmtVRFRoutesTo (mgmt-VRF side) with
// identical connected-subnet overlaps. Deleting ClasslessGateConnected from
// pkg/dhcp/classless_admit.go fails BOTH subtests.
func TestConnectedGateSharedAcrossBothBackends_17329(t *testing.T) {
	t.Run("FRR collectDHCPRoutes backend cell", func(t *testing.T) {
		t.Setenv(dhcp.ClasslessTrustOverrideEnv, "")
		store := testStoreWithSetConfig(t, []string{
			"set interfaces ge-0/0/0 unit 0 family inet address 192.0.2.2/24",
			"set interfaces ge-0/0/1 unit 0 family inet dhcp",
		})
		mgr := dhcp.NewManagerForTesting(nil)
		mgr.SeedLeaseForTesting("ge-0-0-1", dhcp.AFInet, &dhcp.Lease{
			Interface: "ge-0-0-1",
			Family:    dhcp.AFInet,
			Address:   netip.MustParsePrefix("198.51.100.10/24"),
			ClasslessRoutes: []dhcp.LeaseRoute{
				{Destination: netip.MustParsePrefix("192.0.2.42/32"), Gateway: netip.MustParseAddr("198.51.100.1")},
				{Destination: netip.MustParsePrefix("203.0.113.0/24"), Gateway: netip.MustParseAddr("198.51.100.1")},
			},
		})
		routes := (&Daemon{store: store, dhcp: mgr}).collectDHCPRoutes()
		got := map[string]int{}
		for _, r := range routes {
			got[r.Destination]++
		}
		if got["192.0.2.42/32"] != 0 || got["203.0.113.0/24"] != 1 {
			t.Fatalf("FRR backend cell connected gate failed: %+v", got)
		}
	})

	t.Run("mgmt-VRF applyMgmtVRFRoutesTo backend cell", func(t *testing.T) {
		t.Setenv(dhcp.ClasslessTrustOverrideEnv, "")
		fake := &fakeMgmtProgrammer{
			links: map[string]int{"fxp0": 7},
			v4:    []netlink.Route{connectedRoute11362(t, "192.0.2.0/24", 7)},
		}
		lease := classlessLease9943("192.0.2.42/32", "203.0.113.0/24")
		if err := (&Daemon{}).applyMgmtVRFRoutesTo(fake, []*dhcp.Lease{lease}, map[string]bool{"fxp0": true}); err != nil {
			t.Fatalf("applyMgmtVRFRoutesTo: %v", err)
		}
		got := replacedDestinations9943(fake.replaced)
		if got["192.0.2.42/32"] != 0 || got["203.0.113.0/24"] != 1 {
			t.Fatalf("mgmt-VRF backend cell connected gate failed: %+v", got)
		}
	})
}

// TestMgmtVRFInventoryFailureTrustOverrideFailClosed_17329 pins the #11362
// fail-closed boundary on route-inventory failures under
// XPF_DHCP_TRUST_CLASSLESS_OVERRIDE=1:
//   - clustered config -> refused (non-overridable #11362 fence)
//   - cfg == nil (store unavailable) -> refused (fail-closed)
//   - positively proven standalone (cfg != nil && cfg.Chassis.Cluster == nil)
//     -> overridden with loud security warning (parity with FRR)
func TestMgmtVRFInventoryFailureTrustOverrideFailClosed_17329(t *testing.T) {
	t.Run("clustered config refuses under trust override", func(t *testing.T) {
		t.Setenv(dhcp.ClasslessTrustOverrideEnv, "1")
		store := testStoreWithSetConfig(t, []string{
			"set chassis cluster cluster-id 1",
			"set chassis cluster node 0",
			"set chassis cluster authentication-key xpf-test-cluster-authentication-key-17329",
			"set chassis cluster control-interface em0",
			"set chassis cluster peer-address 10.77.0.2",
			"set chassis cluster fabric-interface fab0",
			"set chassis cluster fabric-peer-address 10.78.0.2",
			"set chassis cluster redundancy-group 1 node 0 priority 200",
			"set interfaces fxp0 unit 0 family inet address 192.0.2.2/24",
			"set interfaces em0 unit 0 family inet address 10.77.0.1/24",
			"set interfaces fab0 unit 0 family inet address 10.78.0.1/24",
		})
		fake := &fakeMgmtProgrammer{
			links:   map[string]int{"fxp0": 7, "em0": 8, "fab0": 9},
			listErr: errors.New("injected netlink table dump failure"),
		}
		lease := classlessLease9943("198.51.100.0/24")
		var logs bytes.Buffer
		prev := slog.Default()
		slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
		defer slog.SetDefault(prev)

		err := (&Daemon{store: store}).applyMgmtVRFRoutesTo(
			fake, []*dhcp.Lease{lease}, map[string]bool{"fxp0": true, "em0": true, "fab0": true},
		)
		if err == nil {
			t.Fatal("expected route inventory error")
		}
		if len(fake.replaced) != 0 {
			t.Fatalf("clustered inventory failure must refuse even under trust override: %v", replacedDestinations9943(fake.replaced))
		}
		if !strings.Contains(logs.String(), "without a complete cluster control/fabric prefix inventory (#11362)") {
			t.Errorf("missing #11362 refusal alarm: %s", logs.String())
		}
	})

	t.Run("nil active config fails closed under trust override", func(t *testing.T) {
		t.Setenv(dhcp.ClasslessTrustOverrideEnv, "1")
		fake := &fakeMgmtProgrammer{
			links:   map[string]int{"fxp0": 7},
			listErr: errors.New("injected netlink table dump failure"),
		}
		lease := classlessLease9943("198.51.100.0/24")
		var logs bytes.Buffer
		prev := slog.Default()
		slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
		defer slog.SetDefault(prev)

		err := (&Daemon{}).applyMgmtVRFRoutesTo(fake, []*dhcp.Lease{lease}, map[string]bool{"fxp0": true})
		if err == nil {
			t.Fatal("expected route inventory error")
		}
		if len(fake.replaced) != 0 {
			t.Fatalf("nil-config inventory failure must fail closed even under trust override: %v", replacedDestinations9943(fake.replaced))
		}
		if !strings.Contains(logs.String(), "without a complete cluster control/fabric prefix inventory (#11362)") {
			t.Errorf("missing #11362 fail-closed alarm: %s", logs.String())
		}
	})

	t.Run("confirmed standalone overrides with warning under trust override", func(t *testing.T) {
		t.Setenv(dhcp.ClasslessTrustOverrideEnv, "1")
		store := testStoreWithSetConfig(t, []string{
			"set interfaces fxp0 unit 0 family inet address 192.0.2.2/24",
		})
		if cfg := store.ActiveConfig(); cfg == nil || cfg.Chassis.Cluster != nil {
			t.Fatal("fixture must compile a standalone config")
		}
		fake := &fakeMgmtProgrammer{
			links:   map[string]int{"fxp0": 7},
			listErr: errors.New("injected netlink table dump failure"),
		}
		lease := classlessLease9943("198.51.100.0/24")
		var logs bytes.Buffer
		prev := slog.Default()
		slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
		defer slog.SetDefault(prev)

		err := (&Daemon{store: store}).applyMgmtVRFRoutesTo(fake, []*dhcp.Lease{lease}, map[string]bool{"fxp0": true})
		if err == nil {
			t.Fatal("expected route inventory error to still be surfaced")
		}
		if got := replacedDestinations9943(fake.replaced); got["198.51.100.0/24"] != 1 {
			t.Fatalf("confirmed standalone must admit route under trust override, got %v (logs: %s)", got, logs.String())
		}
		for _, want := range []string{
			"SECURITY: DHCP classless trust override allows a route despite incomplete route inventory (#9943)",
			"env=" + dhcp.ClasslessTrustOverrideEnv,
		} {
			if !strings.Contains(logs.String(), want) {
				t.Errorf("standalone override warning missing %q: %s", want, logs.String())
			}
		}
	})
}
