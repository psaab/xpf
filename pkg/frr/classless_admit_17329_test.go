package frr

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/config"
	"github.com/psaab/xpf/pkg/dhcp"
)

// Test-only alias pointing at the single canonical constant in pkg/dhcp so
// existing untouched regression tests in pkg/frr continue to compile without
// duplicating the env-var literal (#17329).
const dhcpClasslessTrustOverrideEnv = dhcp.ClasslessTrustOverrideEnv

// TestFRRClasslessAdmitEveryGateRow_17329 verifies that FRR's renderDHCPDefaults
// delegates every classless gate row (including connected subnets, RIB
// inventory failure, broad/martian safety, configured statics, and live
// dynamic/preferred RIB routes) to pkg/dhcp.EvaluateClasslessAdmit.
//
// Mutation check: deleting ClasslessGateConnected from pkg/dhcp/classless_admit.go
// causes the "connected" cell below to fail because the covered prefix renders.
func TestFRRClasslessAdmitEveryGateRow_17329(t *testing.T) {
	tests := []struct {
		name           string
		fc             *FullConfig
		wantLine       string
		wantGate       string
		wantFalseAdmit bool
		wantTrueAdmit  bool
		wantFalseWarn  string
		wantTrueWarn   string
	}{
		{
			name: "connected subnet suppressed then overridden",
			fc: &FullConfig{
				ConnectedRoutes: []RIBRoute{{Destination: "192.0.2.0/24"}},
				DHCPRoutes: []DHCPRoute{{
					Destination: "192.0.2.42/32",
					Gateway:     "192.0.2.1",
					Interface:   "ge-0-0-3",
				}},
			},
			wantLine:       "ip route 192.0.2.42/32 192.0.2.1 ge-0-0-3 200\n",
			wantGate:       dhcp.ClasslessGateConnected,
			wantFalseAdmit: false,
			wantTrueAdmit:  true,
			wantFalseWarn:  "suppressing DHCP classless route inside a connected subnet (#10762)",
			wantTrueWarn:   "trust override allows a route inside a connected subnet (#10762)",
		},
		{
			name: "incomplete RIB inventory refused then overridden",
			fc: &FullConfig{
				RIBRouteInventoryFailed: true,
				DHCPRoutes: []DHCPRoute{{
					Destination: "203.0.113.0/24",
					Gateway:     "192.0.2.1",
					Interface:   "ge-0-0-3",
				}},
			},
			wantLine:       "ip route 203.0.113.0/24 192.0.2.1 ge-0-0-3 200\n",
			wantGate:       dhcp.ClasslessGateInventory,
			wantFalseAdmit: false,
			wantTrueAdmit:  true,
			wantFalseWarn:  "without a complete same-table RIB inventory (#11426)",
			wantTrueWarn:   "despite incomplete RIB inventory (#11426)",
		},
		{
			name: "unsafe broad /1 refused then overridden",
			fc: &FullConfig{
				DHCPRoutes: []DHCPRoute{{
					Destination: "0.0.0.0/1",
					Gateway:     "192.0.2.1",
					Interface:   "ge-0-0-3",
				}},
			},
			wantLine:       "ip route 0.0.0.0/1 192.0.2.1 ge-0-0-3 200\n",
			wantGate:       dhcp.ClasslessGateUnsafe,
			wantFalseAdmit: false,
			wantTrueAdmit:  true,
			wantFalseWarn:  "refusing unsafe DHCP classless route (broad/martian prefix, #9943)",
			wantTrueWarn:   "trust override allows an unsafe route (#9943)",
		},
		{
			name: "unsafe martian loopback refused then overridden",
			fc: &FullConfig{
				DHCPRoutes: []DHCPRoute{{
					Destination: "127.0.0.0/8",
					Gateway:     "192.0.2.1",
					Interface:   "ge-0-0-3",
				}},
			},
			wantLine:       "ip route 127.0.0.0/8 192.0.2.1 ge-0-0-3 200\n",
			wantGate:       dhcp.ClasslessGateUnsafe,
			wantFalseAdmit: false,
			wantTrueAdmit:  true,
			wantFalseWarn:  "reason=martian",
			wantTrueWarn:   "reason=martian",
		},
		{
			name: "operator static covers learned route",
			fc: &FullConfig{
				StaticRoutes: []*config.StaticRoute{static9943("10.0.0.0/8")},
				DHCPRoutes: []DHCPRoute{{
					Destination: "10.20.0.0/16",
					Gateway:     "192.0.2.1",
					Interface:   "ge-0-0-3",
				}},
			},
			wantLine:       "ip route 10.20.0.0/16 192.0.2.1 ge-0-0-3 200\n",
			wantGate:       dhcp.ClasslessGateOperator,
			wantFalseAdmit: false,
			wantTrueAdmit:  true,
			wantFalseWarn:  "static_destination=10.0.0.0/8",
			wantTrueWarn:   "static_destination=10.0.0.0/8",
		},
		{
			name: "dynamic RIB route covers learned route",
			fc: &FullConfig{
				RIBRoutes: []RIBRoute{{Destination: "10.0.0.0/8"}},
				DHCPRoutes: []DHCPRoute{{
					Destination: "10.5.0.0/16",
					Gateway:     "192.0.2.1",
					Interface:   "ge-0-0-3",
				}},
			},
			wantLine:       "ip route 10.5.0.0/16 192.0.2.1 ge-0-0-3 200\n",
			wantGate:       dhcp.ClasslessGateDynamic,
			wantFalseAdmit: false,
			wantTrueAdmit:  true,
			wantFalseWarn:  "rib_destination=10.0.0.0/8",
			wantTrueWarn:   "rib_destination=10.0.0.0/8",
		},
		{
			name: "clean route admitted without warnings",
			fc: &FullConfig{
				ConnectedRoutes: []RIBRoute{{Destination: "192.0.2.0/24"}},
				StaticRoutes:    []*config.StaticRoute{static9943("10.0.0.0/8")},
				RIBRoutes:       []RIBRoute{{Destination: "0.0.0.0/0"}},
				DHCPRoutes: []DHCPRoute{{
					Destination: "198.51.100.0/24",
					Gateway:     "192.0.2.1",
					Interface:   "ge-0-0-3",
				}},
			},
			wantLine:       "ip route 198.51.100.0/24 192.0.2.1 ge-0-0-3 200\n",
			wantGate:       "",
			wantFalseAdmit: true,
			wantTrueAdmit:  true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			facts := ClasslessAdmitFacts(tc.fc, tc.fc.DHCPRoutes[0])
			for _, trust := range []bool{false, true} {
				v := dhcp.EvaluateClasslessAdmit(facts, trust)
				wantAdmit := tc.wantFalseAdmit
				wantWarn := tc.wantFalseWarn
				envVal := ""
				if trust {
					wantAdmit = tc.wantTrueAdmit
					wantWarn = tc.wantTrueWarn
					envVal = "1"
				}
				if v.Admit != wantAdmit || v.Gate != tc.wantGate {
					t.Errorf("trust=%v EvaluateClasslessAdmit = {Admit:%v Gate:%q}, want {Admit:%v Gate:%q}",
						trust, v.Admit, v.Gate, wantAdmit, tc.wantGate)
				}

				t.Setenv(dhcp.ClasslessTrustOverrideEnv, envVal)
				var logs bytes.Buffer
				prev := slog.Default()
				slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
				var b strings.Builder
				renderDHCPDefaults(&b, tc.fc)
				slog.SetDefault(prev)

				rendered := strings.Contains(b.String(), tc.wantLine)
				if rendered != wantAdmit {
					t.Errorf("trust=%v rendered=%v, want %v; output=%q logs=%s",
						trust, rendered, wantAdmit, b.String(), logs.String())
				}
				if wantWarn != "" && !strings.Contains(logs.String(), wantWarn) {
					t.Errorf("trust=%v logs missing %q: %s", trust, wantWarn, logs.String())
				}
				if wantWarn == "" && logs.Len() != 0 {
					t.Errorf("trust=%v unexpected warning for clean route: %s", trust, logs.String())
				}
			}
		})
	}
}
