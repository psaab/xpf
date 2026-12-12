package networkd

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// #18615: the narrowed activation tail (#18597) retried only SETUP=="failed"
// links on unrelated commits, leaving a link stuck in SETUP=="configuring"
// (e.g. IPv6 DAD conflict or off-link static route on systemd 262) permanently
// unretried. Retrying every configuring link blindly would churn unplugged
// carrier-less links (`no-carrier` + `configuring`), networkd DHCP links
// waiting for a lease (`DHCP=yes|ipv4|ipv6`), and transient ~1-2s DAD setup.
//
// The discriminator reuses the single `networkctl list --no-legend --no-pager`
// table (zero extra forks, zero private systemd files, zero --json route
// dumps), requires carrier-present OPERATIONAL state, requires pure-observation
// dwell >= configuringStuckMinAge (30s), enforces configuringRetryCooldown
// (60s), and defensively excludes any link whose .network enables networkd
// DHCP.

func stubLinkStates18615(t *testing.T, fn func() (map[string]networkdLinkState, error)) {
	t.Helper()
	orig := networkdLinkStates
	networkdLinkStates = fn
	t.Cleanup(func() { networkdLinkStates = orig })
}

func TestParseNetworkdLinkStates18615(t *testing.T) {
	table := `  1 lo          loopback carrier          unmanaged
  2 fxp0        ether    routable         configured
  3 ge0         ether    no-carrier       configuring
  4 c3          ether    degraded         configuring
  5 c5          ether    routable         configuring
  6 fab0        ether    off              failed
  7 ae0         bond     degraded-carrier configuring
  8 em0         ether    enslaved         configuring
`
	got, err := parseNetworkdLinkStates([]byte(table))
	if err != nil {
		t.Fatalf("parseNetworkdLinkStates: %v", err)
	}
	want := map[string]networkdLinkState{
		"lo":   {Operational: "carrier", Setup: "unmanaged"},
		"fxp0": {Operational: "routable", Setup: "configured"},
		"ge0":  {Operational: "no-carrier", Setup: "configuring"},
		"c3":   {Operational: "degraded", Setup: "configuring"},
		"c5":   {Operational: "routable", Setup: "configuring"},
		"fab0": {Operational: "off", Setup: "failed"},
		"ae0":  {Operational: "degraded-carrier", Setup: "configuring"},
		"em0":  {Operational: "enslaved", Setup: "configuring"},
	}
	if len(got) != len(want) {
		t.Fatalf("parsed %d links, want %d: %v", len(got), len(want), got)
	}
	for k, w := range want {
		if got[k] != w {
			t.Errorf("link %s = %+v, want %+v", k, got[k], w)
		}
	}

	for _, bad := range []string{
		"",
		"IDX LINK TYPE OPERATIONAL SETUP\n",
		"  1 lo loopback carrier\n",
		"  x lo loopback carrier unmanaged\n",
		`{"Interfaces":[]}`,
		"  4 c3 ether \x1b[0;1;33mdegraded\x1b[0m configuring\n",
		"  4 c3 ether degraded \x1b[0;1;33mconfiguring\x1b[0m\n",
	} {
		if _, err := parseNetworkdLinkStates([]byte(bad)); err == nil {
			t.Errorf("parseNetworkdLinkStates(%q) = nil error, want error", bad)
		}
	}
}

func TestNetworkdLinkStatesQueryDisablesColour18615(t *testing.T) {
	t.Setenv("SYSTEMD_COLORS", "1")
	var got *exec.Cmd
	orig := runNetworkctlList
	runNetworkctlList = func(cmd *exec.Cmd) ([]byte, error) {
		got = cmd
		return []byte("  1 lo loopback carrier unmanaged\n  4 c3 ether degraded configuring\n"), nil
	}
	t.Cleanup(func() { runNetworkctlList = orig })

	states, err := prodNetworkdLinkStates()
	if err != nil {
		t.Fatalf("prodNetworkdLinkStates: %v", err)
	}
	if states["c3"] != (networkdLinkState{Operational: "degraded", Setup: "configuring"}) {
		t.Fatalf("c3 state = %+v, want degraded/configuring", states["c3"])
	}
	if got == nil {
		t.Fatal("prodNetworkdLinkStates did not execute through runNetworkctlList")
	}
	if want := []string{"networkctl", "list", "--no-legend", "--no-pager"}; !slices.Equal(got.Args, want) {
		t.Fatalf("argv = %v, want %v", got.Args, want)
	}
	last := ""
	for _, kv := range got.Env {
		if strings.HasPrefix(kv, "SYSTEMD_COLORS=") {
			last = kv
		}
	}
	if last != "SYSTEMD_COLORS=0" {
		t.Fatalf("effective SYSTEMD_COLORS = %q, want SYSTEMD_COLORS=0", last)
	}
}

func TestNetworkFileEnablesDHCP18615(t *testing.T) {
	dir := t.TempDir()
	write := func(name, content string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}

	m := New()
	xpfStatic := m.generateNetwork(InterfaceConfig{Name: "c3", Addresses: []string{"2001:db8:99::1/64"}})
	xpfDaemonDHCP := m.generateNetwork(InterfaceConfig{Name: "wan0", DHCPv4: true, DHCPv6: true})

	cases := []struct {
		name    string
		content string
		want    bool
	}{
		{"xpf static", xpfStatic, false},
		{"xpf daemon dhcp", xpfDaemonDHCP, false},
		{"dhcp yes", "[Match]\nName=c4\n\n[Network]\nDHCP=yes\n", true},
		{"dhcp ipv4", "[Match]\nName=c4\n\n[Network]\nDHCP=ipv4\n", true},
		{"dhcp ipv6", "[Match]\nName=c4\n\n[Network]\nDHCP=ipv6\n", true},
		{"dhcp upper YES", "[Network]\nDHCP=YES\n", true},
		{"dhcp true", "[Network]\nDHCP=true\n", true},
		{"dhcp 1", "[Network]\nDHCP=1\n", true},
		{"dhcp unknown fail-safe", "[Network]\nDHCP=future-mode\n", true},
		{"dhcp continuation", "[Network]\nDHCP=\\\n# comment\nyes\n", true},
		{"dhcp no", "[Network]\nDHCP=no\n", false},
		{"dhcp false", "[Network]\nDHCP=false\n", false},
		{"dhcp 0", "[Network]\nDHCP=0\n", false},
		{"dhcp reset empty", "[Network]\nDHCP=yes\nDHCP=\n", false},
		{"dhcp last wins no", "[Network]\nDHCP=yes\nDHCP=no\n", false},
		{"dhcp last wins yes", "[Network]\nDHCP=no\nDHCP=ipv4\n", true},
		{"dhcp commented", "[Network]\n# DHCP=yes\n; DHCP=ipv4\n", false},
		{"dhcp outside network section", "[Match]\nName=c4\nDHCP=yes\n\n[DHCPv4]\nUseDNS=yes\n", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := write(strings.ReplaceAll(tc.name, " ", "_")+".network", tc.content)
			if got := networkFileEnablesDHCP(p); got != tc.want {
				t.Errorf("networkFileEnablesDHCP = %v, want %v for:\n%s", got, tc.want, tc.content)
			}
		})
	}

	// Missing / unreadable file must fail safe (treat as DHCP enabled so we never churn).
	if !networkFileEnablesDHCP(filepath.Join(dir, "does-not-exist.network")) {
		t.Errorf("missing .network file returned false, want fail-safe true")
	}
}

func TestCarrierlessConfiguringNeverRetried18615(t *testing.T) {
	resetReloadDebtForTest(t)
	rpFilterFixture(t)
	rec := stubNetworkctl18597(t)

	now := time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)
	m := NewInDir(t.TempDir())
	m.now = func() time.Time { return now }

	ifaces := func(desc string) []InterfaceConfig {
		return []InterfaceConfig{
			{Name: "fxp0", MACAddress: "52:54:00:00:00:01", Addresses: []string{"192.0.2.10/24"}, Description: desc},
			{Name: "ge0", MACAddress: "52:54:00:00:00:02", Addresses: []string{"198.51.100.1/24"}},
			{Name: "ge1", MACAddress: "52:54:00:00:00:03", Addresses: []string{"198.51.100.2/24"}},
			{Name: "ge2", MACAddress: "52:54:00:00:00:04", Addresses: []string{"198.51.100.3/24"}},
			{Name: "ge3", MACAddress: "52:54:00:00:00:05", Addresses: []string{"198.51.100.4/24"}},
		}
	}
	if err := m.Apply(ifaces("init")); err != nil {
		t.Fatalf("init Apply: %v", err)
	}

	stubLinkStates18615(t, func() (map[string]networkdLinkState, error) {
		return map[string]networkdLinkState{
			"fxp0": {Operational: "routable", Setup: "configured"},
			"ge0":  {Operational: "no-carrier", Setup: "configuring"},
			"ge1":  {Operational: "off", Setup: "configuring"},
			"ge2":  {Operational: "dormant", Setup: "configuring"},
			"ge3":  {Operational: "missing", Setup: "configuring"},
		}, nil
	})

	for i, step := range []time.Duration{0, 35 * time.Second, 2 * time.Minute, 15 * time.Minute} {
		now = now.Add(step)
		rec.reconfigure = nil
		if err := m.Apply(ifaces("commit-" + string(rune('a'+i)))); err != nil {
			t.Fatalf("Apply %d: %v", i, err)
		}
		if want := []string{"fxp0"}; !slices.Equal(rec.reconfigure, want) {
			t.Fatalf("step %d (+%v): reconfigured %v, want %v (carrier-less configuring links must never be retried)",
				i, step, rec.reconfigure, want)
		}
	}
}

func TestCarrierPresentConfiguringDwellAndCooldown18615(t *testing.T) {
	for _, op := range []string{"degraded", "routable", "carrier", "enslaved", "degraded-carrier"} {
		t.Run(op, func(t *testing.T) {
			resetReloadDebtForTest(t)
			rpFilterFixture(t)
			rec := stubNetworkctl18597(t)

			base := time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)
			now := base
			m := NewInDir(t.TempDir())
			m.now = func() time.Time { return now }

			ifaces := func(desc string) []InterfaceConfig {
				return []InterfaceConfig{
					{Name: "fxp0", MACAddress: "52:54:00:00:00:01", Addresses: []string{"192.0.2.10/24"}, Description: desc},
					{Name: "c3", MACAddress: "52:54:00:00:00:02", Addresses: []string{"2001:db8:99::1/64"}},
				}
			}
			if err := m.Apply(ifaces("init")); err != nil {
				t.Fatalf("init Apply: %v", err)
			}

			stubLinkStates18615(t, func() (map[string]networkdLinkState, error) {
				return map[string]networkdLinkState{
					"fxp0": {Operational: "routable", Setup: "configured"},
					"c3":   {Operational: op, Setup: "configuring"},
				}, nil
			})

			// T0: first observation — must NOT retry immediately.
			rec.reconfigure = nil
			if err := m.Apply(ifaces("t0")); err != nil {
				t.Fatalf("t0 Apply: %v", err)
			}
			if want := []string{"fxp0"}; !slices.Equal(rec.reconfigure, want) {
				t.Fatalf("T0: reconfigured %v, want %v", rec.reconfigure, want)
			}

			// T0 + 29s: still under configuringStuckMinAge (30s).
			now = base.Add(29 * time.Second)
			rec.reconfigure = nil
			if err := m.Apply(ifaces("t29")); err != nil {
				t.Fatalf("t29 Apply: %v", err)
			}
			if want := []string{"fxp0"}; !slices.Equal(rec.reconfigure, want) {
				t.Fatalf("T0+29s: reconfigured %v, want %v", rec.reconfigure, want)
			}

			// T0 + 30s: reaches configuringStuckMinAge -> MUST retry c3.
			now = base.Add(30 * time.Second)
			rec.reconfigure = nil
			if err := m.Apply(ifaces("t30")); err != nil {
				t.Fatalf("t30 Apply: %v", err)
			}
			if want := []string{"fxp0", "c3"}; !slices.Equal(rec.reconfigure, want) {
				t.Fatalf("T0+30s: reconfigured %v, want %v", rec.reconfigure, want)
			}

			// T0 + 35s: fresh observation after retry (age=0, cooldown=5s).
			now = base.Add(35 * time.Second)
			rec.reconfigure = nil
			if err := m.Apply(ifaces("t35")); err != nil {
				t.Fatalf("t35 Apply: %v", err)
			}
			if want := []string{"fxp0"}; !slices.Equal(rec.reconfigure, want) {
				t.Fatalf("T0+35s: reconfigured %v, want %v", rec.reconfigure, want)
			}

			// T0 + 70s: dwell is 35s (>=30s), but only 40s since last retry (<60s cooldown).
			now = base.Add(70 * time.Second)
			rec.reconfigure = nil
			if err := m.Apply(ifaces("t70")); err != nil {
				t.Fatalf("t70 Apply: %v", err)
			}
			if want := []string{"fxp0"}; !slices.Equal(rec.reconfigure, want) {
				t.Fatalf("T0+70s (cooldown): reconfigured %v, want %v", rec.reconfigure, want)
			}

			// T0 + 89s: 59s since last retry (<60s cooldown).
			now = base.Add(89 * time.Second)
			rec.reconfigure = nil
			if err := m.Apply(ifaces("t89")); err != nil {
				t.Fatalf("t89 Apply: %v", err)
			}
			if want := []string{"fxp0"}; !slices.Equal(rec.reconfigure, want) {
				t.Fatalf("T0+89s (cooldown): reconfigured %v, want %v", rec.reconfigure, want)
			}

			// T0 + 90s: 60s since last retry (>=60s) and dwell 55s (>=30s) -> retry again.
			now = base.Add(90 * time.Second)
			rec.reconfigure = nil
			if err := m.Apply(ifaces("t90")); err != nil {
				t.Fatalf("t90 Apply: %v", err)
			}
			if want := []string{"fxp0", "c3"}; !slices.Equal(rec.reconfigure, want) {
				t.Fatalf("T0+90s (post-cooldown): reconfigured %v, want %v", rec.reconfigure, want)
			}
		})
	}
}

func TestLeavingConfiguringResetsDwellWindow18615(t *testing.T) {
	for _, middle := range []struct {
		name  string
		state networkdLinkState
	}{
		{"settled configured", networkdLinkState{Operational: "routable", Setup: "configured"}},
		{"lost carrier", networkdLinkState{Operational: "no-carrier", Setup: "configuring"}},
	} {
		t.Run(middle.name, func(t *testing.T) {
			resetReloadDebtForTest(t)
			rpFilterFixture(t)
			rec := stubNetworkctl18597(t)

			base := time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)
			now := base
			m := NewInDir(t.TempDir())
			m.now = func() time.Time { return now }

			ifaces := func(desc string) []InterfaceConfig {
				return []InterfaceConfig{
					{Name: "fxp0", MACAddress: "52:54:00:00:00:01", Addresses: []string{"192.0.2.10/24"}, Description: desc},
					{Name: "c3", MACAddress: "52:54:00:00:00:02", Addresses: []string{"2001:db8:99::1/64"}},
				}
			}
			if err := m.Apply(ifaces("init")); err != nil {
				t.Fatalf("init Apply: %v", err)
			}

			c3State := networkdLinkState{Operational: "degraded", Setup: "configuring"}
			stubLinkStates18615(t, func() (map[string]networkdLinkState, error) {
				return map[string]networkdLinkState{
					"fxp0": {Operational: "routable", Setup: "configured"},
					"c3":   c3State,
				}, nil
			})

			// T0: first observation in configuring.
			rec.reconfigure = nil
			if err := m.Apply(ifaces("t0")); err != nil {
				t.Fatalf("t0: %v", err)
			}
			if want := []string{"fxp0"}; !slices.Equal(rec.reconfigure, want) {
				t.Fatalf("T0: reconfigured %v, want %v", rec.reconfigure, want)
			}

			// T0 + 25s: leaves carrier-present configuring -> clears configuringSince.
			now = base.Add(25 * time.Second)
			c3State = middle.state
			rec.reconfigure = nil
			if err := m.Apply(ifaces("t25")); err != nil {
				t.Fatalf("t25: %v", err)
			}
			if want := []string{"fxp0"}; !slices.Equal(rec.reconfigure, want) {
				t.Fatalf("T0+25s: reconfigured %v, want %v", rec.reconfigure, want)
			}

			// T0 + 35s: re-enters configuring — must NOT use stale T0.
			now = base.Add(35 * time.Second)
			c3State = networkdLinkState{Operational: "degraded", Setup: "configuring"}
			rec.reconfigure = nil
			if err := m.Apply(ifaces("t35")); err != nil {
				t.Fatalf("t35: %v", err)
			}
			if want := []string{"fxp0"}; !slices.Equal(rec.reconfigure, want) {
				t.Fatalf("T0+35s (fresh configuring): reconfigured %v, want %v", rec.reconfigure, want)
			}

			// T0 + 64s (29s into fresh dwell): still not retried.
			now = base.Add(64 * time.Second)
			rec.reconfigure = nil
			if err := m.Apply(ifaces("t64")); err != nil {
				t.Fatalf("t64: %v", err)
			}
			if want := []string{"fxp0"}; !slices.Equal(rec.reconfigure, want) {
				t.Fatalf("T0+64s: reconfigured %v, want %v", rec.reconfigure, want)
			}

			// T0 + 65s (30s into fresh dwell): retried.
			now = base.Add(65 * time.Second)
			rec.reconfigure = nil
			if err := m.Apply(ifaces("t65")); err != nil {
				t.Fatalf("t65: %v", err)
			}
			if want := []string{"fxp0", "c3"}; !slices.Equal(rec.reconfigure, want) {
				t.Fatalf("T0+65s: reconfigured %v, want %v", rec.reconfigure, want)
			}
		})
	}
}

func TestNetworkdDHCPSuppressesConfiguringRetry18615(t *testing.T) {
	for _, dhcpVal := range []string{"yes", "ipv4", "ipv6"} {
		t.Run("DHCP="+dhcpVal, func(t *testing.T) {
			dir := t.TempDir()
			m := NewInDir(dir)
			netPath := filepath.Join(dir, filePrefix+"c4.network")
			content := "[Match]\nName=c4\n\n[Network]\nDHCP=" + dhcpVal + "\n"
			if err := os.WriteFile(netPath, []byte(content), 0o644); err != nil {
				t.Fatal(err)
			}

			eligible := map[string]bool{"c4": true}
			states := map[string]networkdLinkState{
				"c4": {Operational: "degraded", Setup: "configuring"},
			}
			base := time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)
			for _, off := range []time.Duration{0, 35 * time.Second, 2 * time.Minute, 15 * time.Minute} {
				stuck := m.selectStuckConfiguring(eligible, states, map[string]bool{}, map[string]bool{}, base.Add(off))
				if stuck["c4"] {
					t.Fatalf("DHCP=%s at +%v: c4 was marked stuck-configuring, must be suppressed", dhcpVal, off)
				}
			}
		})
	}

	// Verify xpf's daemon-DHCP row (DHCPv4=true + static IPv6) emits NO DHCP=
	// in its .network file, so a DAD-stuck static IPv6 address IS retried.
	t.Run("xpf-daemon-dhcp-with-static-v6-retried", func(t *testing.T) {
		resetReloadDebtForTest(t)
		rpFilterFixture(t)
		rec := stubNetworkctl18597(t)

		base := time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)
		now := base
		m := NewInDir(t.TempDir())
		m.now = func() time.Time { return now }

		ifaces := func(desc string) []InterfaceConfig {
			return []InterfaceConfig{
				{Name: "fxp0", MACAddress: "52:54:00:00:00:01", Addresses: []string{"192.0.2.10/24"}, Description: desc},
				{Name: "wan0", MACAddress: "52:54:00:00:00:02", DHCPv4: true, Addresses: []string{"2001:db8:99::1/64"}},
			}
		}
		if err := m.Apply(ifaces("init")); err != nil {
			t.Fatalf("init Apply: %v", err)
		}
		stubLinkStates18615(t, func() (map[string]networkdLinkState, error) {
			return map[string]networkdLinkState{
				"fxp0": {Operational: "routable", Setup: "configured"},
				"wan0": {Operational: "degraded", Setup: "configuring"},
			}, nil
		})

		rec.reconfigure = nil
		if err := m.Apply(ifaces("t0")); err != nil {
			t.Fatalf("t0: %v", err)
		}
		now = base.Add(35 * time.Second)
		rec.reconfigure = nil
		if err := m.Apply(ifaces("t35")); err != nil {
			t.Fatalf("t35: %v", err)
		}
		if want := []string{"fxp0", "wan0"}; !slices.Equal(rec.reconfigure, want) {
			t.Fatalf("daemon-DHCP link with stuck IPv6: reconfigured %v, want %v", rec.reconfigure, want)
		}
	})
}

func TestUnmanagedDisabledAndBondMemberConfiguringNeverRetried18615(t *testing.T) {
	resetReloadDebtForTest(t)
	rpFilterFixture(t)
	rec := stubNetworkctl18597(t)

	base := time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)
	now := base
	m := NewInDir(t.TempDir())
	m.now = func() time.Time { return now }

	ifaces := func(desc string, includeTracked bool) []InterfaceConfig {
		out := []InterfaceConfig{
			{Name: "fxp0", MACAddress: "52:54:00:00:00:01", Addresses: []string{"192.0.2.10/24"}, Description: desc},
			{Name: "unm0", Unmanaged: true},
			{Name: "dis0", Disable: true},
			{Name: "mem0", BondMaster: "ae0"},
		}
		if includeTracked {
			out = append(out, InterfaceConfig{Name: "c3", Addresses: []string{"2001:db8:99::1/64"}})
		}
		return out
	}
	if err := m.Apply(ifaces("init", true)); err != nil {
		t.Fatalf("init Apply: %v", err)
	}

	stubLinkStates18615(t, func() (map[string]networkdLinkState, error) {
		return map[string]networkdLinkState{
			"fxp0": {Operational: "routable", Setup: "configured"},
			"unm0": {Operational: "routable", Setup: "configuring"},
			"dis0": {Operational: "routable", Setup: "configuring"},
			"mem0": {Operational: "enslaved", Setup: "configuring"},
			"c3":   {Operational: "degraded", Setup: "configuring"},
			"lo":   {Operational: "carrier", Setup: "configuring"},
		}, nil
	})

	// T0: observe c3 in configuring; unm0/dis0/mem0/lo must never be tracked.
	rec.reconfigure = nil
	if err := m.Apply(ifaces("t0", true)); err != nil {
		t.Fatalf("t0: %v", err)
	}
	if want := []string{"fxp0"}; !slices.Equal(rec.reconfigure, want) {
		t.Fatalf("T0: reconfigured %v, want %v", rec.reconfigure, want)
	}

	// T0 + 15m with c3 removed from managed set: c3 must be pruned and never retried,
	// and unm0/dis0/mem0/lo must never be retried either.
	now = base.Add(15 * time.Minute)
	rec.reconfigure = nil
	if err := m.Apply(ifaces("t15m", false)); err != nil {
		t.Fatalf("t15m: %v", err)
	}
	if want := []string{"fxp0"}; !slices.Equal(rec.reconfigure, want) {
		t.Fatalf("T0+15m: reconfigured %v, want %v", rec.reconfigure, want)
	}
	m.mu.Lock()
	sinceLen := len(m.configuringSince)
	retryLen := len(m.configuringLastRetry)
	m.mu.Unlock()
	if sinceLen != 0 || retryLen != 0 {
		t.Fatalf("tracking maps not pruned after link removal: since=%d lastRetry=%d, want 0/0", sinceLen, retryLen)
	}
}

func TestConfiguringRetryDebtContract18615(t *testing.T) {
	resetReloadDebtForTest(t)
	rpFilterFixture(t)
	rec := stubNetworkctl18597(t)

	base := time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)
	now := base
	m := NewInDir(t.TempDir())
	m.now = func() time.Time { return now }

	ifaces := func(desc string) []InterfaceConfig {
		return []InterfaceConfig{
			{Name: "fxp0", MACAddress: "52:54:00:00:00:01", Addresses: []string{"192.0.2.10/24"}, Description: desc},
			{Name: "c3", MACAddress: "52:54:00:00:00:02", Addresses: []string{"2001:db8:99::1/64"}},
		}
	}
	if err := m.Apply(ifaces("init")); err != nil {
		t.Fatalf("init Apply: %v", err)
	}
	stubLinkStates18615(t, func() (map[string]networkdLinkState, error) {
		return map[string]networkdLinkState{
			"fxp0": {Operational: "routable", Setup: "configured"},
			"c3":   {Operational: "degraded", Setup: "configuring"},
		}, nil
	})

	// Part 1: successful stuck-configuring retry leaves ZERO #4954 debt.
	if err := m.Apply(ifaces("obs-1")); err != nil {
		t.Fatalf("obs-1: %v", err)
	}
	now = base.Add(35 * time.Second)
	rec.reconfigure = nil
	if err := m.Apply(ifaces("retry-ok")); err != nil {
		t.Fatalf("retry-ok: %v", err)
	}
	if want := []string{"fxp0", "c3"}; !slices.Equal(rec.reconfigure, want) {
		t.Fatalf("retry-ok: reconfigured %v, want %v", rec.reconfigure, want)
	}
	// Identical unchanged Apply must be a complete no-op (no false #4954 debt).
	rec.reloads, rec.reconfigure = 0, nil
	if err := m.Apply(ifaces("retry-ok")); err != nil {
		t.Fatalf("unchanged Apply after ok retry: %v", err)
	}
	if rec.reloads != 0 || len(rec.reconfigure) != 0 {
		t.Fatalf("unchanged Apply after ok retry ran reloads=%d reconfigure=%v, want none", rec.reloads, rec.reconfigure)
	}

	// Part 2: failed stuck-configuring retry DOES record #4954 debt.
	now = base.Add(100 * time.Second)
	if err := m.Apply(ifaces("obs-2")); err != nil {
		t.Fatalf("obs-2: %v", err)
	}
	now = base.Add(135 * time.Second)
	rec.failReconf["c3"] = true
	rec.reconfigure = nil
	if err := m.Apply(ifaces("retry-fail")); err != nil {
		t.Fatalf("retry-fail: %v", err)
	}
	if want := []string{"fxp0", "c3"}; !slices.Equal(rec.reconfigure, want) {
		t.Fatalf("retry-fail: reconfigured %v, want %v", rec.reconfigure, want)
	}

	// Immediate identical unchanged Apply (1s later, well inside 60s cooldown)
	// must retry c3 via #4954 reconfigurePending debt.
	now = base.Add(136 * time.Second)
	rec.failReconf["c3"] = false
	rec.reloads, rec.reconfigure = 0, nil
	if err := m.Apply(ifaces("retry-fail")); err != nil {
		t.Fatalf("debt retry Apply: %v", err)
	}
	if rec.reloads != 0 {
		t.Fatalf("debt retry ran %d reloads, want 0", rec.reloads)
	}
	if want := []string{"c3"}; !slices.Equal(rec.reconfigure, want) {
		t.Fatalf("debt retry reconfigured %v, want %v", rec.reconfigure, want)
	}
}

func TestFailedLinkImmediateAndQueryErrorFallback18615(t *testing.T) {
	resetReloadDebtForTest(t)
	rpFilterFixture(t)
	rec := stubNetworkctl18597(t)

	base := time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)
	now := base
	m := NewInDir(t.TempDir())
	m.now = func() time.Time { return now }

	ifaces := func(desc string) []InterfaceConfig {
		return []InterfaceConfig{
			{Name: "fxp0", MACAddress: "52:54:00:00:00:01", Addresses: []string{"192.0.2.10/24"}, Description: desc},
			{Name: "em0", MACAddress: "52:54:00:00:00:02", Addresses: []string{"10.99.12.1/30"}, VRFName: "vrf-mgmt"},
			{Name: "fab0", MACAddress: "52:54:00:00:00:03", Addresses: []string{"10.99.1.1/30"}, VRFName: "vrf-mgmt"},
		}
	}
	if err := m.Apply(ifaces("init")); err != nil {
		t.Fatalf("init Apply: %v", err)
	}

	// SETUP=="failed" retries immediately even with Operational=="off".
	stubLinkStates18615(t, func() (map[string]networkdLinkState, error) {
		return map[string]networkdLinkState{
			"fxp0": {Operational: "routable", Setup: "configured"},
			"em0":  {Operational: "routable", Setup: "configured"},
			"fab0": {Operational: "off", Setup: "failed"},
		}, nil
	})
	rec.reconfigure = nil
	if err := m.Apply(ifaces("failed-retry")); err != nil {
		t.Fatalf("failed-retry: %v", err)
	}
	if want := []string{"fxp0", "fab0"}; !slices.Equal(rec.reconfigure, want) {
		t.Fatalf("failed link: reconfigured %v, want %v", rec.reconfigure, want)
	}

	// Query error falls back to full pass (#18597 contract preserved).
	stubLinkStates18615(t, func() (map[string]networkdLinkState, error) {
		return nil, errors.New("varlink timeout")
	})
	rec.reconfigure = nil
	if err := m.Apply(ifaces("query-err")); err != nil {
		t.Fatalf("query-err: %v", err)
	}
	if want := []string{"fxp0", "em0", "fab0"}; !slices.Equal(rec.reconfigure, want) {
		t.Fatalf("query error: reconfigured %v, want full pass %v", rec.reconfigure, want)
	}
}

func TestFullPassResetsConfiguringSince18615(t *testing.T) {
	resetReloadDebtForTest(t)
	rpFilterFixture(t)
	rec := stubNetworkctl18597(t)

	base := time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)
	now := base
	m := NewInDir(t.TempDir())
	m.now = func() time.Time { return now }

	ifaces := func(desc string) []InterfaceConfig {
		return []InterfaceConfig{
			{Name: "fxp0", MACAddress: "52:54:00:00:00:01", Addresses: []string{"192.0.2.10/24"}, Description: desc},
			{Name: "c3", MACAddress: "52:54:00:00:00:02", Addresses: []string{"2001:db8:99::1/64"}},
		}
	}
	if err := m.Apply(ifaces("init")); err != nil {
		t.Fatalf("init Apply: %v", err)
	}
	stubLinkStates18615(t, func() (map[string]networkdLinkState, error) {
		return map[string]networkdLinkState{
			"fxp0": {Operational: "routable", Setup: "configured"},
			"c3":   {Operational: "degraded", Setup: "configuring"},
		}, nil
	})

	// T0: observe c3 in configuring.
	if err := m.Apply(ifaces("t0")); err != nil {
		t.Fatalf("t0: %v", err)
	}

	// T0 + 25s: external reload forces full pass -> reconfigures c3 and resets configuringSince.
	now = base.Add(25 * time.Second)
	epoch := BeginReload()
	NoteReloadResult(epoch, nil)
	rec.reconfigure = nil
	if err := m.Apply(ifaces("t0")); err != nil {
		t.Fatalf("full pass: %v", err)
	}
	if want := []string{"fxp0", "c3"}; !slices.Equal(rec.reconfigure, want) {
		t.Fatalf("full pass: reconfigured %v, want %v", rec.reconfigure, want)
	}

	// T0 + 31s (only 6s after full pass): must NOT retry c3 yet.
	now = base.Add(31 * time.Second)
	rec.reconfigure = nil
	if err := m.Apply(ifaces("t31")); err != nil {
		t.Fatalf("t31: %v", err)
	}
	if want := []string{"fxp0"}; !slices.Equal(rec.reconfigure, want) {
		t.Fatalf("T0+31s (6s after full pass): reconfigured %v, want %v", rec.reconfigure, want)
	}
}

func TestConcurrentApplyStuckConfiguringRace18615(t *testing.T) {
	resetReloadDebtForTest(t)
	rpFilterFixture(t)

	origRun := runNetworkctl
	runNetworkctl = func(args ...string) error { return nil }
	t.Cleanup(func() { runNetworkctl = origRun })

	stubLinkStates18615(t, func() (map[string]networkdLinkState, error) {
		return map[string]networkdLinkState{
			"fxp0": {Operational: "routable", Setup: "configured"},
			"c3":   {Operational: "degraded", Setup: "configuring"},
		}, nil
	})

	var clockMu sync.Mutex
	now := time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)
	m := NewInDir(t.TempDir())
	m.now = func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		now = now.Add(10 * time.Second)
		return now
	}

	var wg sync.WaitGroup
	for g := 0; g < 6; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 10; i++ {
				ifaces := []InterfaceConfig{
					{Name: "fxp0", MACAddress: "52:54:00:00:00:01", Addresses: []string{"192.0.2.10/24"}, Description: "g-" + string(rune('0'+id)) + "-" + string(rune('0'+i))},
					{Name: "c3", Addresses: []string{"2001:db8:99::1/64"}},
				}
				if err := m.Apply(ifaces); err != nil {
					t.Errorf("goroutine %d iter %d: Apply: %v", id, i, err)
				}
			}
		}(g)
	}
	wg.Wait()
}

// TestStuckConfiguringRecoveryNetns18615 exercises the real Manager.Apply,
// real `networkctl list --no-legend --no-pager`, real `networkctl reload`, and
// real `networkctl reconfigure` against real systemd-networkd inside an
// isolated PID+mount+net namespace (#17857 scaffolding).
//
// Proves end-to-end on real systemd:
//  1. An IPv6 DAD conflict on c3 puts it into `degraded` + `configuring`, and
//     removing the conflicting peer address leaves c3 stuck in `configuring`.
//  2. Unrelated commits on fxp0 do NOT retry c3 before configuringStuckMinAge
//     (30s) and NEVER retry carrier-less ge0 (`no-carrier` + `configuring`).
//  3. Once >= 30s has elapsed, an unrelated fxp0 commit retries c3 via
//     `networkctl reconfigure -- c3` and c3 genuinely recovers to
//     `routable` + `configured` with 2001:db8:99::1/64 installed.
func TestStuckConfiguringRecoveryNetns18615(t *testing.T) {
	require := os.Getenv("XPF_REQUIRE_NETNS") != ""
	if os.Geteuid() != 0 {
		if require {
			t.Fatal("requires root for unshare netns probe (XPF_REQUIRE_NETNS is set)")
		}
		t.Skip("requires root for unshare netns probe")
	}
	for _, bin := range []string{"unshare", "ip", "networkctl"} {
		if _, err := exec.LookPath(bin); err != nil {
			if require {
				t.Fatalf("missing %s (XPF_REQUIRE_NETNS is set)", bin)
			}
			t.Skipf("missing %s", bin)
		}
	}
	for _, p := range []string{
		"/lib/systemd/systemd-networkd",
		"/lib/systemd/systemd-udevd",
	} {
		if _, err := os.Stat(p); err != nil {
			if require {
				t.Fatalf("missing %s (XPF_REQUIRE_NETNS is set)", p)
			}
			t.Skipf("missing %s", p)
		}
	}

	testBin, err := filepath.Abs(os.Args[0])
	if err != nil {
		t.Fatalf("abs test binary: %v", err)
	}

	dir := t.TempDir()
	script := stuckConfiguringProbeScript18615()
	scriptPath := filepath.Join(dir, "probe.sh")
	if err := os.WriteFile(scriptPath, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}

	inner := "mkdir -p /probe-nets; mount --bind " + dir + " /probe-nets; exec /probe-nets/probe.sh"
	cmd := netnsProbeCommand17857(inner)
	cmd.Env = append(os.Environ(), "XPF_NETNS_18615_TESTBIN="+testBin)
	out, err := cmd.CombinedOutput()
	t.Logf("stuck-configuring netns probe output:\n%s", string(out))
	if err != nil {
		t.Fatalf("stuck-configuring netns probe failed: %v", err)
	}
	if !strings.Contains(string(out), "PASS stuck-configuring netns recovery 18615") {
		t.Fatalf("netns probe missing pass sentinel")
	}
}

// TestStuckConfiguringHelperNetns18615 runs inside the isolated netns spawned
// by TestStuckConfiguringRecoveryNetns18615. Skipped outside that subprocess.
func TestStuckConfiguringHelperNetns18615(t *testing.T) {
	if os.Getenv("XPF_NETNS_18615_HELPER") != "1" {
		t.Skip("internal helper invoked by TestStuckConfiguringRecoveryNetns18615")
	}

	resetReloadDebtForTest(t)

	// Restore real production seams inside the isolated netns while recording
	// every `networkctl reconfigure` invocation.
	origLinkExists := linkExists
	linkExists = prodLinkExists
	t.Cleanup(func() { linkExists = origLinkExists })

	origLinkStates := networkdLinkStates
	networkdLinkStates = prodNetworkdLinkStates
	t.Cleanup(func() { networkdLinkStates = origLinkStates })

	origRun := runNetworkctl
	var reconfigured []string
	runNetworkctl = func(args ...string) error {
		if len(args) == 3 && args[0] == "reconfigure" && args[1] == "--" {
			reconfigured = append(reconfigured, args[2])
		}
		return origRun(args...)
	}
	t.Cleanup(func() { runNetworkctl = origRun })

	base := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	now := base
	m := NewInDir("/etc/systemd/network")
	m.now = func() time.Time { return now }

	fxp0MACBytes, err := os.ReadFile("/sys/class/net/fxp0/address")
	if err != nil {
		t.Fatalf("read fxp0 MAC: %v", err)
	}
	fxp0MAC := strings.TrimSpace(string(fxp0MACBytes))

	ifaces := func(fxp0Desc string) []InterfaceConfig {
		return []InterfaceConfig{
			{Name: "fxp0", MACAddress: fxp0MAC, Addresses: []string{"192.0.2.10/24"}, Description: fxp0Desc},
			{Name: "ge0", Addresses: []string{"198.51.100.1/24"}},
			{Name: "c3", Addresses: []string{"2001:db8:99::1/64"}},
		}
	}

	// 1. Initial Apply creates 10-xpf-{fxp0,ge0,c3}.network, reloads, and reconfigures.
	if err := m.Apply(ifaces("init")); err != nil {
		t.Fatalf("init Apply: %v", err)
	}

	// Wait for fxp0 to reach routable/configured, ge0 no-carrier/configuring,
	// and c3 to fail IPv6 DAD and settle into degraded/configuring.
	waitStates := func(desc string, cond func(map[string]networkdLinkState) bool) map[string]networkdLinkState {
		t.Helper()
		deadline := time.Now().Add(15 * time.Second)
		var last map[string]networkdLinkState
		var lastErr error
		for time.Now().Before(deadline) {
			last, lastErr = prodNetworkdLinkStates()
			if lastErr == nil && cond(last) {
				return last
			}
			time.Sleep(250 * time.Millisecond)
		}
		t.Fatalf("timed out waiting for %s: lastStates=%+v lastErr=%v", desc, last, lastErr)
		return nil
	}

	states := waitStates("initial fxp0 configured + ge0 no-carrier + c3 DAD conflict + c4 DHCP configuring", func(s map[string]networkdLinkState) bool {
		if s["fxp0"].Setup != "configured" || s["ge0"].Operational != "no-carrier" || s["ge0"].Setup != "configuring" {
			return false
		}
		if s["c3"].Operational != "degraded" || s["c3"].Setup != "configuring" {
			return false
		}
		if s["c4"].Operational != "degraded" || s["c4"].Setup != "configuring" {
			return false
		}
		out, _ := exec.Command("ip", "-6", "addr", "show", "dev", "c3").CombinedOutput()
		return strings.Contains(string(out), "dadfailed")
	})
	t.Logf("initial netns states: fxp0=%+v ge0=%+v c3=%+v c4=%+v", states["fxp0"], states["ge0"], states["c3"], states["c4"])

	countLog := func(substr string) int {
		t.Helper()
		b, err := os.ReadFile("/probe-nets/networkd.log")
		if err != nil {
			t.Fatalf("read networkd.log: %v", err)
		}
		return strings.Count(string(b), substr)
	}
	c3ReconfBefore := countLog("c3: Reconfiguring with /etc/systemd/network/10-xpf-c3.network.")
	ge0ReconfBefore := countLog("ge0: Reconfiguring with /etc/systemd/network/10-xpf-ge0.network.")

	// Verify real systemd 262 networkd-DHCP link c4 (degraded/configuring) is
	// suppressed by networkFileEnablesDHCP + selectStuckConfiguring even after 15m.
	dhcpDir := t.TempDir()
	c4Raw, err := os.ReadFile("/etc/systemd/network/50-c4-dhcp.network")
	if err != nil {
		t.Fatalf("read 50-c4-dhcp.network: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dhcpDir, filePrefix+"c4.network"), c4Raw, 0o644); err != nil {
		t.Fatal(err)
	}
	dhcpMgr := NewInDir(dhcpDir)
	for _, off := range []time.Duration{0, 35 * time.Second, 15 * time.Minute} {
		stuck := dhcpMgr.selectStuckConfiguring(
			map[string]bool{"c4": true}, states, map[string]bool{}, map[string]bool{}, base.Add(off))
		if stuck["c4"] {
			t.Fatalf("real systemd DHCP=yes link c4 was marked stuck-configuring at +%v", off)
		}
	}

	// 2. T0: first unrelated commit observes c3 in degraded/configuring; must not retry yet.
	reconfigured = nil
	if err := m.Apply(ifaces("obs-1")); err != nil {
		t.Fatalf("obs-1 Apply: %v", err)
	}
	if want := []string{"fxp0"}; !slices.Equal(reconfigured, want) {
		t.Fatalf("T0 unrelated commit reconfigured %v, want %v", reconfigured, want)
	}

	// 3. T0 + 15s (< 30s): still inside dwell window; must not retry c3 or ge0.
	now = base.Add(15 * time.Second)
	reconfigured = nil
	if err := m.Apply(ifaces("obs-2")); err != nil {
		t.Fatalf("obs-2 Apply: %v", err)
	}
	if want := []string{"fxp0"}; !slices.Equal(reconfigured, want) {
		t.Fatalf("T0+15s unrelated commit reconfigured %v, want %v", reconfigured, want)
	}

	// 4. T0 + 35s (>= 30s): unrelated commit MUST retry c3 (and NOT ge0!).
	now = base.Add(35 * time.Second)
	reconfigured = nil
	if err := m.Apply(ifaces("retry-stuck-1")); err != nil {
		t.Fatalf("retry-stuck-1 Apply: %v", err)
	}
	if want := []string{"fxp0", "c3"}; !slices.Equal(reconfigured, want) {
		t.Fatalf("T0+35s unrelated commit reconfigured %v, want %v", reconfigured, want)
	}

	// 5. While c3's DAD conflict persists, T0+40s starts a fresh observation and
	// T0+75s (dwell 35s >= 30s, but only 40s since last retry < 60s cooldown)
	// must NOT churn c3.
	now = base.Add(40 * time.Second)
	reconfigured = nil
	if err := m.Apply(ifaces("obs-post-retry")); err != nil {
		t.Fatalf("obs-post-retry Apply: %v", err)
	}
	if want := []string{"fxp0"}; !slices.Equal(reconfigured, want) {
		t.Fatalf("T0+40s unrelated commit reconfigured %v, want %v", reconfigured, want)
	}
	now = base.Add(75 * time.Second)
	reconfigured = nil
	if err := m.Apply(ifaces("cooldown-suppress")); err != nil {
		t.Fatalf("cooldown-suppress Apply: %v", err)
	}
	if want := []string{"fxp0"}; !slices.Equal(reconfigured, want) {
		t.Fatalf("T0+75s (in cooldown) reconfigured %v, want %v", reconfigured, want)
	}

	// 6. T0 + 95s (>= 60s cooldown elapsed and dwell >= 30s): retries c3 again,
	// still never touching carrier-less ge0.
	now = base.Add(95 * time.Second)
	reconfigured = nil
	if err := m.Apply(ifaces("retry-stuck-2")); err != nil {
		t.Fatalf("retry-stuck-2 Apply: %v", err)
	}
	if want := []string{"fxp0", "c3"}; !slices.Equal(reconfigured, want) {
		t.Fatalf("T0+95s (post-cooldown) reconfigured %v, want %v", reconfigured, want)
	}

	// Confirm real systemd-networkd logged exactly 2 additional c3 reconfigures
	// (the two stuck-configuring retries) and 0 additional ge0 reconfigures.
	time.Sleep(500 * time.Millisecond)
	c3ReconfDelta := countLog("c3: Reconfiguring with /etc/systemd/network/10-xpf-c3.network.") - c3ReconfBefore
	ge0ReconfDelta := countLog("ge0: Reconfiguring with /etc/systemd/network/10-xpf-ge0.network.") - ge0ReconfBefore
	t.Logf("networkd.log reconfigure deltas across unrelated commits: c3=+%d ge0=+%d", c3ReconfDelta, ge0ReconfDelta)
	if c3ReconfDelta != 2 {
		t.Fatalf("expected 2 c3 reconfigures in networkd.log across unrelated commits, got %d", c3ReconfDelta)
	}
	if ge0ReconfDelta != 0 {
		t.Fatalf("expected 0 ge0 reconfigures in networkd.log across unrelated commits, got %d", ge0ReconfDelta)
	}

	// 7. Clear the duplicate peer address and bounce c3 so Linux clears
	// IFA_F_DADFAILED and c3 reaches routable/configured; subsequent unrelated
	// commit at T0 + 200s must reconfigure ONLY fxp0.
	if out, err := exec.Command("ip", "-6", "addr", "del", "2001:db8:99::1/64", "dev", "c3-p").CombinedOutput(); err != nil {
		t.Fatalf("remove duplicate addr on c3-p: %v: %s", err, string(out))
	}
	if out, err := exec.Command("ip", "link", "set", "c3", "down").CombinedOutput(); err != nil {
		t.Fatalf("c3 down: %v: %s", err, string(out))
	}
	if out, err := exec.Command("ip", "link", "set", "c3", "up").CombinedOutput(); err != nil {
		t.Fatalf("c3 up: %v: %s", err, string(out))
	}
	recovered := waitStates("c3 recovery to routable/configured", func(s map[string]networkdLinkState) bool {
		return s["c3"].Operational == "routable" && s["c3"].Setup == "configured"
	})
	t.Logf("recovered netns states: fxp0=%+v ge0=%+v c3=%+v", recovered["fxp0"], recovered["ge0"], recovered["c3"])
	if recovered["ge0"].Operational != "no-carrier" || recovered["ge0"].Setup != "configuring" {
		t.Fatalf("unexpected ge0 state: %+v", recovered["ge0"])
	}
	addrOut, err := exec.Command("ip", "-6", "addr", "show", "dev", "c3").CombinedOutput()
	if err != nil {
		t.Fatalf("ip -6 addr show dev c3: %v", err)
	}
	if !strings.Contains(string(addrOut), "2001:db8:99::1/64") || strings.Contains(string(addrOut), "dadfailed") {
		t.Fatalf("c3 IPv6 address not healthy after recovery:\n%s", string(addrOut))
	}

	now = base.Add(200 * time.Second)
	reconfigured = nil
	if err := m.Apply(ifaces("post-recovery")); err != nil {
		t.Fatalf("post-recovery Apply: %v", err)
	}
	if want := []string{"fxp0"}; !slices.Equal(reconfigured, want) {
		t.Fatalf("post-recovery commit reconfigured %v, want %v", reconfigured, want)
	}

	t.Log("PASS stuck-configuring netns recovery 18615")
}
