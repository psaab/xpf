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
		{"dhcp trailing space after backslash does not continue", "[Network]\nDHCP=\\ \nyes\n", true}, // val is "\\", unknown -> fail-safe true
		{"dhcp trailing space after backslash on unrelated key does not swallow DHCP", "[Network]\nDescription=foo\\ \nDHCP=no\n", false},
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

func TestOperationalHasCarrierWhitelist18615(t *testing.T) {
	for _, op := range []string{"carrier", "degraded-carrier", "degraded", "enslaved", "routable"} {
		if !networkdOperationalHasCarrier(op) {
			t.Errorf("networkdOperationalHasCarrier(%q) = false, want true", op)
		}
	}
	for _, op := range []string{"", "off", "no-carrier", "dormant", "missing", "n/a", "-", "unknown", "routable ", "CARRIER"} {
		if networkdOperationalHasCarrier(op) {
			t.Errorf("networkdOperationalHasCarrier(%q) = true, want false (fail-closed whitelist)", op)
		}
	}

	resetReloadDebtForTest(t)
	rpFilterFixture(t)
	rec := stubNetworkctl18597(t)

	now := time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)
	m := NewInDir(t.TempDir())
	m.now = func() time.Time { return now }

	ifaces := func(desc string) []InterfaceConfig {
		return []InterfaceConfig{
			{Name: "fxp0", MACAddress: "52:54:00:00:00:01", Addresses: []string{"192.0.2.10/24"}, Description: desc},
			{Name: "u0", Addresses: []string{"198.51.100.10/24"}},
			{Name: "u1", Addresses: []string{"198.51.100.11/24"}},
			{Name: "u2", Addresses: []string{"198.51.100.12/24"}},
			{Name: "u3", Addresses: []string{"198.51.100.13/24"}},
		}
	}
	if err := m.Apply(ifaces("init")); err != nil {
		t.Fatalf("init Apply: %v", err)
	}
	stubLinkStates18615(t, func() (map[string]networkdLinkState, error) {
		return map[string]networkdLinkState{
			"fxp0": {Operational: "routable", Setup: "configured"},
			"u0":   {Operational: "unknown", Setup: "configuring"},
			"u1":   {Operational: "", Setup: "configuring"},
			"u2":   {Operational: "n/a", Setup: "configuring"},
			"u3":   {Operational: "-", Setup: "configuring"},
		}, nil
	})
	for i, step := range []time.Duration{0, 35 * time.Second, 15 * time.Minute} {
		now = now.Add(step)
		rec.reconfigure = nil
		if err := m.Apply(ifaces("u-" + string(rune('a'+i)))); err != nil {
			t.Fatalf("Apply %d: %v", i, err)
		}
		if want := []string{"fxp0"}; !slices.Equal(rec.reconfigure, want) {
			t.Fatalf("step %d: reconfigured %v, want %v (unrecognised operational states must fail closed)", i, rec.reconfigure, want)
		}
	}
}

func TestManagerDefaultNowClock18615(t *testing.T) {
	resetReloadDebtForTest(t)
	rpFilterFixture(t)
	rec := stubNetworkctl18597(t)

	m := NewInDir(t.TempDir())
	if m.now != nil {
		t.Fatalf("NewInDir unexpectedly pre-populated m.now")
	}
	before := time.Now()
	got := m.currentTime()
	after := time.Now()
	if got.Before(before) || got.After(after) {
		t.Fatalf("default m.currentTime() = %v, outside [%v, %v]", got, before, after)
	}

	ifaces := func(desc string) []InterfaceConfig {
		return []InterfaceConfig{
			{Name: "fxp0", MACAddress: "52:54:00:00:00:01", Addresses: []string{"192.0.2.10/24"}, Description: desc},
			{Name: "c3", Addresses: []string{"2001:db8:99::1/64"}},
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
	rec.reconfigure = nil
	if err := m.Apply(ifaces("obs-default-clock")); err != nil {
		t.Fatalf("obs Apply: %v", err)
	}
	if want := []string{"fxp0"}; !slices.Equal(rec.reconfigure, want) {
		t.Fatalf("default clock first observation reconfigured %v, want %v", rec.reconfigure, want)
	}
}

func TestUnreadableNetworkFileEISDIRThroughApply18615(t *testing.T) {
	resetReloadDebtForTest(t)
	rpFilterFixture(t)

	dir := t.TempDir()
	base := time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)
	now := base
	m := NewInDir(dir)
	m.now = func() time.Time { return now }

	c3NetPath := filepath.Join(dir, filePrefix+"c3.network")
	var reconfigured []string
	replaceWithDir := false
	origRun := runNetworkctl
	runNetworkctl = func(args ...string) error {
		if len(args) == 1 && args[0] == "reload" && replaceWithDir {
			// Simulate an unreadable .network path (EISDIR) when selectStuckConfiguring
			// inspects disk after reload.
			if err := os.Remove(c3NetPath); err != nil {
				return err
			}
			if err := os.Mkdir(c3NetPath, 0o755); err != nil {
				return err
			}
			replaceWithDir = false
		}
		if len(args) == 3 && args[0] == "reconfigure" && args[1] == "--" {
			reconfigured = append(reconfigured, args[2])
		}
		return nil
	}
	t.Cleanup(func() { runNetworkctl = origRun })

	ifaces := func(desc string) []InterfaceConfig {
		return []InterfaceConfig{
			{Name: "fxp0", MACAddress: "52:54:00:00:00:01", Addresses: []string{"192.0.2.10/24"}, Description: desc},
			{Name: "c3", Addresses: []string{"2001:db8:99::1/64"}},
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

	// T0: observe c3 normally (file readable, no DHCP=).
	reconfigured = nil
	if err := m.Apply(ifaces("t0")); err != nil {
		t.Fatalf("t0 Apply: %v", err)
	}
	if want := []string{"fxp0"}; !slices.Equal(reconfigured, want) {
		t.Fatalf("T0: reconfigured %v, want %v", reconfigured, want)
	}

	// T0 + 35s: c3.network becomes a directory (EISDIR) right before link-state
	// evaluation; Apply must fail safe and NOT retry c3.
	now = base.Add(35 * time.Second)
	replaceWithDir = true
	reconfigured = nil
	if err := m.Apply(ifaces("t35-eisdir")); err != nil {
		t.Fatalf("t35-eisdir Apply: %v", err)
	}
	if want := []string{"fxp0"}; !slices.Equal(reconfigured, want) {
		t.Fatalf("T0+35s with EISDIR .network: reconfigured %v, want %v (must fail safe)", reconfigured, want)
	}
}

func TestBackwardClockStepResetsDwellAndCooldown18615(t *testing.T) {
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
			{Name: "c3", Addresses: []string{"2001:db8:99::1/64"}},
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

	// Part 1: backward jump during dwell resets configuringSince instead of wedging.
	if err := m.Apply(ifaces("obs-1")); err != nil {
		t.Fatalf("obs-1: %v", err)
	}
	now = base.Add(-1 * time.Hour)
	rec.reconfigure = nil
	if err := m.Apply(ifaces("back-1")); err != nil {
		t.Fatalf("back-1: %v", err)
	}
	if want := []string{"fxp0"}; !slices.Equal(rec.reconfigure, want) {
		t.Fatalf("backward dwell step: reconfigured %v, want %v", rec.reconfigure, want)
	}
	now = base.Add(-1*time.Hour + 30*time.Second)
	rec.reconfigure = nil
	if err := m.Apply(ifaces("back-1-retry")); err != nil {
		t.Fatalf("back-1-retry: %v", err)
	}
	if want := []string{"fxp0", "c3"}; !slices.Equal(rec.reconfigure, want) {
		t.Fatalf("30s after backward dwell step: reconfigured %v, want %v", rec.reconfigure, want)
	}

	// Part 2: backward jump after retry clears future configuringLastRetry so cooldown
	// does not wedge for an hour.
	now = base.Add(-2 * time.Hour)
	rec.reconfigure = nil
	if err := m.Apply(ifaces("back-2-obs")); err != nil {
		t.Fatalf("back-2-obs: %v", err)
	}
	if want := []string{"fxp0"}; !slices.Equal(rec.reconfigure, want) {
		t.Fatalf("backward cooldown obs: reconfigured %v, want %v", rec.reconfigure, want)
	}
	now = base.Add(-2*time.Hour + 30*time.Second)
	rec.reconfigure = nil
	if err := m.Apply(ifaces("back-2-retry")); err != nil {
		t.Fatalf("back-2-retry: %v", err)
	}
	if want := []string{"fxp0", "c3"}; !slices.Equal(rec.reconfigure, want) {
		t.Fatalf("30s after backward cooldown step: reconfigured %v, want %v", rec.reconfigure, want)
	}
}

func TestAbsentLinkDuringStuckConfiguringRetry18615(t *testing.T) {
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
			{Name: "c3", Addresses: []string{"2001:db8:99::1/64"}},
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

	if err := m.Apply(ifaces("t0")); err != nil {
		t.Fatalf("t0: %v", err)
	}

	// At T0 + 35s, c3 vanishes between networkctl list and linkExists.
	origExists := linkExists
	linkExists = func(name string) (bool, error) {
		if name == "c3" {
			return false, nil
		}
		return true, nil
	}
	t.Cleanup(func() { linkExists = origExists })

	now = base.Add(35 * time.Second)
	rec.reconfigure = nil
	if err := m.Apply(ifaces("t35-absent")); err != nil {
		t.Fatalf("t35-absent: %v", err)
	}
	if want := []string{"fxp0"}; !slices.Equal(rec.reconfigure, want) {
		t.Fatalf("absent stuck link reconfigured %v, want %v", rec.reconfigure, want)
	}
	m.mu.Lock()
	_, hasSince := m.configuringSince["c3"]
	_, hasRetry := m.configuringLastRetry["c3"]
	pendingLen := len(m.reconfigurePending)
	m.mu.Unlock()
	if hasSince || hasRetry || pendingLen != 0 {
		t.Fatalf("absent link left stale state: hasSince=%v hasRetry=%v pending=%d, want all clear",
			hasSince, hasRetry, pendingLen)
	}
}

func TestChangedManagedLinkClearsConfiguringLastRetry18615(t *testing.T) {
	resetReloadDebtForTest(t)
	rpFilterFixture(t)
	rec := stubNetworkctl18597(t)

	base := time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)
	now := base
	m := NewInDir(t.TempDir())
	m.now = func() time.Time { return now }

	ifaces := func(fxp0Desc, c3Addr string) []InterfaceConfig {
		return []InterfaceConfig{
			{Name: "fxp0", MACAddress: "52:54:00:00:00:01", Addresses: []string{"192.0.2.10/24"}, Description: fxp0Desc},
			{Name: "c3", Addresses: []string{c3Addr}},
		}
	}
	if err := m.Apply(ifaces("init", "2001:db8:99::1/64")); err != nil {
		t.Fatalf("init Apply: %v", err)
	}
	stubLinkStates18615(t, func() (map[string]networkdLinkState, error) {
		return map[string]networkdLinkState{
			"fxp0": {Operational: "routable", Setup: "configured"},
			"c3":   {Operational: "degraded", Setup: "configuring"},
		}, nil
	})

	// T0 -> T0+30s: trigger stuck-configuring retry (sets configuringLastRetry["c3"] = T0+30s).
	if err := m.Apply(ifaces("t0", "2001:db8:99::1/64")); err != nil {
		t.Fatalf("t0: %v", err)
	}
	now = base.Add(30 * time.Second)
	rec.reconfigure = nil
	if err := m.Apply(ifaces("t30", "2001:db8:99::1/64")); err != nil {
		t.Fatalf("t30: %v", err)
	}
	if want := []string{"fxp0", "c3"}; !slices.Equal(rec.reconfigure, want) {
		t.Fatalf("T0+30s: reconfigured %v, want %v", rec.reconfigure, want)
	}

	// T0+35s: c3's own config changes -> clears configuringLastRetry["c3"].
	now = base.Add(35 * time.Second)
	rec.reconfigure = nil
	if err := m.Apply(ifaces("t30", "2001:db8:99::2/64")); err != nil {
		t.Fatalf("t35 config change: %v", err)
	}
	if want := []string{"c3"}; !slices.Equal(rec.reconfigure, want) {
		t.Fatalf("T0+35s c3 change: reconfigured %v, want %v", rec.reconfigure, want)
	}

	// T0+40s -> T0+70s: 30s fresh dwell, only 40s after the old T0+30s retry (<60s old cooldown),
	// MUST retry because c3's config change cleared the old cooldown.
	now = base.Add(40 * time.Second)
	if err := m.Apply(ifaces("t40", "2001:db8:99::2/64")); err != nil {
		t.Fatalf("t40: %v", err)
	}
	now = base.Add(70 * time.Second)
	rec.reconfigure = nil
	if err := m.Apply(ifaces("t70", "2001:db8:99::2/64")); err != nil {
		t.Fatalf("t70: %v", err)
	}
	if want := []string{"fxp0", "c3"}; !slices.Equal(rec.reconfigure, want) {
		t.Fatalf("T0+70s after config change: reconfigured %v, want %v (config change must clear old cooldown)", rec.reconfigure, want)
	}
}

// TestStuckConfiguringRecoveryNetns18615 exercises the real Manager.Apply,
// real `networkctl list --no-legend --no-pager`, real `networkctl reload`, and
// real `networkctl reconfigure` against real systemd-networkd inside an
// isolated PID+mount+net namespace (#17857 scaffolding).
//
// Proves end-to-end on real systemd 262:
//  1. Carrier-less ge0 (`no-carrier` + `configuring`) is NEVER retried on
//     unrelated commits (`networkd.log` delta `ge0=+0`).
//  2. Networkd-DHCP c4 (`DHCP=yes`, `degraded` + `configuring`) is suppressed
//     by networkFileEnablesDHCP + selectStuckConfiguring even after +15m.
//  3. Stuck link c5 (IPv6 DAD conflict + `/run` drop-in `IPv6AcceptRA=yes`)
//     stays stuck in `degraded` + `configuring` with no 2001:db8:99::5/64
//     address after peer duplicate and stale dadfailed removal, is skipped
//     before 30s dwell, and genuinely transitions `configuring -> configured`
//     with 2001:db8:99::5/64 installed strictly via Manager.Apply's
//     `networkctl reconfigure -- c5` retry (ZERO manual link down/up).
//  4. Persistent IPv6 DAD conflict link c3 (pure generateNetwork output)
//     respects 30s dwell, retries at T0+35s, is throttled by the 60s cooldown
//     at T0+75s, and retries again at T0+95s (`networkd.log` delta `c3=+2`).
func TestStuckConfiguringRecoveryNetns18615(t *testing.T) {
	if os.Getenv("XPF_NETNS_18615_HELPER") == "1" {
		runStuckConfiguringHelperNetns18615(t)
		return
	}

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

// runStuckConfiguringHelperNetns18615 runs inside the isolated netns spawned
// by TestStuckConfiguringRecoveryNetns18615. Defense-in-depth guards refuse
// execution outside the isolated PID namespace / bind-mounted /probe-nets dir.
func runStuckConfiguringHelperNetns18615(t *testing.T) {
	t.Helper()
	if os.Getppid() != 1 {
		t.Fatalf("refusing to run netns helper outside isolated PID namespace (ppid=%d, want 1)", os.Getppid())
	}
	if _, err := os.Stat("/probe-nets/networkd.log"); err != nil {
		t.Fatalf("refusing to run netns helper without isolated /probe-nets/networkd.log: %v", err)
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
			{Name: "c5", Addresses: []string{"2001:db8:99::5/64"}},
		}
	}

	// 1. Initial Apply creates 10-xpf-{fxp0,ge0,c3,c5}.network, reloads, and reconfigures.
	if err := m.Apply(ifaces("init")); err != nil {
		t.Fatalf("init Apply: %v", err)
	}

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
			time.Sleep(200 * time.Millisecond)
		}
		t.Fatalf("timed out waiting for %s: lastStates=%+v lastErr=%v", desc, last, lastErr)
		return nil
	}

	states := waitStates("initial fxp0 configured + ge0 no-carrier + c3/c5 DAD conflict + c4 DHCP configuring", func(s map[string]networkdLinkState) bool {
		if s["fxp0"].Setup != "configured" || s["ge0"].Operational != "no-carrier" || s["ge0"].Setup != "configuring" {
			return false
		}
		if s["c3"].Operational != "degraded" || s["c3"].Setup != "configuring" {
			return false
		}
		if s["c5"].Operational != "degraded" || s["c5"].Setup != "configuring" {
			return false
		}
		if s["c4"].Operational != "degraded" || s["c4"].Setup != "configuring" {
			return false
		}
		c3Out, _ := exec.Command("ip", "-6", "addr", "show", "dev", "c3").CombinedOutput()
		c5Out, _ := exec.Command("ip", "-6", "addr", "show", "dev", "c5").CombinedOutput()
		return strings.Contains(string(c3Out), "dadfailed") && strings.Contains(string(c5Out), "dadfailed")
	})
	t.Logf("initial netns states: fxp0=%+v ge0=%+v c3=%+v c4=%+v c5=%+v",
		states["fxp0"], states["ge0"], states["c3"], states["c4"], states["c5"])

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

	// 2. Clear c5's DAD impediment (remove duplicate on c5-p and stale dadfailed
	// entry on c5 — ZERO manual link down/up) and prove c5 remains stuck in
	// degraded/configuring without 2001:db8:99::5/64 until Manager.Apply retries it.
	if out, err := exec.Command("ip", "-6", "addr", "del", "2001:db8:99::5/64", "dev", "c5-p").CombinedOutput(); err != nil {
		t.Fatalf("remove duplicate addr on c5-p: %v: %s", err, string(out))
	}
	if out, err := exec.Command("ip", "-6", "addr", "del", "2001:db8:99::5/64", "dev", "c5").CombinedOutput(); err != nil {
		t.Fatalf("remove stale dadfailed addr on c5: %v: %s", err, string(out))
	}
	time.Sleep(1500 * time.Millisecond)
	preRetryStates, err := prodNetworkdLinkStates()
	if err != nil {
		t.Fatalf("query states after c5 impediment cleared: %v", err)
	}
	if preRetryStates["c5"].Operational != "degraded" || preRetryStates["c5"].Setup != "configuring" {
		t.Fatalf("precondition failed: c5 did not stay stuck in degraded/configuring: %+v", preRetryStates["c5"])
	}
	c5PreOut, _ := exec.Command("ip", "-6", "addr", "show", "dev", "c5").CombinedOutput()
	if strings.Contains(string(c5PreOut), "2001:db8:99::5/64") {
		t.Fatalf("precondition failed: c5 unexpectedly already has 2001:db8:99::5/64 before Apply retry:\n%s", string(c5PreOut))
	}

	countLog := func(substr string) int {
		t.Helper()
		b, err := os.ReadFile("/probe-nets/networkd.log")
		if err != nil {
			t.Fatalf("read networkd.log: %v", err)
		}
		return strings.Count(string(b), substr)
	}
	c3ReconfBefore := countLog("c3: Reconfiguring with /etc/systemd/network/10-xpf-c3.network.")
	c5ReconfBefore := countLog("c5: Reconfiguring with /etc/systemd/network/10-xpf-c5.network")
	ge0ReconfBefore := countLog("ge0: Reconfiguring with /etc/systemd/network/10-xpf-ge0.network.")

	// 3. T0: first unrelated commit observes c3 and c5 in degraded/configuring; must not retry yet.
	reconfigured = nil
	if err := m.Apply(ifaces("obs-1")); err != nil {
		t.Fatalf("obs-1 Apply: %v", err)
	}
	if want := []string{"fxp0"}; !slices.Equal(reconfigured, want) {
		t.Fatalf("T0 unrelated commit reconfigured %v, want %v", reconfigured, want)
	}

	// 4. T0 + 15s (< 30s): still inside dwell window; must not retry c3, c5, or ge0.
	now = base.Add(15 * time.Second)
	reconfigured = nil
	if err := m.Apply(ifaces("obs-2")); err != nil {
		t.Fatalf("obs-2 Apply: %v", err)
	}
	if want := []string{"fxp0"}; !slices.Equal(reconfigured, want) {
		t.Fatalf("T0+15s unrelated commit reconfigured %v, want %v", reconfigured, want)
	}

	// 5. T0 + 35s (>= 30s): unrelated commit MUST retry c3 and c5 (and NOT ge0!).
	now = base.Add(35 * time.Second)
	reconfigured = nil
	if err := m.Apply(ifaces("retry-stuck-1")); err != nil {
		t.Fatalf("retry-stuck-1 Apply: %v", err)
	}
	if want := []string{"fxp0", "c3", "c5"}; !slices.Equal(reconfigured, want) {
		t.Fatalf("T0+35s unrelated commit reconfigured %v, want %v", reconfigured, want)
	}

	// 6. Prove c5 genuinely transitions configuring -> configured strictly via
	// Manager.Apply's `networkctl reconfigure -- c5` retry (ZERO link bounce),
	// installing healthy 2001:db8:99::5/64.
	recoveredC5 := waitStates("c5 Manager.Apply-driven recovery to routable/configured", func(s map[string]networkdLinkState) bool {
		return s["c5"].Operational == "routable" && s["c5"].Setup == "configured"
	})
	t.Logf("c5 recovered via Manager.Apply retry: c5=%+v c3=%+v ge0=%+v",
		recoveredC5["c5"], recoveredC5["c3"], recoveredC5["ge0"])
	c5PostOut, err := exec.Command("ip", "-6", "addr", "show", "dev", "c5").CombinedOutput()
	if err != nil {
		t.Fatalf("ip -6 addr show dev c5: %v", err)
	}
	if !strings.Contains(string(c5PostOut), "2001:db8:99::5/64") || strings.Contains(string(c5PostOut), "dadfailed") {
		t.Fatalf("c5 IPv6 address not healthy after Manager.Apply recovery:\n%s", string(c5PostOut))
	}

	// 7. While c3's persistent DAD conflict remains, T0+40s starts a fresh dwell
	// and T0+75s (dwell 35s >= 30s, but 40s since last retry < 60s cooldown)
	// must NOT churn c3; c5 is already configured and ge0 is carrier-less.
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

	// 8. T0 + 95s (>= 60s cooldown elapsed and dwell >= 30s): retries c3 again,
	// never touching recovered c5 or carrier-less ge0.
	now = base.Add(95 * time.Second)
	reconfigured = nil
	if err := m.Apply(ifaces("retry-stuck-2")); err != nil {
		t.Fatalf("retry-stuck-2 Apply: %v", err)
	}
	if want := []string{"fxp0", "c3"}; !slices.Equal(reconfigured, want) {
		t.Fatalf("T0+95s (post-cooldown) reconfigured %v, want %v", reconfigured, want)
	}

	// Bounded poll confirming real systemd-networkd logged exact reconfigure
	// deltas across the unrelated commits: c3=+2, c5=+1, ge0=+0.
	logDeadline := time.Now().Add(5 * time.Second)
	var c3Delta, c5Delta, ge0Delta int
	for {
		c3Delta = countLog("c3: Reconfiguring with /etc/systemd/network/10-xpf-c3.network.") - c3ReconfBefore
		c5Delta = countLog("c5: Reconfiguring with /etc/systemd/network/10-xpf-c5.network") - c5ReconfBefore
		ge0Delta = countLog("ge0: Reconfiguring with /etc/systemd/network/10-xpf-ge0.network.") - ge0ReconfBefore
		if c3Delta == 2 && c5Delta == 1 && ge0Delta == 0 {
			break
		}
		if time.Now().After(logDeadline) {
			t.Fatalf("timed out waiting for networkd.log reconfigure deltas: got c3=+%d c5=+%d ge0=+%d, want +2/+1/+0",
				c3Delta, c5Delta, ge0Delta)
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Logf("networkd.log reconfigure deltas across unrelated commits: c3=+%d c5=+%d ge0=+%d", c3Delta, c5Delta, ge0Delta)

	t.Log("PASS stuck-configuring netns recovery 18615")
}
