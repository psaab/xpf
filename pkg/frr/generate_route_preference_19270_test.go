package frr

import (
	"bytes"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/config"
)

// #19270: renderGenerateRoutes must emit explicit administrative distance 130
// by default (Junos generate/aggregate preference) or the configured
// preference (1..254, clamping >254 to 254) so the blackhole never defaults to
// FRR staticd distance 1 and outranks same-prefix static (5) / IGP routes.
func TestGenerateRouteDefaultAndExplicitDistance19270(t *testing.T) {
	m := New()
	tmpDir := t.TempDir()
	m.frrConf = filepath.Join(tmpDir, "frr.conf")
	if err := os.WriteFile(m.frrConf, []byte(""), 0644); err != nil {
		t.Fatal(err)
	}

	fc := &FullConfig{
		StaticRoutes: []*config.StaticRoute{
			{
				Destination: "0.0.0.0/0",
				Preference:  5,
				NextHops:    []config.NextHopEntry{{Address: "192.0.2.1"}},
			},
		},
		Inet6StaticRoutes: []*config.StaticRoute{
			{
				Destination: "::/0",
				Preference:  5,
				NextHops:    []config.NextHopEntry{{Address: "2001:db8::1"}},
			},
		},
		GenerateRoutes: []*config.GenerateRoute{
			// Omitted/zero preference (raw struct) -> 130.
			{Prefix: "0.0.0.0/0", Discard: true},
			// Explicit default 130 -> 130.
			{Prefix: "::/0", Discard: true, Preference: config.DefaultGenerateRoutePreference},
			// Explicit custom preference -> verbatim.
			{Prefix: "10.0.0.0/8", Discard: true, Preference: 210, HasPreference: true},
			{Prefix: "2001:db8:1::/48", Discard: true, Preference: 180, HasPreference: true},
		},
	}

	_ = m.ApplyFull(fc)
	data, err := os.ReadFile(m.frrConf)
	if err != nil {
		t.Fatal(err)
	}
	got := string(data)

	for _, want := range []string{
		"ip route 0.0.0.0/0 192.0.2.1 5\n",
		"ipv6 route ::/0 2001:db8::1 5\n",
		"ip route 0.0.0.0/0 blackhole 130\n",
		"ipv6 route ::/0 blackhole 130\n",
		"ip route 10.0.0.0/8 blackhole 210\n",
		"ipv6 route 2001:db8:1::/48 blackhole 180\n",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in frr.conf:\n%s", want, got)
		}
	}
	for _, forbidden := range []string{
		"ip route 0.0.0.0/0 blackhole\n",
		"ipv6 route ::/0 blackhole\n",
	} {
		if strings.Contains(got, forbidden) {
			t.Errorf("found distance-less blackhole %q (installs at FRR distance 1) in:\n%s", forbidden, got)
		}
	}
}

func TestGenerateRouteDistanceClampingAndISISGuard19270(t *testing.T) {
	var logs bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	defer slog.SetDefault(prev)

	var b strings.Builder
	renderGenerateRoutes(&b, &FullConfig{
		ISIS: &config.ISISConfig{
			NET:        "49.0001.0000.0000.0001.00",
			Interfaces: []*config.ISISInterface{{Name: "ge-0-0-0"}},
		},
		GenerateRoutes: []*config.GenerateRoute{
			// Default 130 is safe with active IS-IS.
			{Prefix: "10.0.0.0/8", Discard: true},
			// Explicit 255 clamps to 254 with warning.
			{Prefix: "10.1.0.0/16", Discard: true, Preference: 255, HasPreference: true},
			// Explicit 20 conflicts with FRR fixed IS-IS 115 (#17735): withheld.
			{Prefix: "10.2.0.0/16", Discard: true, Preference: 20, HasPreference: true},
		},
	})
	got := b.String()
	if !strings.Contains(got, "ip route 10.0.0.0/8 blackhole 130\n") {
		t.Errorf("default generate route should still render with IS-IS active:\n%s", got)
	}
	if !strings.Contains(got, "ip route 10.1.0.0/16 blackhole 254\n") {
		t.Errorf("preference 255 should clamp to 254:\n%s", got)
	}
	if strings.Contains(got, "10.2.0.0/16") {
		t.Errorf("IS-IS-conflicting generate route (pref 20) must be withheld:\n%s", got)
	}
	if !strings.Contains(logs.String(), "generate route preference exceeds FRR's installable distance; clamping (#19270)") {
		t.Errorf("missing clamping warning in logs: %s", logs.String())
	}
	if !strings.Contains(logs.String(), "withholding generate route") {
		t.Errorf("missing IS-IS withholding warning in logs: %s", logs.String())
	}
}
