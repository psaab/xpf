package cli

import (
	"net/netip"
	"path/filepath"
	"strings"
	"testing"

	"github.com/psaab/xpf/pkg/geoip"
	"github.com/psaab/xpf/pkg/policymatch"
)

// #19639 (PM02): Both local CLI `show security match-policies` AND `test policy`
// must consume the atomic GeoIP LookupView via (*CLI).matchLive(cfg), render
// GeoIPUnresolved without fabricating "Default deny" when unavailable, and
// distinguish positive/negative GeoIP matches when live data is wired.
func TestCLIMatchPoliciesAndTestPolicyGeoIP19639(t *testing.T) {
	store := newConfigStore(t, filepath.Join(t.TempDir(), "xpf.conf"))
	if err := store.EnterConfigure(); err != nil {
		t.Fatalf("EnterConfigure: %v", err)
	}
	cmds := []string{
		"security zones security-zone trust",
		"security zones security-zone untrust",
		"security policies from-zone trust to-zone untrust policy deny-ru match source-address any",
		"security policies from-zone trust to-zone untrust policy deny-ru match destination-address any",
		"security policies from-zone trust to-zone untrust policy deny-ru match application any",
		"security policies from-zone trust to-zone untrust policy deny-ru match destination-country RU",
		"security policies from-zone trust to-zone untrust policy deny-ru then deny",
		"security policies from-zone trust to-zone untrust policy permit-us match source-address any",
		"security policies from-zone trust to-zone untrust policy permit-us match destination-address any",
		"security policies from-zone trust to-zone untrust policy permit-us match application any",
		"security policies from-zone trust to-zone untrust policy permit-us match destination-country US",
		"security policies from-zone trust to-zone untrust policy permit-us then permit",
	}
	for _, cmd := range cmds {
		if err := store.SetFromInput(cmd); err != nil {
			t.Fatalf("SetFromInput(%q): %v", cmd, err)
		}
	}
	if _, err := store.Commit(); err != nil {
		t.Fatalf("Commit: %v", err)
	}

	ccUS, _ := geoip.ParseCountry("US")
	ccRU, _ := geoip.ParseCountry("RU")

	for _, surface := range []struct {
		name string
		run  func(*CLI, []string) error
	}{
		{"showMatchPolicies", func(c *CLI, a []string) error { return c.showMatchPolicies(store.ActiveConfig(), a) }},
		{"testPolicy", func(c *CLI, a []string) error { return c.testPolicy(a) }},
	} {
		t.Run(surface.name, func(t *testing.T) {
			// 1. No GeoIP wired -> unresolved note, NEVER "Default deny".
			cNoGeo := &CLI{store: store}
			unres := captureStdout(t, func() {
				if err := surface.run(cNoGeo, []string{"from-zone", "trust", "to-zone", "untrust", "source-ip", "10.0.1.1", "destination-ip", "198.51.100.1", "protocol", "tcp"}); err != nil {
					t.Fatalf("no-geo error: %v", err)
				}
			})
			if !strings.Contains(unres, policymatch.GeoIPUnresolvedNotePrefix) {
				t.Fatalf("no-geo missing unresolved note:\n%s", unres)
			}
			if strings.Contains(unres, "Default deny") || strings.Contains(unres, "No matching policy") {
				t.Fatalf("no-geo fabricated default verdict:\n%s", unres)
			}

			// 2. Wired atomic LookupView -> US matches permit-us, RU matches deny-ru.
			cGeo := &CLI{store: store}
			cGeo.SetGeoIPViewFn(func() geoip.LookupView {
				return geoip.NewTestLookupView(17, true, false, func(ip netip.Addr) geoip.LookupResult {
					switch ip.String() {
					case "198.51.100.1":
						return geoip.LookupResult{IP: ip, Country: ccUS, FoundCountry: true}
					case "203.0.113.1":
						return geoip.LookupResult{IP: ip, Country: ccRU, FoundCountry: true}
					default:
						return geoip.LookupResult{IP: ip}
					}
				})
			})
			usOut := captureStdout(t, func() {
				if err := surface.run(cGeo, []string{"from-zone", "trust", "to-zone", "untrust", "source-ip", "10.0.1.1", "destination-ip", "198.51.100.1", "protocol", "tcp"}); err != nil {
					t.Fatalf("US error: %v", err)
				}
			})
			if !strings.Contains(usOut, "permit-us") || !strings.Contains(usOut, "permit") {
				t.Fatalf("US expected permit-us:\n%s", usOut)
			}
			ruOut := captureStdout(t, func() {
				if err := surface.run(cGeo, []string{"from-zone", "trust", "to-zone", "untrust", "source-ip", "10.0.1.1", "destination-ip", "203.0.113.1", "protocol", "tcp"}); err != nil {
					t.Fatalf("RU error: %v", err)
				}
			})
			if !strings.Contains(ruOut, "deny-ru") || !strings.Contains(ruOut, "deny") {
				t.Fatalf("RU expected deny-ru:\n%s", ruOut)
			}
		})
	}
}
